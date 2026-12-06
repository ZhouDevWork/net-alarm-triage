#!/usr/bin/env python3
"""一键启动器：双击 exe（或运行本脚本）即启动本机 WebUI 并自动打开浏览器。

设计要点：
- 打包成 exe 后，配置与密钥放在 **exe 同级目录的 config/**，避免写进只读临时目录；
  首次启动时若该目录不存在，会从打包内嵌资源复制一份默认配置。
- 只监听 127.0.0.1，端口可用环境变量 ``NAT_PORT`` 覆盖（默认 8765）。
- 日志写入 ``logs/web.log``，一次启动一个文件，便于现场排障。
- 不连接设备、不执行命令，只提供分析页面。
"""

from __future__ import annotations

import datetime as _dt
import logging
import os
import shutil
import sys
import threading
import webbrowser
from pathlib import Path

APP_NAME = "网络告警根因分析 Agent"
DEFAULT_PORT = 8765


def _base_dir() -> Path:
    """exe 所在目录；源码运行时为项目根目录。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _bundle_dir() -> Path | None:
    """PyInstaller 内嵌资源目录（onefile 为临时解包目录）。"""
    meipass = getattr(sys, "_MEIPASS", None)
    return Path(meipass) if meipass else None


#: 首次启动只复制这些“无凭据”配置文件；密钥与设备密码一律不带入发布目录
_SAFE_CONFIG_FILES = (
    "rules.json",
    "commands.json",
    "models.json",
    "limits.json",
    "devices.example.json",
)


def _prepare_config(base: Path) -> Path:
    """确定配置目录，并在首次启动时复制默认配置（绝不复制 secrets/devices.local）。"""
    config_dir = Path(os.environ.get("NAT_DATA_DIR") or base / "config")
    if (config_dir / "rules.json").exists():
        return config_dir
    bundle = _bundle_dir()
    source = (bundle / "config") if bundle else (base / "config")
    if not (source / "rules.json").exists():
        raise SystemExit(
            f"找不到配置文件：{source / 'rules.json'}\n"
            "请确认 config/ 目录与启动程序位于同一目录，或设置 NAT_DATA_DIR 指向配置目录。"
        )
    config_dir.parent.mkdir(parents=True, exist_ok=True)
    config_dir.mkdir(parents=True, exist_ok=True)
    for name in _SAFE_CONFIG_FILES:
        src = source / name
        if src.is_file():
            shutil.copy2(src, config_dir / name)
    print(f"已复制默认配置到 {config_dir}（密钥/设备密码需在页面或本地清单中自行填写）")
    return config_dir


def _setup_logging(base: Path) -> Path:
    log_dir = base / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{_dt.date.today():%Y%m%d}.log"
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[
            logging.FileHandler(log_file, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )
    return log_file


def _pause(message: str = "按回车键退出…") -> None:
    """双击启动失败时保留窗口，避免看不到错误信息。"""
    try:
        if sys.stdin and sys.stdin.isatty():
            input(message)
    except (EOFError, KeyboardInterrupt):
        pass


def main() -> int:
    base = _base_dir()
    config_dir = _prepare_config(base)
    # rules.py / commands.json 的默认路径在打包后会指向临时目录，这里显式改指 exe 同级配置
    os.environ.setdefault("NAT_RULES_PATH", str(config_dir / "rules.json"))
    os.environ.setdefault("NAT_COMMANDS_PATH", str(config_dir / "commands.json"))
    os.environ.setdefault("NAT_LIMITS_PATH", str(config_dir / "limits.json"))
    if str(base) not in sys.path:
        sys.path.insert(0, str(base))

    log_file = _setup_logging(base)
    log = logging.getLogger("nat.launcher")

    try:
        port = int(os.environ.get("NAT_PORT") or DEFAULT_PORT)
    except ValueError:
        print(f"NAT_PORT 不是合法端口：{os.environ.get('NAT_PORT')!r}")
        _pause()
        return 2
    if not 0 < port < 65536:
        print(f"端口超出范围：{port}")
        _pause()
        return 2

    # 延迟导入：先准备好环境变量与路径，再加载业务模块
    from nat.web import Settings, make_server

    settings = Settings(
        models_path=config_dir / "models.json",
        secrets_path=config_dir / "secrets.local.json",
        rules_path=config_dir / "rules.json",
        commands_path=config_dir / "commands.json",
        allow_llm=True,
        allow_sensitive=False,
    )
    try:
        server = make_server("127.0.0.1", port, settings)
    except OSError as exc:
        message = (
            f"{APP_NAME} 启动失败：端口 {port} 无法监听（可能被占用）。\n"
            f"错误：{exc}\n可设置环境变量 NAT_PORT=8766 后重试。"
        )
        print(message)
        log.error(message)
        _pause()
        return 2

    url = f"http://127.0.0.1:{port}"
    print(settings.auth.announce())
    print(f"{APP_NAME} 已启动：{url}")
    print(f"日志：{log_file}")
    print("浏览器未自动打开时，请手动访问上面的地址；按 Ctrl+C 停止服务。")
    log.info("服务启动：%s（配置目录 %s）", url, config_dir)

    # 无人值守/自动化场景可关闭自动开浏览器
    if os.environ.get("NAT_NO_BROWSER") != "1":
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())