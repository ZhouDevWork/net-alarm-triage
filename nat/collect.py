"""设备只读采集：通过 SSH 执行命令目录里的只读命令，输出与"手工上传"同构的回显。

安全边界（与项目硬约束一致）：
- 只发送 ``config/commands.json`` 里为对应厂商渲染出来的 ``display`` / ``show`` 命令；
  发送前逐条再过一次 :func:`nat.safecheck.check`，任何一条不通过就整台设备跳过；
- 不进入配置视图、不执行 save/reboot/undo 等写命令，也不做端口扫描或批量探测；
- 凭据只从本地清单（``config/devices.local.json``，已 gitignore）或环境变量读取，
  错误信息与返回结果都不含密码；
- 分页关闭（``screen-length 0 temporary`` / ``terminal length 0``）属于**会话级显示设置**，
  默认不发送；确需完整回显时在清单里把该设备的 ``paging_off`` 设为 ``true``。

paramiko 是可选依赖：只有真正发起连接时才 import，未安装时给出明确提示。
"""

from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Protocol

from . import safecheck

log = logging.getLogger("nat.collect")

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INVENTORY = ROOT / "config" / "devices.local.json"
INVENTORY_ENV = "NAT_INVENTORY_PATH"

# 会话级关闭分页的显示命令（不写入配置，断开会话即失效）。
PAGING_COMMANDS = {
    "huawei": "screen-length 0 temporary",
    "h3c": "screen-length 0 temporary",
    "cisco": "terminal length 0",
    "ruijie": "terminal length 0",
}

# 设备提示符：以 > 或 # 结尾的最后一行（华为/H3C/Cisco/锐捷通用）。
_PROMPT = re.compile(r"(?m)^[^\r\n]{1,80}[>#]\s*$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

SUPPORTED_INTENTS = (
    "interface_status",
    "interface_detail",
    "optical",
    "logbuffer",
    "cpu_memory",
    "memory_usage",
    "device_health",
    "protocol_neighbor",
    "routing_table",
    "session_table",
    "acl_hits",
)


class CollectError(RuntimeError):
    """采集失败（清单缺失、依赖缺失、命令被安全校验拒绝等）。"""


@dataclass
class Device:
    name: str
    host: str
    username: str = ""
    password: str = ""
    vendor: str = ""
    port: int = 22
    protocol: str = "ssh"
    timeout_seconds: float = 20.0
    paging_off: bool = False
    #: 清单里的 ``enable`` 字段；缺省视为启用，``false`` 的设备跳过采集。
    enabled: bool = True


def _as_enabled(value: Any) -> bool:
    """解析 enable 字段：缺省 / null / true / "true" / 1 视为启用，false 视为禁用。"""
    if value is None:
        return True
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() not in {"false", "0", "no", "off", "disabled"}


def _password_from_env(name: str) -> str:
    key = "NAT_DEV_%s_PASSWORD" % re.sub(r"[^A-Za-z0-9]+", "_", name).upper()
    return os.environ.get(key, "")


def load_inventory(source: Any = None) -> list[Device]:
    """载入设备清单。

    支持三种入参：dict（已解析的 JSON）、路径、``None``（读默认文件/环境变量）。
    清单格式::

        {"devices": [{"name": "...", "host": "...", "username": "...",
                      "password": "...", "vendor": "huawei",
                      "port": 22, "paging_off": false, "enable": true}]}

    ``enable`` 缺省视为启用；``enable: false`` 的设备仍会出现在清单里（页面标记为已禁用），
    但 :func:`collect_devices` 会跳过采集，不发起任何 SSH 连接。
    """
    path = Path(os.environ.get(INVENTORY_ENV) or (source if isinstance(source, (str, Path)) else "") or DEFAULT_INVENTORY)
    if isinstance(source, dict):
        payload = source
    else:
        if not path.exists():
            raise CollectError(
                f"设备清单不存在：{path}。请参考 config/devices.example.json 创建，"
                "并确认它已被 .gitignore 忽略。"
            )
        import json

        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CollectError(f"设备清单无法解析：{exc}") from exc

    items = payload.get("devices") if isinstance(payload, dict) else payload
    if not isinstance(items, list) or not items:
        raise CollectError("设备清单为空：需要 {\"devices\": [...]} 且至少一台设备")

    devices: list[Device] = []
    for index, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise CollectError(f"第 {index} 台设备不是对象")
        name = str(item.get("name") or "").strip()
        host = str(item.get("host") or "").strip()
        if not name or not host:
            raise CollectError(f"第 {index} 台设备缺少 name 或 host")
        vendor = str(item.get("vendor") or "").strip().lower()
        password = str(item.get("password") or "") or _password_from_env(name)
        if not password:
            raise CollectError(
                f"设备 {name} 缺少密码：请在清单里填 password，或设置环境变量 "
                f"NAT_{re.sub(r'[^A-Za-z0-9]+', '_', name).upper()}_PASSWORD"
            )
        devices.append(
            Device(
                name=name,
                host=host,
                username=str(item.get("username") or ""),
                password=password,
                vendor=vendor,
                port=int(item.get("port") or 22),
                protocol=str(item.get("protocol") or "ssh").lower(),
                timeout_seconds=float(item.get("timeout_seconds") or 20.0),
                paging_off=bool(item.get("paging_off") or False),
                enabled=_as_enabled(item.get("enable")),
            )
        )
    return devices


def intent_commands(intent: str, vendor: str, commands_cfg: dict[str, Any]) -> list[str]:
    """取某个采集意图对应该厂商的命令；需要接口参数的模板跳过（采集阶段不知道接口）。"""
    vendors = commands_cfg.get("vendors") or {}
    entry = vendors.get(vendor) or vendors.get(commands_cfg.get("default_vendor", "huawei")) or {}
    templates = (entry.get("intents") or {}).get(intent) or []
    commands: list[str] = []
    for template in templates:
        if not isinstance(template, str):
            continue
        if "{interface}" in template:
            continue
        commands.append(template)
    return commands


class Transport(Protocol):
    """最小传输接口：执行一条命令并返回回显。"""

    def run(self, command: str) -> str: ...

    def close(self) -> None: ...


class SSHTransport:
    """基于 paramiko 的交互式 SSH 会话（网络设备用 shell 通道更稳）。"""

    def __init__(self, device: Device) -> None:
        try:
            import paramiko  # 延迟导入：不采集就不需要这个依赖
        except ImportError as exc:  # pragma: no cover - 依赖缺失分支
            raise CollectError("缺少 paramiko，无法 SSH 采集：pip install paramiko") from exc

        self._prompt = re.compile(r".*[>#]\s*$")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=device.host,
                port=device.port,
                username=device.username,
                password=device.password,
                timeout=device.timeout_seconds,
                banner_timeout=device.timeout_seconds,
                auth_timeout=device.timeout_seconds,
                look_for_keys=False,
                allow_agent=False,
            )
            self._channel = client.invoke_shell(width=200, height=1000)
        except Exception as exc:  # noqa: BLE001 - 统一转成去除敏感信息的错误
            client.close()
            raise CollectError(f"{device.name} SSH 连接失败：{type(exc).__name__}") from exc
        self._client = client
        self._read_until_prompt(settle=0.8)  # 丢弃登录横幅与首个提示符
        self._device = device
        self._closed = False

    def _read_until_prompt(self, settle: float = 1.2, limit: int = 2_000_000) -> str:
        channel = self._channel
        chunks: list[str] = []
        received = 0
        idle_since = time.monotonic()
        while received < limit:
            if channel.recv_ready():
                data = channel.recv(65535)
                if not data:
                    break
                received += len(data)
                chunks.append(data.decode("utf-8", "replace"))
                idle_since = time.monotonic()
                text = "".join(chunks)
                if self._prompt.match(_ANSI.sub("", text.strip().splitlines()[-1] if text.strip() else "")):
                    return _ANSI.sub("", text)
                continue
            if channel.closed:
                break
            if time.monotonic() - idle_since > settle and chunks:
                break
            time.sleep(0.05)
        return _ANSI.sub("", "".join(chunks))

    def run(self, command: str) -> str:
        if self._closed:
            raise CollectError("会话已关闭")
        self._channel.send(command + "\n")
        text = self._read_until_prompt()
        lines = [line for line in text.replace("\r", "").split("\n")]
        # 去掉命令回显行与最后的提示符行
        while lines and not lines[0].strip():
            lines.pop(0)
        if lines and lines[0].strip().startswith(command.strip()[:20]):
            lines.pop(0)
        if lines and _PROMPT.match(lines[-1]):
            lines.pop()
        return "\n".join(lines).strip()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._channel.close()
            self._client.close()
        except Exception:  # noqa: BLE001 - 关闭失败不影响结果
            log.debug("关闭 SSH 会话失败", exc_info=True)


TransportFactory = Callable[[Device], Transport]


def _default_factory(device: Device) -> Transport:
    if device.protocol != "ssh":
        raise CollectError(f"{device.name} 只支持 SSH 采集，清单里写的是 {device.protocol}")
    return SSHTransport(device)


def collect_device(
    device: Device,
    intents: Iterable[str],
    commands_cfg: dict[str, Any],
    transport_factory: TransportFactory | None = None,
) -> dict[str, Any]:
    """采集单台设备；任何一条命令不在只读白名单内都整台跳过。"""
    factory = transport_factory or _default_factory
    vendor = device.vendor or str(commands_cfg.get("default_vendor", "huawei"))
    collected: dict[str, Any] = {
        "name": device.name,
        "vendor": vendor,
        "collection_status": "failed",
        "collected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "intents": {},
    }

    plan: list[tuple[str, list[str]]] = []
    for intent in intents:
        commands = intent_commands(intent, vendor, commands_cfg)
        if not commands:
            collected["intents"][intent] = {"raw": "", "status": "skipped: 该厂商无此意图或不含接口参数"}
            continue
        for command in commands:
            verdict = safecheck.check(command, vendor)
            if not verdict.get("safe"):
                raise CollectError(f"{device.name} 的命令未通过只读校验：{command}（{verdict.get('reason')}）")
        plan.append((intent, commands))

    if device.paging_off and vendor in PAGING_COMMANDS:
        plan.insert(0, ("_paging", [PAGING_COMMANDS[vendor]]))
        collected["paging_off"] = True

    transport = None
    try:
        transport = factory(device)
        for intent, commands in plan:
            parts = []
            for command in commands:
                parts.append(transport.run(command))
            if intent == "_paging":
                continue
            text = "\n".join(part for part in parts if part)
            collected["intents"][intent] = {"raw": text, "status": "ok" if text else "empty"}
        collected["collection_status"] = "ok"
    except CollectError:
        raise CollectError
    except Exception as exc:  # noqa: BLE001 - 单台失败不影响整体
        log.warning("设备 %s 采集失败：%s", device.name, type(exc).__name__)
        collected["intents"] = {intent: {"raw": "", "status": f"failed: {type(exc).__name__}"} for intent, _ in plan}
    finally:
        if transport is not None:
            transport.close()
    return collected


def collect_devices(
    devices: list[Device],
    intents: Iterable[str],
    commands_cfg: dict[str, Any],
    transport_factory: TransportFactory | None = None,
) -> dict[str, Any]:
    """批量采集，返回可直接交给 :func:`nat.evidence.parse_device_output` 的结构。"""
    wanted = [intent for intent in intents if intent in SUPPORTED_INTENTS]
    if not wanted:
        raise CollectError(f"采集意图为空或不受支持：{', '.join(sorted(SUPPORTED_INTENTS))}")
    result: dict[str, Any] = {"devices": {}}
    for device in devices:
        if not device.enabled:
            log.info("设备 %s 已在清单中禁用（enable=false），跳过采集", device.name)
            continue
        info = collect_device(device, wanted, commands_cfg, transport_factory)
        result["devices"][device.name] = info
        log.info("设备 %s 采集完成：%s（意图 %d 个）", device.name, info["collection_status"], len(info["intents"]))
    return result