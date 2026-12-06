"""API Key 管理：环境变量 > 本地密钥文件 > 运行时交互询问。

约定：
- 环境变量：``NAT_DEEPSEEK_API_KEY`` / ``NAT_QWEN_API_KEY`` / ``NAT_KIMI_API_KEY``
- 本地文件：``config/secrets.local.json``（已加入 .gitignore，权限尽量 0600）
- 展示一律走 :func:`mask_key`，日志/审计/页面都不得出现完整 key

本模块不发起任何网络请求。
"""

from __future__ import annotations

import getpass
import json
import logging
import os
import sys
from pathlib import Path
from typing import Callable

logger = logging.getLogger(__name__)

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
SECRETS_NAME = "secrets.local.json"

# provider 名 -> 环境变量名。新增 provider 时在此登记。
PROVIDER_ENV = {
    "deepseek": "NAT_DEEPSEEK_API_KEY",
    "qwen": "NAT_QWEN_API_KEY",
    "kimi": "NAT_KIMI_API_KEY",
    "openai": "NAT_OPENAI_API_KEY",
    "anthropic": "NAT_ANTHROPIC_API_KEY",
    # Bedrock 走官方 bearer token 环境变量，便于复用 AWS 侧既有凭据
    "bedrock": "AWS_BEARER_TOKEN_BEDROCK",
}


def env_name(name: str) -> str:
    """provider 名对应的环境变量名（页面展示与兜底提示共用）。"""
    return PROVIDER_ENV.get(name, f"NAT_{name.upper()}_API_KEY")


def env_available(name: str) -> bool:
    """该 provider 的环境变量是否已设置（只返回布尔值，绝不返回取值）。"""
    return bool(os.environ.get(env_name(name), "").strip())


def mask_key(key: str) -> str:
    """只保留前 4 位与后 2 位，其余用 * 覆盖。"""
    key = (key or "").strip()
    if not key:
        return "（未配置）"
    if len(key) <= 6:
        return "*" * len(key)
    return f"{key[:4]}****{key[-2:]}"


def secrets_path(path: str | Path | None = None) -> Path:
    return Path(path) if path else CONFIG_DIR / SECRETS_NAME


def load_secrets(path: str | Path | None = None) -> dict[str, str]:
    """读取本地密钥文件；文件缺失或格式错误返回空字典，不抛异常。"""
    target = secrets_path(path)
    if not target.exists():
        return {}
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("本地密钥文件无法读取，已忽略：%s", exc)
        return {}
    providers = payload.get("providers") if isinstance(payload, dict) else None
    if not isinstance(providers, dict):
        providers = payload if isinstance(payload, dict) else {}
    result: dict[str, str] = {}
    for name, value in providers.items():
        if isinstance(value, dict):
            value = value.get("api_key")
        if isinstance(value, str) and value.strip():
            result[str(name).strip().lower()] = value.strip()
    return result


def save_secrets(mapping: dict[str, str], path: str | Path | None = None) -> Path:
    """写入本地密钥文件；尽量收紧权限（Windows 上 chmod 基本无效，需依赖用户目录权限）。"""
    target = secrets_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"providers": {name: {"api_key": key} for name, key in mapping.items() if key}}
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError as exc:  # Windows 上常见，不影响功能
        logger.debug("chmod 失败（可忽略）：%s", exc)
    return target


def resolve_keys(names: list[str], path: str | Path | None = None) -> dict[str, str]:
    """按 环境变量 > 本地文件 的优先级解析 key；返回 name -> key（缺失的不出现在字典里）。"""
    stored = load_secrets(path)
    result: dict[str, str] = {}
    for name in names:
        env_name = PROVIDER_ENV.get(name, f"NAT_{name.upper()}_API_KEY")
        value = os.environ.get(env_name, "").strip() or stored.get(name, "")
        if value:
            result[name] = value
    return result


def _read_hidden(prompt: str) -> str:
    """优先隐藏输入；非交互环境（无 tty）退回普通 input。"""
    try:
        if sys.stdin and sys.stdin.isatty():
            return getpass.getpass(prompt)
    except (EOFError, OSError):
        pass
    try:
        return input(prompt)
    except EOFError:
        return ""


def prompt_for_keys(
    names: list[str],
    path: str | Path | None = None,
    input_fn: Callable[[str], str] | None = None,
    save: bool = True,
) -> dict[str, str]:
    """逐家询问 API Key，直接回车表示跳过该家；返回本次录入的 key。"""
    read = input_fn or _read_hidden
    entered: dict[str, str] = {}
    for name in names:
        label = PROVIDER_ENV.get(name, name.upper()).replace("NAT_", "").replace("_API_KEY", "")
        try:
            raw = read(f"请输入 {label} 的 API Key（直接回车跳过，输入不回显）：")
        except EOFError:
            break
        value = (raw or "").strip()
        if not value:
            logger.info("%s 已跳过，该角色将走规则兜底", label)
            continue
        entered[name] = value
        logger.info("%s key 已录入：%s", label, mask_key(value))
    if entered and save:
        existing = load_secrets(path)
        existing.update(entered)
        target = save_secrets(existing, path)
        logger.info("已保存 %d 个 key 到 %s（仅本地，已 gitignore）", len(entered), target)
    return entered


def summary(keys: dict[str, str], names: list[str] | None = None) -> str:
    """生成脱敏摘要，用于启动提示/页面展示/README 示例。"""
    order = names or list(keys)
    parts = []
    for name in order:
        parts.append(f"{name}={mask_key(keys.get(name, ''))}")
    return "，".join(parts)