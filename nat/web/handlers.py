"""WebUI 的后端接口实现。

全部接口都是“只读分析 + 本地配置”：
- 不接收设备连接信息，不提供任何命令执行入口；
- 上传内容只在本次请求内解析，不落盘；
- 返回的错误信息经过包装，不暴露绝对路径与调用栈。
"""

from __future__ import annotations

import io
import json
import logging
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import llm, orchestrator, safecheck, secrets
from ..agents import safecheck_agent

log = logging.getLogger("nat.web")

MAX_COMMAND_LEN = 256


@dataclass
class Settings:
    """运行时设置；测试可注入临时路径并关闭模型调用。"""

    models_path: Path
    secrets_path: Path
    rules_path: Path | None = None
    commands_path: Path | None = None
    allow_llm: bool = True
    allow_sensitive: bool = False


class ApiError(Exception):
    """带 HTTP 状态码的接口错误；server 层统一转 JSON，不抛栈。"""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def _registry(settings: Settings) -> llm.Registry:
    try:
        return llm.load_registry(settings.models_path)
    except llm.LLMError as exc:
        raise ApiError(f"模型注册表不可用：{exc}", 500) from exc


def _keys(settings: Settings, registry: llm.Registry) -> dict[str, str]:
    return secrets.resolve_keys(list(registry.providers), settings.secrets_path)


def _client(settings: Settings) -> llm.LLMClient | None:
    if not settings.allow_llm:
        return None
    registry = _registry(settings)
    keys = _keys(settings, registry)
    client = llm.LLMClient(registry, keys)
    return client if client.usable else None


def _require_object(payload: Any, name: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ApiError(f"{name} 必须是 JSON 对象")
    return payload


def _alarm_list(payload: dict[str, Any]) -> list[Any]:
    alarms = payload.get("alarms")
    if alarms is None:
        raise ApiError("缺少 alarms 字段")
    if isinstance(alarms, dict):  # 兼容 {"alarms": {"alarms": [...]}} 的二次包装
        inner = alarms.get("alarms")
        if inner is not None:
            alarms = inner
    if not isinstance(alarms, list):
        raise ApiError("alarms 必须是数组或 {\"alarms\": [...]} 对象")
    return alarms


def handle_analyze(payload: Any, settings: Settings) -> dict[str, Any]:
    """POST /api/analyze：跑完整四 Agent 链路，返回简报/报告/审计摘要。"""
    body = _require_object(payload, "请求体")
    alarms = _alarm_list(body)
    meta = body.get("meta") or None
    devices = body.get("devices") or None
    client = _client(settings)
    try:
        result = orchestrator.run(
            alarms,
            meta,
            devices,
            rule_path=settings.rules_path,
            command_path=settings.commands_path,
            client=client,
            use_llm=client is not None,
            allow_sensitive=settings.allow_sensitive,
        )
    except ValueError as exc:  # InputError/解析错误
        raise ApiError(f"输入不合法：{exc}") from exc
    except RuntimeError as exc:  # RulesError 等规则错误
        raise ApiError(f"规则/配置错误：{exc}", 500) from exc

    groups = []
    for analysis in result.analyses:
        group_id = analysis.group.group_id
        groups.append(
            {
                "group_id": group_id,
                "name": analysis.group.name,
                "category": analysis.group.category,
                "devices": sorted(analysis.group.devices),
                "brief": result.briefs.get(group_id, ""),
                "report": result.reports.get(group_id, ""),
            }
        )
    return {
        "status": result.contract.get("status", ""),
        "reason": result.contract.get("reason", ""),
        "models": result.models,
        "groups": groups,
        "audit": {
            "dropped": result.route_result.dropped,
            "rejected": result.route_result.audit,
            "steps": result.audit.to_dict()["steps"],
            "command_checks": result.command_checks,
        },
    }


def handle_check_command(payload: Any, settings: Settings) -> dict[str, Any]:
    """POST /api/check-command：静态闸门优先，放行后才请模型补一句提示。"""
    body = _require_object(payload, "请求体")
    command = str(body.get("command", "")).strip()
    vendor = str(body.get("vendor", "")).strip()
    if not command:
        raise ApiError("缺少 command 字段")
    if len(command) > MAX_COMMAND_LEN:
        raise ApiError(f"命令过长（上限 {MAX_COMMAND_LEN} 字符）")

    verdict = safecheck.classify(command, vendor)
    annotated = False
    if verdict.get("safe"):
        client = _client(settings)
        if client is not None:
            try:
                enriched, outcome = safecheck_agent.check(
                    command, vendor, client=client, use_llm=True
                )
                if outcome.provider:
                    verdict = enriched
                    annotated = True
            except Exception as exc:  # noqa: BLE001 - 模型侧问题不能影响静态结论
                log.warning("模型补充说明失败，仅返回静态结论：%s", exc)
    verdict = dict(verdict)
    verdict["model_note"] = annotated
    return verdict


def handle_models_get(settings: Settings) -> dict[str, Any]:
    """GET /api/models：脱敏展示 provider、角色绑定与 key 是否已配置。"""
    registry = _registry(settings)
    keys = _keys(settings, registry)
    providers = []
    for name, cfg in registry.providers.items():
        providers.append(
            {
                "name": name,
                "label": cfg.label,
                "model": cfg.model,
                "base_url": cfg.base_url,
                "has_key": bool(keys.get(name)),
                "masked_key": secrets.mask_key(keys.get(name, "")),
            }
        )
    roles = {
        role: {"primary": binding.primary, "fallback": binding.fallback}
        for role, binding in registry.roles.items()
    }
    return {
        "providers": providers,
        "roles": roles,
        "defaults": {
            "timeout_seconds": registry.timeout,
            "retries": registry.retries,
            "temperature": registry.temperature,
        },
        "usable": any(keys.values()),
    }


def handle_models_save(payload: Any, settings: Settings) -> dict[str, Any]:
    """POST /api/models：保存 key 或角色绑定；先校验后落盘。"""
    body = _require_object(payload, "请求体")
    action = str(body.get("action", "")).strip()
    if action == "save_keys":
        raw = body.get("keys")
        if not isinstance(raw, dict):
            raise ApiError("keys 必须是对象")
        registry = _registry(settings)
        incoming: dict[str, str] = {}
        for name, value in raw.items():
            if name not in registry.providers:
                raise ApiError(f"未知 provider：{name}")
            text = str(value or "").strip()
            if text and (len(text) > 512 or any(ch.isspace() for ch in text)):
                raise ApiError(f"{name} 的 key 格式不合法（不允许空白，长度 ≤512）")
            if text:
                incoming[name] = text
        if not incoming:
            raise ApiError("没有可保存的 key（空值不会覆盖已有配置）")
        merged = secrets.load_secrets(settings.secrets_path)
        merged.update(incoming)
        secrets.save_secrets(merged, settings.secrets_path)
        masked = {name: secrets.mask_key(merged.get(name, "")) for name in registry.providers}
        return {
            "saved": sorted(incoming),
            "masked": masked,
            "summary": secrets.summary(merged, list(registry.providers)),
        }
    if action == "save_roles":
        raw = body.get("roles")
        if not isinstance(raw, dict) or not raw:
            raise ApiError("roles 必须是非空对象")
        try:
            current = json.loads(settings.models_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ApiError("模型注册表无法读取，未做修改", 500) from exc
        if not isinstance(current.get("roles"), dict):
            raise ApiError("模型注册表缺少 roles，未做修改", 500)
        for role, binding in raw.items():
            if not isinstance(binding, dict):
                raise ApiError(f"角色 {role} 的绑定必须是对象")
            # None 表示"没有备选"，不能变成字符串 "None"
            raw_fallback = binding.get("fallback")
            current["roles"][role] = {
                "primary": str(binding.get("primary", "")).strip(),
                "fallback": str(raw_fallback).strip() if raw_fallback else None,
            }
        try:
            llm.registry_from_payload(current)  # 先校验，失败不落盘
        except llm.LLMError as exc:
            raise ApiError(f"角色绑定不合法：{exc}") from exc
        settings.models_path.write_text(
            json.dumps(current, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        return {"saved": sorted(raw), "roles": current["roles"]}
    raise ApiError(f"不支持的 action：{action or '（空）'}")


def handle_selftest(settings: Settings) -> dict[str, Any]:
    """POST /api/selftest：跑内置 unittest，返回统计；页面据此显示“自检通过”。"""
    package_root = Path(__file__).resolve().parents[2]
    suite = unittest.defaultTestLoader.discover(str(package_root / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=0, stream=io.StringIO()).run(suite)
    return {
        "tests": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "ok": result.wasSuccessful(),
    }


def handle_sample(settings: Settings) -> dict[str, Any]:
    """GET /api/sample：返回仓库内样例，方便页面一键填充。"""
    package_root = Path(__file__).resolve().parents[2]
    sample_dir = package_root / "samples"

    def _read(name: str) -> Any:
        path = sample_dir / name
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    return {
        "alarms": _read("alarms.json"),
        "meta": _read("meta.json"),
        "devices": _read("device_output.json"),
    }