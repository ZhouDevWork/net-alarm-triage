"""WebUI 的后端接口实现。

接口分两类：
- 只读分析（告警/命令/模型设置）：上传内容只在本次请求内解析，不落盘；
- 设备采集（v26.1 起）：读取本地设备清单，SSH 执行**命令目录内的只读命令**后立即断开，
  不保存、不修改任何设备配置；清单中的密码永不回传给前端。
"""

from __future__ import annotations

import io
import json
import logging
import re
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import __version__, auth, collect, limits as limits_mod, llm, models, orchestrator, safecheck, secrets
from ..agents import safecheck_agent

log = logging.getLogger("nat.web")

MAX_COMMAND_LEN = 256

#: 内置 provider：前端显示"内置"标记，仍允许改 Key/Base URL，但不提供一键删除
BUILTIN_PROVIDERS = ("deepseek", "qwen", "kimi")

#: 第三方提供商目录（页签一的下拉数据）。默认值只用于引导用户，
#: 保存后以 models.json 为准；protocol 暂未实现的厂商会标记 supported=False。
PROVIDER_CATALOG = (
    {
        "id": "openai",
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4.1-mini",
        "protocol": "openai",
        "env_hint": "",
    },
    {
        "id": "anthropic",
        "label": "Anthropic",
        "base_url": "https://api.anthropic.com/v1",
        "model": "claude-sonnet-4-5",
        "protocol": "anthropic",
        "env_hint": "",
    },
    {
        "id": "kimi",
        "label": "Kimi（Moonshot）",
        "base_url": "https://api.moonshot.cn/v1",
        "model": "kimi-k3.1-pro",
        "protocol": "openai",
        "env_hint": "",
    },
    {
        "id": "qwen",
        "label": "通义千问（DashScope）",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen3.8-max-0902",
        "protocol": "openai",
        "env_hint": "",
    },
    {
        "id": "deepseek",
        "label": "DeepSeek",
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "protocol": "openai",
        "env_hint": "",
    },
    {
        "id": "bedrock",
        "label": "Amazon Bedrock",
        "base_url": "https://bedrock-runtime.us-east-1.amazonaws.com",
        "model": "us.amazon.nova-pro-v1:0",
        "protocol": "bedrock",
        "env_hint": "AWS_REGION / AWS_DEFAULT_REGION 可覆盖地址与区域；留空密钥时使用 AWS_BEARER_TOKEN_BEDROCK",
    },
)

#: 自定义 provider 标识：小写字母开头，2–32 位，只含字母/数字/下划线/连字符。
#: 限制字符集是为了能安全映射到环境变量 NAT_<NAME>_API_KEY，并避免审计字段混乱。
_PROVIDER_NAME_RE = re.compile(r"^[a-z][a-z0-9_\-]{1,31}$")


@dataclass
class Settings:
    """运行时设置；测试可注入临时路径并关闭模型调用。"""

    models_path: Path
    secrets_path: Path
    rules_path: Path | None = None
    commands_path: Path | None = None
    allow_llm: bool = True
    allow_sensitive: bool = False
    inventory_path: Path | None = None
    changelog_path: Path | None = None
    limits_path: Path | None = None
    #: 内存会话表；未注入时自动创建（密码取 NAT_ADMIN_PASSWORD，缺失则首启随机生成）
    auth: auth.SessionStore | None = None

    def __post_init__(self) -> None:
        if self.auth is None:
            self.auth = auth.SessionStore()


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


def _limits(settings: Settings) -> limits_mod.Limits:
    """读取输入规模阈值；配置异常时回退代码内默认值，不阻断分析。"""
    return limits_mod.load_limits(settings.limits_path)


def _alarm_list(payload: dict[str, Any]) -> list[Any]:
    """归一告警数组：与命令行共用 models.extract_alarm_items，避免两套判定。"""
    try:
        return models.extract_alarm_items(payload)
    except models.InputError as exc:
        raise ApiError(str(exc)) from exc


def handle_analyze(payload: Any, settings: Settings) -> dict[str, Any]:
    """POST /api/analyze：跑完整四 Agent 链路，返回简报/报告/审计摘要。"""
    body = _require_object(payload, "请求体")
    alarms = _alarm_list(body)
    limit = _limits(settings)
    if len(alarms) > limit.max_alarms:
        raise ApiError(
            f"告警条数 {len(alarms)} 超过单批上限 {limit.max_alarms}，请分批分析"
            "（阈值见 config/limits.json）"
        )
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
            limits=limit,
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
                "protocol": cfg.protocol,
                "retry": cfg.retry,
                "temperature": cfg.temperature,
                "env_name": secrets.env_name(name),
                "env_available": secrets.env_available(name),
                "supported": cfg.protocol in llm.SUPPORTED_PROTOCOLS,
                "has_key": bool(keys.get(name)),
                "masked_key": secrets.mask_key(keys.get(name, "")),
                "builtin": name in BUILTIN_PROVIDERS,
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
            "protocol": "openai",
            "retry": "default",
        },
        "usable": any(
            keys.get(name) and cfg.protocol in llm.SUPPORTED_PROTOCOLS
            for name, cfg in registry.providers.items()
        ),
    }


def handle_models_catalog(settings: Settings) -> dict[str, Any]:
    """GET /api/models/catalog：第三方厂商目录（含环境变量检测结果，不含任何密钥）。"""
    vendors = []
    for item in PROVIDER_CATALOG:
        vendor = dict(item)
        vendor["env_name"] = secrets.env_name(vendor["id"])
        vendor["env_available"] = secrets.env_available(vendor["id"])
        vendor["supported"] = vendor["protocol"] in llm.SUPPORTED_PROTOCOLS
        vendors.append(vendor)
    return {"vendors": vendors}


def handle_models_catalog_fetch(payload: Any, settings: Settings) -> dict[str, Any]:
    """POST /api/models/catalog：按已保存 provider 的地址与密钥拉取模型目录。

    只接受已保存的 provider（避免用任意 URL 发起服务端请求），失败不影响配置保存。
    """
    body = _require_object(payload, "请求体")
    name = str(body.get("name", "")).strip().lower()
    if not name:
        raise ApiError("缺少 name 字段")
    registry = _registry(settings)
    provider = registry.providers.get(name)
    if provider is None:
        raise ApiError(f"provider 尚未保存：{name}（请先保存地址与密钥，再拉取模型目录）")
    if provider.protocol not in llm.SUPPORTED_PROTOCOLS:
        raise ApiError(f"协议 {provider.protocol} 暂未支持模型目录")
    key = _keys(settings, registry).get(name, "")
    if not key:
        raise ApiError("未配置 API Key，无法拉取模型目录", 400)
    try:
        models = llm.fetch_models(provider.base_url, key)
    except llm.LLMError as exc:
        raise ApiError(exc.message[:300], 502) from exc
    return {"provider": name, "base_url": provider.base_url, "models": models, "count": len(models)}


def _read_models_payload(settings: Settings) -> dict[str, Any]:
    """读取 models.json 原文（保留 _comment 等自定义字段），失败转 ApiError。"""
    try:
        payload = json.loads(settings.models_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ApiError("模型注册表无法读取，未做修改", 500) from exc
    if not isinstance(payload, dict):
        raise ApiError("模型注册表格式错误，未做修改", 500)
    return payload


def _write_models_payload(settings: Settings, payload: dict[str, Any]) -> None:
    """先整体校验再落盘：任何引用不存在的 provider 都不会写坏配置文件。"""
    try:
        llm.registry_from_payload(payload)
    except llm.LLMError as exc:
        raise ApiError(f"模型注册表不合法：{exc}") from exc
    settings.models_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def _check_api_key(name: str, api_key: str) -> None:
    """Key 的格式校验：不限制前缀，只挡空白与超长，避免被日志/JSON 撑爆。"""
    if len(api_key) > 512 or any(ch.isspace() for ch in api_key):
        raise ApiError(f"{name} 的 key 格式不合法（不允许空白，长度 ≤512）")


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
    if action == "save_provider":
        # 新增/编辑自定义模型服务：name 是稳定标识，base_url/model 才是可变的
        name = str(body.get("name", "")).strip().lower()
        if not _PROVIDER_NAME_RE.match(name):
            raise ApiError("provider 标识只能是 2–32 位小写字母、数字、下划线或连字符，且以字母开头")
        base_url = str(body.get("base_url", "")).strip()
        if not base_url.startswith(("http://", "https://")):
            raise ApiError("Base URL 必须以 http:// 或 https:// 开头")
        model = str(body.get("model", "")).strip()
        if not model:
            raise ApiError("模型名不能为空")
        label = str(body.get("label", "")).strip() or name
        if len(label) > 40:
            raise ApiError("显示名称过长（≤40 字）")
        protocol = str(body.get("protocol") or "openai").strip().lower()
        if protocol not in llm.PROTOCOLS:
            raise ApiError(f"不支持的协议：{protocol}（可选 {', '.join(llm.PROTOCOLS)}）")
        current = _read_models_payload(settings)
        providers = current.get("providers")
        if not isinstance(providers, dict):
            raise ApiError("模型注册表缺少 providers，未做修改", 500)
        existing = providers.get(name)
        if not isinstance(existing, dict):
            existing = {}
        retry_raw = body.get("retry")
        retry = (
            str(retry_raw).strip().lower()
            if retry_raw not in (None, "")
            else str(existing.get("retry") or "default").strip().lower()
        )
        if retry not in llm.RETRY_POLICIES:
            raise ApiError(f"不支持的重试策略：{retry}（可选 {', '.join(llm.RETRY_POLICIES)}）")
        raw_temp = body.get("temperature")
        temperature: float | None = None
        if raw_temp not in (None, ""):
            try:
                temperature = float(raw_temp)
            except (TypeError, ValueError):
                raise ApiError("temperature 必须是数字") from None
            if not 0 <= temperature <= 2:
                raise ApiError("temperature 需在 0–2 之间")
        elif existing.get("temperature") is not None:
            # 编辑时未提交 temperature 视为「保持原值」，避免静默丢失配置
            try:
                temperature = float(existing["temperature"])
            except (TypeError, ValueError):
                temperature = None
        api_key = str(body.get("api_key", "") or "").strip()
        if api_key:
            _check_api_key(name, api_key)  # 先校验 Key，避免配置已写、Key 写失败

        created = name not in providers
        entry: dict[str, Any] = {
            "label": label,
            "base_url": base_url,
            "model": model,
            "protocol": protocol,
            "retry": retry,
        }
        if temperature is not None:
            entry["temperature"] = temperature
        providers[name] = entry
        _write_models_payload(settings, current)
        if api_key:
            merged = secrets.load_secrets(settings.secrets_path)
            merged[name] = api_key
            secrets.save_secrets(merged, settings.secrets_path)
        return {
            "saved": name,
            "created": created,
            "label": label,
            "has_key": api_key or name in secrets.load_secrets(settings.secrets_path),
        }
    if action == "delete_provider":
        name = str(body.get("name", "")).strip().lower()
        current = _read_models_payload(settings)
        providers = current.get("providers") or {}
        if name not in providers:
            raise ApiError(f"provider 不存在：{name}")
        roles = current.get("roles") or {}
        used = [
            role
            for role, binding in roles.items()
            if isinstance(binding, dict)
            and (binding.get("primary") == name or binding.get("fallback") == name)
        ]
        if used:
            raise ApiError(f"该模型正被角色 {'、'.join(sorted(used))} 使用，请先改绑其它模型")
        providers.pop(name)
        _write_models_payload(settings, current)
        merged = secrets.load_secrets(settings.secrets_path)
        if merged.pop(name, None) is not None:
            secrets.save_secrets(merged, settings.secrets_path)
        return {"deleted": name, "remaining": sorted(providers)}
    if action == "save_roles":
        raw = body.get("roles")
        if not isinstance(raw, dict) or not raw:
            raise ApiError("roles 必须是非空对象")
        current = _read_models_payload(settings)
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
        _write_models_payload(settings, current)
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

def _commands_config(settings: Settings):
    """读命令目录；采集与报告共用同一份，保证只执行目录内只读命令。"""
    from .. import pipeline

    try:
        return pipeline.load_commands(settings.commands_path)
    except Exception as exc:  # noqa: BLE001 - 规则/命令目录错误统一转接口错误
        raise ApiError(f"命令目录不可用：{exc}", 500) from exc


# ---------- v26.1 设备采集与版本历史 ----------

#: 默认采集意图（命令全部来自 config/commands.json，只读）
DEFAULT_COLLECT_INTENTS = [
    "interface_status",
    "device_health",
    "cpu_memory",
    "memory_usage",
    "logbuffer",
]


def _package_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _inventory_path(settings: Settings) -> Path:
    return settings.inventory_path or (_package_root() / "config" / "devices.local.json")


def _changelog_path(settings: Settings) -> Path:
    return settings.changelog_path or (_package_root() / "CHANGELOG.md")


def handle_version(settings: Settings) -> dict[str, Any]:
    """GET /api/version：页面标题与页脚显示版本号（无需登录）。"""
    return {"version": __version__, "title": "网络告警根因分析 Agent"}


def handle_login(payload: Any, settings: Settings, client_ip: str = "") -> dict[str, Any]:
    """POST /api/login：校验本机密码并签发内存会话。

    返回的 token 由 server 层写入 HttpOnly Cookie，响应体里会被移除，避免脚本读取。
    """
    body = _require_object(payload, "请求体")
    password = str(body.get("password", "") or "")
    if not password:
        raise ApiError("请输入密码", 400)
    try:
        ok = settings.auth.verify_password(password, client_ip)
    except auth.AuthError as exc:
        raise ApiError(exc.message, exc.status) from exc
    if not ok:
        log.warning("登录失败（来源 %s）", client_ip or "unknown")
        raise ApiError("密码错误", 401)
    token, expires_at = settings.auth.create_session()
    settings.auth.cleanup()
    log.info("登录成功（来源 %s，会话数 %d）", client_ip or "unknown", len(settings.auth))
    return {"ok": True, "token": token, "expires_at": expires_at, "expires_in": settings.auth.ttl}


def handle_logout(_payload: Any, settings: Settings) -> dict[str, Any]:
    """POST /api/logout：注销当前会话；server 层负责清 Cookie。"""
    return {"ok": True}


def _load_devices(settings: Settings) -> list:
    """读设备清单；错误信息只给相对路径，不把绝对路径回传给浏览器。"""
    path = _inventory_path(settings)
    if not path.is_file():
        raise ApiError(
            "设备清单不存在：config/devices.local.json。请复制 config/devices.example.json 后填写"
            "（该文件已被 .gitignore 忽略，不会进 git）"
        )
    try:
        return collect.load_inventory(path)
    except collect.CollectError as exc:
        raise ApiError(str(exc).replace(str(path), path.name)) from exc


def handle_inventory(settings: Settings) -> dict[str, Any]:
    """GET /api/inventory：只返回可展示字段，密码/token 一律不出后端。"""
    path = _inventory_path(settings)
    devices = _load_devices(settings)
    return {
        "path": path.name,
        "devices": [
            {
                "name": device.name,
                "host": device.host,
                "port": device.port,
                "vendor": device.vendor or "huawei",
                "protocol": device.protocol,
                "has_password": bool(device.password),
                "enabled": device.enabled,
            }
            for device in devices
        ],
        "intents": DEFAULT_COLLECT_INTENTS,
    }


def handle_collect(payload: Any, settings: Settings) -> dict[str, Any]:
    """POST /api/collect：按清单 SSH 采集只读回显，返回可直接用于分析的 devices 结构。

    请求体：{"devices": ["Core-SW-01"], "intents": ["interface_status"], "paging_off": false}
    省略 devices 表示采全部；省略 intents 用默认三项。
    """
    body = _require_object(payload, "请求体")
    names = body.get("devices") or []
    if not isinstance(names, list) or any(not isinstance(item, str) for item in names):
        raise ApiError("devices 必须是字符串数组")

    intents = body.get("intents") or DEFAULT_COLLECT_INTENTS
    if not isinstance(intents, list) or any(not isinstance(item, str) for item in intents):
        raise ApiError("intents 必须是字符串数组")
    unknown = [item for item in intents if item not in collect.SUPPORTED_INTENTS]
    if unknown:
        raise ApiError(f"不支持的采集意图：{', '.join(unknown)}")

    devices = _load_devices(settings)
    disabled = [device.name for device in devices if not device.enabled]
    devices = [device for device in devices if device.enabled]

    if names:
        wanted = set(names)
        devices = [device for device in devices if device.name in wanted]
        if not devices:
            hint = f"（已禁用：{', '.join(sorted(disabled))}）" if disabled else ""
            raise ApiError(f"清单里没有可采集的匹配设备{hint}")

    if body.get("paging_off"):
        for device in devices:
            device.paging_off = True

    try:
        commands_cfg = _commands_config(settings)
        devices_payload = collect.collect_devices(devices, intents, commands_cfg)
    except collect.CollectError as exc:
        raise ApiError(f"采集失败：{exc}") from exc

    summary = [
        {
            "name": name,
            "status": info["collection_status"],
            "intents": len(info["intents"]),
        }
        for name, info in devices_payload["devices"].items()
    ]
    return {"devices": devices_payload, "summary": summary, "disabled": disabled}


def handle_changelog(settings: Settings) -> dict[str, Any]:
    """GET /api/changelog：返回版本更新记录（纯文本，前端只渲染标题与列表）。"""
    path = _changelog_path(settings)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ApiError(f"读取版本记录失败：{exc.__class__.__name__}", 500) from exc
    except UnicodeDecodeError as exc:
        raise ApiError("版本记录不是 UTF-8 编码", 500) from exc
    return {"version": __version__, "text": text}
