"""OpenAI 兼容 /chat/completions 适配层。

设计要点：
- 业务代码不感知具体厂商，统一走 ``call(role, system, user)``；
- 每个角色按注册表 ``primary → fallback`` 依次尝试，全部失败抛 ``NoProviderAvailable``，
  由调用方回退到规则引擎，主流程不阻断；
- 只做“取内容 + 清洗”，不解释业务；JSON 解析失败视为可重试错误；
- 密钥只从内存传入，不写日志、不进审计（审计只记 provider/model/耗时）。

已知局限：不流式、不计 token；单进程顺序调用（阶段二刻意保持简单）。
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLog
from .secrets import mask_key

logger = logging.getLogger(__name__)

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
MODELS_NAME = "models.json"
VALID_ROLES = ("router", "analyzer", "summarizer", "safecheck")
HTTP_TIMEOUT_DEFAULT = 25.0

#: 允许落盘的协议标识；当前只有 OpenAI 兼容协议真正接入了调用层，
#: 其余协议保留配置位，调用时跳过并回退规则引擎（不伪装成已支持）。
PROTOCOLS = ("openai", "anthropic", "gemini", "bedrock")
SUPPORTED_PROTOCOLS = frozenset({"openai"})

#: provider 级重试策略：default=跟随 models.json defaults.retries；
#: none=不重试；strong=在默认次数上加一次（最多 3 次）。
RETRY_POLICIES = ("default", "none", "strong")


class LLMError(RuntimeError):
    """单次模型调用失败；retryable 决定是否在同 provider 上重试。"""

    def __init__(self, message: str, retryable: bool = False, status: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.retryable = retryable
        self.status = status


class NoProviderAvailable(LLMError):
    """角色下所有 provider 都不可用。"""


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    label: str
    base_url: str
    model: str
    # 某些模型对 temperature 取值有硬限制（如 kimi-k3.1-pro 只接受 0 或 1.0，
    # 且不接受省略以外的中间值），因此允许按 provider 单独覆盖；
    # 为 None 时表示不发送该字段，由服务端决定默认值。
    temperature: float | None = None
    # 协议与重试策略是 v27 新增的配置位：协议暂未实现的 provider 不参与调用，
    # 避免把 OpenAI 报文发给不兼容的端点；重试策略决定同 provider 的重试次数。
    protocol: str = "openai"
    retry: str = "default"

    @property
    def endpoint(self) -> str:
        return self.base_url.rstrip("/") + "/chat/completions"


@dataclass(frozen=True)
class RoleBinding:
    primary: str
    fallback: str | None = None


@dataclass(frozen=True)
class Registry:
    providers: dict[str, ProviderConfig]
    roles: dict[str, RoleBinding]
    timeout: float = HTTP_TIMEOUT_DEFAULT
    retries: int = 1
    temperature: float = 0.2

    def chain(self, role: str) -> list[str]:
        binding = self.roles.get(role)
        if binding is None:
            raise LLMError(f"未注册的模型角色：{role}")
        names: list[str] = []
        for name in (binding.primary, binding.fallback):
            if name and name in self.providers and name not in names:
                names.append(name)
        return names

    def retries_for(self, name: str) -> int:
        """按 provider 的 retry 策略换算重试次数（不含首次尝试）。"""
        policy = self.providers[name].retry if name in self.providers else "default"
        if policy == "none":
            return 0
        if policy == "strong":
            return min(self.retries + 1, 3)
        return self.retries


@dataclass(frozen=True)
class LLMResult:
    text: str
    provider: str
    model: str
    latency_ms: int
    fallback_from: str | None = None


def load_registry(path: str | Path | None = None) -> Registry:
    """加载 config/models.json；缺字段/引用不存在的 provider 一律报错。"""
    target = Path(path) if path else CONFIG_DIR / MODELS_NAME
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise LLMError(f"模型注册表不存在：{target}") from exc
    except (OSError, ValueError) as exc:
        raise LLMError(f"模型注册表无法解析：{exc}") from exc

    return registry_from_payload(payload)


def registry_from_payload(payload: dict[str, Any]) -> Registry:
    """由已解析的 models.json 内容构建注册表（供 WebUI 保存前校验）。"""
    raw_providers = payload.get("providers")
    raw_roles = payload.get("roles")
    if not isinstance(raw_providers, dict) or not raw_providers:
        raise LLMError("models.json 缺少 providers")
    if not isinstance(raw_roles, dict) or not raw_roles:
        raise LLMError("models.json 缺少 roles")

    providers: dict[str, ProviderConfig] = {}
    for name, item in raw_providers.items():
        if not isinstance(item, dict):
            raise LLMError(f"provider {name} 配置必须是对象")
        base_url = str(item.get("base_url", "")).strip()
        model = str(item.get("model", "")).strip()
        # 允许用环境变量把某家指向聚合网关/代理，无需改动仓库内配置
        base_url = os.environ.get(f"NAT_{name.upper()}_BASE_URL", base_url).strip() or base_url
        model = os.environ.get(f"NAT_{name.upper()}_MODEL", model).strip() or model
        if not base_url.startswith(("http://", "https://")):
            raise LLMError(f"provider {name} 的 base_url 非法：{base_url!r}")
        if not model:
            raise LLMError(f"provider {name} 缺少 model")
        raw_temp = item.get("temperature")
        if raw_temp is not None and not isinstance(raw_temp, (int, float)):
            raise LLMError(f"provider {name} 的 temperature 必须是数字或 null")
        protocol = str(item.get("protocol") or "openai").strip().lower()
        if protocol not in PROTOCOLS:
            raise LLMError(f"provider {name} 的 protocol 非法：{protocol!r}（可选 {', '.join(PROTOCOLS)}）")
        retry = str(item.get("retry") or "default").strip().lower()
        if retry not in RETRY_POLICIES:
            raise LLMError(f"provider {name} 的 retry 非法：{retry!r}（可选 {', '.join(RETRY_POLICIES)}）")
        providers[name] = ProviderConfig(
            name=name,
            label=str(item.get("label", name)),
            base_url=base_url,
            model=model,
            temperature=float(raw_temp) if raw_temp is not None else None,
            protocol=protocol,
            retry=retry,
        )

    roles: dict[str, RoleBinding] = {}
    for role, item in raw_roles.items():
        if role not in VALID_ROLES:
            raise LLMError(f"未知角色：{role}")
        if not isinstance(item, dict):
            raise LLMError(f"角色 {role} 配置必须是对象")
        primary = str(item.get("primary", "")).strip()
        raw_fallback = item.get("fallback")
        # 注意：不能直接 str(None)，否则 "None" 会被当成 provider 名
        fallback = str(raw_fallback).strip() if raw_fallback else None
        if primary not in providers:
            raise LLMError(f"角色 {role} 的主模型 {primary!r} 未在 providers 中定义")
        if fallback is not None and fallback not in providers:
            raise LLMError(f"角色 {role} 的备选模型 {fallback!r} 未在 providers 中定义")
        roles[role] = RoleBinding(primary=primary, fallback=fallback)

    defaults = payload.get("defaults") or {}
    try:
        timeout = float(defaults.get("timeout_seconds", HTTP_TIMEOUT_DEFAULT))
        retries = int(defaults.get("retries", 1))
        temperature = float(defaults.get("temperature", 0.2))
    except (TypeError, ValueError) as exc:
        raise LLMError(f"models.json defaults 类型错误：{exc}") from exc
    if timeout <= 0 or retries < 0:
        raise LLMError("models.json defaults 非法：timeout_seconds 必须 >0，retries 必须 >=0")
    return Registry(
        providers=providers,
        roles=roles,
        timeout=timeout,
        retries=min(retries, 3),
        temperature=temperature,
    )


def extract_json(text: str) -> dict[str, Any]:
    """从模型输出里取第一个 JSON 对象；保留对 ```json 围栏的容错。"""
    raw = (text or "").strip()
    if raw.startswith("```"):
        lines = [line for line in raw.splitlines() if not line.strip().startswith("```")]
        raw = "\n".join(lines).strip()
    decoder = json.JSONDecoder()
    cursor = raw.find("{")
    if cursor == -1:
        raise LLMError("模型输出中没有 JSON 对象", retryable=True)
    last_error = ""
    while cursor != -1:
        try:
            payload, _ = decoder.raw_decode(raw[cursor:])
        except ValueError as exc:
            last_error = str(exc)
            cursor = raw.find("{", cursor + 1)
            continue
        if isinstance(payload, dict):
            return payload
        last_error = "解析结果不是对象"
        cursor = raw.find("{", cursor + 1)
    raise LLMError(f"模型输出 JSON 解析失败：{last_error or '未找到对象'}", retryable=True)


def _http_post(url: str, api_key: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    """默认传输实现：标准库 POST，遵循 OpenAI 兼容协议。"""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:200]
        except OSError:
            pass
        retryable = exc.code == 429 or 500 <= exc.code < 600
        raise LLMError(f"HTTP {exc.code}：{detail}", retryable=retryable, status=exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LLMError(f"网络错误：{exc}", retryable=True) from exc
    except ValueError as exc:
        raise LLMError(f"响应不是合法 JSON：{exc}", retryable=True) from exc


Transport = Callable[[str, str, dict[str, Any], float], dict[str, Any]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止跟随重定向：模型目录请求只打用户填写的地址，不跟着 Location 跳转。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 - 标准库签名
        return None


def fetch_models(base_url: str, api_key: str, timeout: float = 15.0) -> list[str]:
    """GET {base_url}/models 拉取模型目录（OpenAI 兼容协议）。

    只对 http(s) 地址生效；返回按字母排序的模型 ID 列表。错误信息不含密钥。
    该接口仅由本机已登录的管理页面调用，但仍禁止重定向以减少 SSRF 面。
    """
    if not base_url.startswith(("http://", "https://")):
        raise LLMError("模型目录地址必须以 http:// 或 https:// 开头")
    url = base_url.rstrip("/") + "/models"
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        },
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:160]
        except OSError:
            pass
        raise LLMError(f"拉取模型目录失败（HTTP {exc.code}）：{detail or exc.reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LLMError(f"拉取模型目录失败：{exc}") from exc
    except ValueError as exc:
        raise LLMError(f"模型目录响应不是合法 JSON：{exc}") from exc
    items = body.get("data") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise LLMError("模型目录响应缺少 data 列表")
    model_ids = sorted(
        {str(item.get("id")).strip() for item in items
         if isinstance(item, dict) and str(item.get("id") or "").strip()}
    )
    if not model_ids:
        raise LLMError("模型目录为空")
    return model_ids


class LLMClient:
    """按角色做“主 → 备 → 失败”的调用器；transport 可注入以便离线测试。"""

    def __init__(
        self,
        registry: Registry,
        keys: dict[str, str],
        transport: Transport | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.registry = registry
        self.keys = {name: key for name, key in keys.items() if key}
        self.transport: Transport = transport or _http_post
        self.audit = audit

    @property
    def usable(self) -> bool:
        """至少有一个「协议已接入且配了 key」的 provider 才值得尝试模型调用。"""
        return any(
            key and self.registry.providers[name].protocol in SUPPORTED_PROTOCOLS
            for name, key in self.keys.items()
            if name in self.registry.providers
        )

    def configured(self) -> dict[str, str]:
        """脱敏后的已配置 provider 摘要，用于启动提示。"""
        return {name: mask_key(self.keys.get(name, "")) for name in self.registry.providers}

    def _record(self, **fields: Any) -> None:
        if self.audit is not None:
            self.audit.add(**fields)

    def _invoke(
        self,
        provider: ProviderConfig,
        api_key: str,
        system: str,
        user: str,
        temperature: float | None,
    ) -> str:
        payload: dict[str, Any] = {
            "model": provider.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
        }
        # temperature 为 None 时不发送，避免部分模型（如 kimi-k3.1-pro）因取值受限直接 400
        if temperature is not None:
            payload["temperature"] = temperature
        body = self.transport(provider.endpoint, api_key, payload, self.registry.timeout)
        try:
            choice = (body.get("choices") or [])[0]
            content = choice["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("响应结构不符合 OpenAI 兼容格式", retryable=True) from exc
        if isinstance(content, list):
            content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
        text = (content or "").strip()
        if not text:
            raise LLMError("模型返回空内容", retryable=True)
        return text

    def probe(self, provider: str) -> tuple[bool, str, int]:
        """对单个 provider 发一条最小请求，验证 key 与地址是否可用。

        只做连通性验证，不进入业务逻辑；返回 (是否成功, 说明, 耗时毫秒)。
        错误信息已截断且不含 key。
        """
        cfg = self.registry.providers.get(provider)
        if cfg is None:
            return False, f"未注册的 provider：{provider}", 0
        if cfg.protocol not in SUPPORTED_PROTOCOLS:
            return False, f"协议 {cfg.protocol} 暂未支持", 0
        api_key = self.keys.get(provider, "")
        if not api_key:
            return False, "未配置 API Key", 0
        payload = {
            "model": cfg.model,
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 8,
            "stream": False,
        }
        # 探针与真实调用保持一致：provider 显式配置了 temperature 才发送
        if cfg.temperature is not None:
            payload["temperature"] = cfg.temperature
        started = time.monotonic()
        try:
            body = self.transport(cfg.endpoint, api_key, payload, self.registry.timeout)
        except LLMError as exc:
            return False, str(exc)[:120], int((time.monotonic() - started) * 1000)
        except Exception as exc:  # noqa: BLE001 - 探针不抛异常给 CLI
            return False, f"{type(exc).__name__}: {str(exc)[:100]}", int((time.monotonic() - started) * 1000)
        latency = int((time.monotonic() - started) * 1000)
        if not isinstance(body, dict) or not body.get("choices"):
            return False, "响应缺少 choices 字段", latency
        return True, "连通", latency

    def call(
        self,
        role: str,
        system: str,
        user: str,
        temperature: float | None = None,
        step: str | None = None,
        group_id: str | None = None,
    ) -> LLMResult:
        chain = self.registry.chain(role)
        temp = self.registry.temperature if temperature is None else temperature
        errors: list[str] = []
        fallback_from: str | None = None
        for name in chain:
            key = self.keys.get(name, "")
            provider = self.registry.providers[name]
            if not key:
                errors.append(f"{name} 未配置 key")
                self._record(step=step, role=role, provider=name, model=provider.model,
                             attempt=0, rule_fallback=True, error="未配置 key", group_id=group_id)
                continue
            if provider.protocol not in SUPPORTED_PROTOCOLS:
                # 协议位已保存但调用层暂未实现：直接跳过，由后续 provider 或规则引擎接手
                errors.append(f"{name} 协议 {provider.protocol} 暂未支持")
                self._record(step=step, role=role, provider=name, model=provider.model,
                             attempt=0, rule_fallback=True,
                             error=f"协议 {provider.protocol} 暂未支持", group_id=group_id)
                continue
            effective_temp = provider.temperature if provider.temperature is not None else temp
            omit_temperature = False
            retries = self.registry.retries_for(name)
            for attempt in range(1, retries + 2):
                started = time.monotonic()
                try:
                    text = self._invoke(
                        provider, key, system, user,
                        None if omit_temperature else effective_temp,
                    )
                except LLMError as exc:
                    elapsed = int((time.monotonic() - started) * 1000)
                    self._record(step=step, role=role, provider=name, model=provider.model,
                                 latency_ms=elapsed, fallback_from=fallback_from, attempt=attempt,
                                 error=exc.message[:120], group_id=group_id)
                    errors.append(f"{name}: {exc.message[:80]}")
                    # 有些模型只接受特定 temperature（如 0/1.0），命中 400 时去掉该字段重试一次，
                    # 比直接降级到备选模型更省时
                    if (exc.status == 400 and "temperature" in exc.message.lower()
                            and not omit_temperature and effective_temp is not None):
                        omit_temperature = True
                        continue
                    if exc.retryable and attempt <= retries:
                        # 简单指数退避：0.5s、1s…，上限 2s；只对 429/5xx/网络等可重试错误生效
                        delay = min(0.5 * (2 ** (attempt - 1)), 2.0)
                        logger.warning(
                            "模型调用可重试错误（provider=%s attempt=%d/%d）：%s；%.1fs 后重试",
                            name, attempt, retries, exc.message[:120], delay,
                        )
                        time.sleep(delay)
                        continue
                    break
                except Exception as exc:  # noqa: BLE001 - 传输/解析层的非预期异常也要可回退
                    # 例如注入的 transport 抛 RuntimeError、socket 层异常等：
                    # 统一包装成可重试错误，避免一个 provider 的异常击穿整个分析流程。
                    elapsed = int((time.monotonic() - started) * 1000)
                    message = f"{type(exc).__name__}: {str(exc)[:100]}"
                    self._record(step=step, role=role, provider=name, model=provider.model,
                                 latency_ms=elapsed, fallback_from=fallback_from, attempt=attempt,
                                 error=message, group_id=group_id)
                    errors.append(f"{name}: {message[:80]}")
                    if attempt <= retries:
                        continue
                    break
                elapsed = int((time.monotonic() - started) * 1000)
                self._record(step=step, role=role, provider=name, model=provider.model,
                             latency_ms=elapsed, fallback_from=fallback_from, attempt=attempt,
                             group_id=group_id)
                return LLMResult(
                    text=text,
                    provider=name,
                    model=provider.model,
                    latency_ms=elapsed,
                    fallback_from=fallback_from,
                )
            fallback_from = name
        raise NoProviderAvailable("；".join(errors) or "没有可用的模型 provider")