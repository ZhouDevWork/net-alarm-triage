"""Agent 公共设施：模型调用守卫、解析失败异常、回退结果描述。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from ..audit import AuditLog
from ..llm import LLMClient, LLMError


class AgentValidationError(RuntimeError):
    """模型输出不符合契约，必须回退规则版。"""


@dataclass
class Outcome:
    """一次 Agent 步骤的来源与模型信息，用于审计与页面展示。"""

    source: str = "rules"
    provider: str = ""
    model: str = ""
    latency_ms: int = 0
    fallback_from: str | None = None
    error: str = ""

    @property
    def rule_fallback(self) -> bool:
        return self.source == "rules"

    def describe(self) -> str:
        if self.rule_fallback:
            return "规则引擎"
        return f"{self.provider}/{self.model}"


def call_model(
    client: LLMClient | None,
    role: str,
    system: str,
    user: str,
    parser: Callable[[str], Any],
    step: str,
    audit: AuditLog | None = None,
    group_id: str | None = None,
) -> tuple[Any, Outcome]:
    """调模型 + 解析；任何失败都以异常上抛，由调用方决定回退。"""
    if client is None or not client.usable:
        raise AgentValidationError("未配置可用模型（缺少 API Key）")
    # 客户端构造时可挂审计；调用方显式传入审计时优先补挂，避免调用链漏记
    if audit is not None and getattr(client, "audit", None) is None:
        client.audit = audit
    result = client.call(role, system, user, step=step, group_id=group_id)
    value = parser(result.text)
    return value, Outcome(
        source=f"llm:{result.provider}/{result.model}",
        provider=result.provider,
        model=result.model,
        latency_ms=result.latency_ms,
        fallback_from=result.fallback_from,
    )


def fallback(
    audit: AuditLog | None,
    step: str,
    error: BaseException,
    group_id: str | None = None,
) -> Outcome:
    """记录回退原因（不含密钥、截断到 120 字），返回规则来源的 Outcome。"""
    message = str(error).strip().replace("\n", " ")[:120]
    if audit is not None:
        audit.add(step=step, rule_fallback=True, error=message or type(error).__name__, group_id=group_id)
    return Outcome(source="rules", error=message)


def is_model_failure(exc: BaseException) -> bool:
    """只有这些异常允许回退；编程错误（NameError 等）应当暴露出来。"""
    return isinstance(exc, (LLMError, AgentValidationError, ValueError, KeyError, TypeError, IndexError))