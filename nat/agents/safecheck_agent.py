"""命令安全校验 Agent：静态校验是唯一放行闸门，模型只补充一句风险说明。

模型输出不参与 safe 判定；即便模型说“安全”，也不会改变静态结论。
"""

from __future__ import annotations

import re

from .. import prompts
from ..audit import AuditLog
from ..llm import LLMClient
from ..safecheck import classify
from .base import AgentValidationError, Outcome, call_model, fallback, is_model_failure


def _parse_note(raw: str) -> str:
    text = (raw or "").strip().strip("`\"'“”")
    if not text:
        raise AgentValidationError("模型未给出风险说明")
    if "\n" in text or len(text) > 60:
        raise AgentValidationError("风险说明必须是一行且不超过 60 字")
    if re.search(r"(system-view|configure|save|reboot|undo|shutdown|delete)", text, re.I):
        raise AgentValidationError("风险说明中出现写操作关键词，已丢弃")
    return text


def check(
    command: str,
    vendor: str = "",
    client: LLMClient | None = None,
    audit: AuditLog | None = None,
    use_llm: bool = True,
) -> tuple[dict[str, object], Outcome]:
    verdict = classify(command, vendor)
    if not use_llm or client is None or not client.usable or not verdict.get("safe"):
        return verdict, Outcome()
    system, user = prompts.safecheck_messages(command, vendor)
    try:
        note, outcome = call_model(
            client, "safecheck", system, user, _parse_note, step="safecheck", audit=audit
        )
    except Exception as exc:  # noqa: BLE001 - 模型侧异常必须回退
        if not is_model_failure(exc):
            raise
        return verdict, fallback(audit, "safecheck", exc)
    enriched = dict(verdict)
    enriched["reason"] = f"{verdict['reason']}；模型提示：{note}"
    return enriched, outcome