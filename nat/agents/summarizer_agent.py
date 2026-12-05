"""报告摘要 Agent：只做精简，不新增推断；校验告警 ID / 设备名 / 行数与长度。

规则版 brief 已经是可靠的兜底，模型版本一旦越界就整段丢弃，不做“部分采纳”，
避免简报里混入半句幻觉。
"""

from __future__ import annotations

import re

from .. import prompts
from .. import summarizer as rule_summarizer
from ..analyzer import Analysis, render_report
from ..audit import AuditLog
from ..llm import LLMClient
from .base import AgentValidationError, Outcome, call_model, fallback, is_model_failure

_ALARM_ID = re.compile(r"(?:alarm|NOID)-[A-Za-z0-9]+", re.IGNORECASE)
_DEVICE_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+")


def _parse_brief(raw: str, analysis: Analysis) -> str:
    lines = [line.strip() for line in (raw or "").splitlines() if line.strip()]
    if not lines:
        raise AgentValidationError("简报为空")
    if len(lines) > 6:
        raise AgentValidationError("简报超过 6 行")
    text = "\n".join(lines)
    if len(text) > 600:
        raise AgentValidationError("简报超过 600 字")
    if "置信度" not in text:
        raise AgentValidationError("简报缺少置信度标注")

    known_ids = {alarm.alarm_id for alarm in analysis.group.alarms}
    for found in _ALARM_ID.findall(text):
        if found not in known_ids:
            raise AgentValidationError(f"简报出现不存在的告警 ID：{found}")

    known_devices = {device.lower() for device in analysis.group.devices}
    # 先剔除告警 ID（alarm-001 也能被设备名正则匹配成 “alarm-001”），否则会误报
    device_text = _ALARM_ID.sub(" ", text)
    for token in _DEVICE_TOKEN.findall(device_text):
        if any(ch.isdigit() for ch in token) and token.lower() not in known_devices:
            raise AgentValidationError(f"简报出现报告之外的设备名：{token}")
    return text


def brief(
    analysis: Analysis,
    client: LLMClient | None = None,
    audit: AuditLog | None = None,
    use_llm: bool = True,
) -> tuple[str, Outcome]:
    baseline = rule_summarizer.brief(analysis)
    if not use_llm or client is None or not client.usable:
        return baseline, Outcome()
    report = render_report(analysis)
    system, user = prompts.summarizer_messages(report)
    try:
        text, outcome = call_model(
            client,
            "summarizer",
            system,
            user,
            lambda raw: _parse_brief(raw, analysis),
            step="summarize",
            audit=audit,
            group_id=analysis.group.group_id,
        )
    except Exception as exc:  # noqa: BLE001 - 模型侧异常必须回退
        if not is_model_failure(exc):
            raise
        return baseline, fallback(audit, "summarize", exc, analysis.group.group_id)
    return text, outcome


def push_message(
    analysis: Analysis,
    client: LLMClient | None = None,
    audit: AuditLog | None = None,
    use_llm: bool = True,
) -> tuple[str, Outcome]:
    """简报 + 固定提示语，供钉钉/企业微信推送。"""
    text, outcome = brief(analysis, client=client, audit=audit, use_llm=use_llm)
    return f"{text}\n\n{rule_summarizer.FOOTER}", outcome