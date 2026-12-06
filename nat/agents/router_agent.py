"""调度路由 Agent：规则分组为基线，模型输出经契约校验后才替换。

关键取舍：过滤、去重、因果边、tool_calls 一律由规则引擎决定；模型只影响
“分组边界与分组名”。模型给的 tool_calls 不采信，避免模型凭空要求采集。
"""

from __future__ import annotations

from typing import Any, Sequence

from .. import prompts
from ..audit import AuditLog
from ..limits import Limits, clip
from ..llm import LLMClient
from ..models import Alarm, Rejected
from ..router import Group, RouteResult, _build_tool_calls, route as rule_route
from ..rules import RuleSet
from .base import AgentValidationError, Outcome, call_model, fallback, is_model_failure

CATEGORIES = ("链路", "资源", "路由", "安全", "其他")
STATUSES = ("continue_analysis", "need_collect", "useless")


def _parse(raw: str, valid_ids: set[str]) -> list[tuple[str, list[str], str]]:
    from ..llm import extract_json

    payload = extract_json(raw)
    groups = payload.get("alarm_group")
    if not isinstance(groups, list) or not groups:
        raise AgentValidationError("alarm_group 必须是非空数组")
    parsed: list[tuple[str, list[str], str]] = []
    seen: set[str] = set()
    for item in groups:
        if not isinstance(item, dict):
            raise AgentValidationError("alarm_group 元素必须是对象")
        ids = [str(x).strip() for x in (item.get("alarm_ids") or []) if str(x).strip()]
        if not ids:
            raise AgentValidationError("分组缺少 alarm_ids")
        for alarm_id in ids:
            if alarm_id not in valid_ids:
                raise AgentValidationError(f"分组引用了不存在的告警 ID：{alarm_id}")
            if alarm_id in seen:
                raise AgentValidationError(f"告警 ID 重复出现在多个分组：{alarm_id}")
            seen.add(alarm_id)
        name = str(item.get("group_name") or "").strip()[:60] or "未命名分组"
        category = str(item.get("category") or "").strip()
        if category not in CATEGORIES:
            raise AgentValidationError(f"非法 category：{category!r}")
        parsed.append((name, ids, category))
    if seen != valid_ids:
        missing = sorted(valid_ids - seen)
        raise AgentValidationError(f"分组未覆盖全部有效告警：{','.join(missing[:5])}")
    return parsed


def _rebuild(
    parsed: list[tuple[str, list[str], str]],
    baseline: RouteResult,
    rules: RuleSet,
    meta: dict[str, Any] | None,
    coverage: dict[str, dict[str, Any]] | None,
) -> tuple[dict[str, Any], RouteResult]:
    by_id = {alarm.alarm_id: alarm for group in baseline.groups for alarm in group.alarms}
    ordered = sorted(parsed, key=lambda item: min(by_id[i].alarm_time for i in item[1]))
    groups: list[Group] = []
    for index, (name, ids, category) in enumerate(ordered, start=1):
        members = sorted((by_id[i] for i in ids), key=lambda a: a.alarm_time)
        groups.append(
            Group(
                group_id=f"g{index}",
                name=name,
                category=category,
                alarms=members,
                fault_types={alarm.alarm_id: rules.fault_type(alarm.text) for alarm in members},
            )
        )
    tool_calls = _build_tool_calls(groups, rules, meta, coverage)
    if tool_calls:
        status = "need_collect"
        reason = f"共 {len(by_id)} 条有效告警、{len(groups)} 个故障分组，证据不足需补采 {len(tool_calls)} 项"
    else:
        status = "continue_analysis"
        reason = f"共 {len(by_id)} 条有效告警、{len(groups)} 个故障分组，证据充分可进入根因推理"
    contract = {
        "status": status,
        "reason": reason,
        "alarm_group": [
            {"group_name": g.name, "alarm_ids": g.ids, "category": g.category} for g in groups
        ],
        "tool_calls": tool_calls,
    }
    audit: list[dict[str, Any]] = []
    for group in groups:
        for alarm in group.alarms:
            fault_type = group.fault_types[alarm.alarm_id]
            audit.append(
                {
                    "alarm_id": alarm.alarm_id,
                    "device_name": alarm.device_name,
                    "group_id": group.group_id,
                    "category": group.category,
                    "fault_type": fault_type,
                    "matched_keywords": rules.matched_keywords(alarm.text, fault_type),
                }
            )
    result = RouteResult(
        contract=contract, groups=groups, dropped=baseline.dropped, audit=audit, status=status
    )
    return contract, result


def _alarm_payload(
    alarms: Sequence[Alarm], limits: Limits, audit: AuditLog | None = None
) -> tuple[list[dict[str, Any]], list[str]]:
    """拼提示词前做粗粒度裁剪：告警条数、单条 detail、已知设备名分别设上限。"""
    selected = list(alarms)[: limits.max_alarms]
    payload = []
    clipped = 0
    for alarm in selected:
        title = clip(alarm.title, 120)
        detail = clip(alarm.detail, limits.max_alarm_detail_chars)
        if len(alarm.detail) > limits.max_alarm_detail_chars:
            clipped += 1
        payload.append(
            {
                "alarm_id": alarm.alarm_id,
                "device_name": alarm.device_name,
                "alarm_time": alarm.alarm_time.strftime("%Y-%m-%d %H:%M:%S"),
                "title": title,
                "detail": detail,
                "severity": alarm.severity,
            }
        )
    devices = sorted({alarm.device_name for alarm in selected})
    devices = devices[: limits.max_device_list]
    notes = []
    if len(alarms) > limits.max_alarms:
        notes.append(f"告警条数超出上限，仅提交前 {limits.max_alarms} 条")
    if clipped:
        notes.append(f"{clipped} 条告警 detail 已截断到 {limits.max_alarm_detail_chars} 字符")
    if notes and audit is not None:
        audit.add(step="truncate", error="路由输入已裁剪：" + "；".join(notes))
    return payload, devices


def route(
    alarms: Sequence[Alarm],
    rules: RuleSet,
    meta: dict[str, Any] | None = None,
    coverage: dict[str, dict[str, Any]] | None = None,
    rejected: Sequence[Rejected] = (),
    client: LLMClient | None = None,
    audit: AuditLog | None = None,
    use_llm: bool = True,
    limits: Limits | None = None,
) -> tuple[dict[str, Any], RouteResult, Outcome]:
    """返回 (契约, 路由结果, 来源信息)。模型失败静默回退规则版。"""
    limits = limits or Limits()
    contract, baseline = rule_route(alarms, rules, meta, coverage, rejected)
    if not use_llm or client is None or not client.usable:
        return contract, baseline, Outcome()
    active = [alarm for group in baseline.groups for alarm in group.alarms]
    if not active:
        return contract, baseline, Outcome()

    valid_ids = {alarm.alarm_id for alarm in active}
    alarm_payload, devices = _alarm_payload(active, limits, audit)
    system, user = prompts.router_messages(alarm_payload, devices)
    try:
        parsed, outcome = call_model(
            client, "router", system, user, lambda raw: _parse(raw, valid_ids),
            step="route", audit=audit,
        )
        new_contract, new_result = _rebuild(parsed, baseline, rules, meta, coverage)
        return new_contract, new_result, outcome
    except Exception as exc:  # noqa: BLE001 - 模型侧任何异常都必须回退
        if not is_model_failure(exc):
            raise
        return contract, baseline, fallback(audit, "route", exc)