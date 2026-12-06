"""根因推理 Agent：规则版结构（根因/衍生/步骤/风险）不动，模型只重写“猜想”。

为什么不让模型生成命令：命令一旦由模型产出，幻觉命令就绕不过静态闸门；这里把
命令固定在 commands.json + 规则引擎里，模型只负责解释性文字，且证据必须能对上原文。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import re
from dataclasses import replace
from typing import Any, Sequence

from .. import prompts
from ..analyzer import Analysis, Hypothesis
from ..analyzer import analyze_all as rule_analyze_all
from ..analyzer import analyze_group as rule_analyze_group
from ..audit import AuditLog
from ..evidence import Bundle
from ..limits import Limits, clip
from ..llm import LLMClient, extract_json
from ..router import Group, RouteResult
from ..rules import RuleSet
from .base import AgentValidationError, Outcome, call_model, fallback, is_model_failure


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", text or "")


def _fact_lines(
    bundle: Bundle,
    group: Group,
    limits: Limits | None = None,
    audit: AuditLog | None = None,
) -> tuple[list[str], list[str]]:
    """证据行按字符预算裁剪：优先保留前若干条高相关事实，截断尾部低价值回显。"""
    limits = limits or Limits()
    raw = [fact.cite() for fact in bundle.facts_for(group.devices)]
    notes: list[str] = []
    if len(raw) > limits.max_evidence_lines:
        notes.append(f"证据行 {len(raw)} 条超出上限，仅保留前 {limits.max_evidence_lines} 条")
    selected = raw[: limits.max_evidence_lines]
    lines: list[str] = []
    total = 0
    clipped = 0
    for line in selected:
        text = clip(line, limits.max_fact_chars)
        if len(text) != len(line):
            clipped += 1
        if total + len(text) > limits.max_echo_chars:
            notes.append(f"回显原文超出 {limits.max_echo_chars} 字符预算，已丢弃后续证据行")
            break
        lines.append(text)
        total += len(text)
    if clipped:
        notes.append(f"{clipped} 条证据行已截断到 {limits.max_fact_chars} 字符")
    if notes and audit is not None:
        audit.add(
            step="truncate",
            error="推理输入已裁剪：" + "；".join(notes),
            group_id=group.group_id,
        )
    return lines, notes


def _parse_hypotheses(raw: str, corpus_lines: Sequence[str]) -> list[Hypothesis]:
    payload = extract_json(raw)
    items = payload.get("hypotheses")
    if not isinstance(items, list) or not items:
        raise AgentValidationError("hypotheses 必须是非空数组")
    corpus = [_norm(line) for line in corpus_lines]
    result: list[Hypothesis] = []
    for item in items[:4]:
        if not isinstance(item, dict):
            raise AgentValidationError("hypotheses 元素必须是对象")
        statement = str(item.get("statement") or "").strip()
        if not statement:
            raise AgentValidationError("猜想缺少 statement")
        confidence = str(item.get("confidence") or "").strip()
        if confidence not in {"高", "中", "低"}:
            raise AgentValidationError(f"非法置信度：{confidence!r}")
        raw_evidence = [str(x).strip() for x in (item.get("evidence") or []) if str(x).strip()]
        valid = [
            text
            for text in raw_evidence
            if any(_norm(text) and _norm(text) in line for line in corpus)
        ]
        if confidence in {"高", "中"} and not valid:
            # 对不上原文的证据一律不算证据，没有证据不允许高/中置信度
            confidence = "低"
        result.append(
            Hypothesis(statement=statement[:120], confidence=confidence, evidence=valid[:4])
        )
    if not result:
        raise AgentValidationError("模型未给出任何可用猜想")
    return result


def analyze_group(
    group: Group,
    rules: RuleSet,
    bundle: Bundle,
    meta: dict[str, Any] | None,
    commands_cfg: dict[str, Any],
    allow_sensitive: bool = False,
    client: LLMClient | None = None,
    audit: AuditLog | None = None,
    use_llm: bool = True,
    limits: Limits | None = None,
) -> tuple[Analysis, Outcome]:
    limits = limits or Limits()
    baseline = rule_analyze_group(
        group, rules, bundle, meta, commands_cfg, allow_sensitive=allow_sensitive
    )
    root = baseline.root_alarm
    if not use_llm or client is None or not client.usable or root is None:
        return baseline, Outcome()

    facts, _notes = _fact_lines(bundle, group, limits, audit)
    corpus = facts + [f"{root.title} {root.detail}"]
    root_payload = {
        "alarm_id": root.alarm_id,
        "device_name": root.device_name,
        "title": root.title,
        "detail": clip(root.detail, limits.max_alarm_detail_chars),
        "severity": root.severity,
    }
    system, user = prompts.analyzer_messages(
        group_name=group.name,
        category=group.category,
        root_alarm=root_payload,
        derived_ids=[alarm.alarm_id for alarm, _ in baseline.derived],
        evidence=[f"规则初判：{h.statement}（{h.confidence}）" for h in baseline.hypotheses],
        facts=facts,
    )
    try:
        hypotheses, outcome = call_model(
            client,
            "analyzer",
            system,
            user,
            lambda raw: _parse_hypotheses(raw, corpus),
            step="analyze",
            audit=audit,
            group_id=group.group_id,
        )
    except Exception as exc:  # noqa: BLE001 - 模型侧异常必须回退
        if not is_model_failure(exc):
            raise
        return baseline, fallback(audit, "analyze", exc, group.group_id)
    return replace(baseline, hypotheses=hypotheses), outcome


def analyze_all(
    route_result: RouteResult,
    rules: RuleSet,
    bundle: Bundle,
    meta: dict[str, Any] | None,
    commands_cfg: dict[str, Any],
    allow_sensitive: bool = False,
    client: LLMClient | None = None,
    audit: AuditLog | None = None,
    use_llm: bool = True,
    limits: Limits | None = None,
) -> tuple[list[Analysis], list[Outcome]]:
    groups = list(route_result.groups)
    if not groups:
        return [], []

    def _one(group):
        return analyze_group(
            group,
            rules,
            bundle,
            meta,
            commands_cfg,
            allow_sensitive=allow_sensitive,
            client=client,
            audit=audit,
            use_llm=use_llm,
            limits=limits,
        )

    # 分组之间没有依赖，并行跑模型调用；结果仍按原分组顺序返回。
    workers = min(4, len(groups))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="nat-analyze") as pool:
        results = list(pool.map(_one, groups))
    return [item[0] for item in results], [item[1] for item in results]