"""四 Agent 编排：调度路由 → 根因推理 → 简报 → 命令复核。

与 ``pipeline`` 的区别：本模块把每一步交给对应 Agent，Agent 可调用多模型；
模型不可用或输出不合契约时，各 Agent 内部回退到规则版，主流程不中断。
编排层自身只做三件事：串行调度、汇总来源信息、对报告里的命令再做一次静态复核。
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import pipeline, safecheck
from .agents import analyzer_agent, router_agent, summarizer_agent
from .agents.base import Outcome
from .analyzer import render_report
from .audit import AuditLog
from .evidence import Bundle, parse_device_output
from .limits import Limits, load_limits
from .llm import LLMClient
from .models import parse_alarms, parse_meta
from .rules import RuleSet, load_commands, load_rules
from .summarizer import push_message as rule_push_message

log = logging.getLogger("nat.orchestrator")

_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.\-]+")


@dataclass
class RunResult:
    """一次完整分析的结果，字段与 ``pipeline.Result`` 保持兼容并附带来源信息。"""

    contract: dict[str, Any]
    route_result: Any
    analyses: list[Any]
    reports: dict[str, str] = field(default_factory=dict)
    briefs: dict[str, str] = field(default_factory=dict)
    route_outcome: Outcome = field(default_factory=Outcome)
    analyze_outcomes: dict[str, Outcome] = field(default_factory=dict)
    brief_outcomes: dict[str, Outcome] = field(default_factory=dict)
    audit: AuditLog = field(default_factory=AuditLog)
    models: dict[str, str] = field(default_factory=dict)
    command_checks: list[dict[str, Any]] = field(default_factory=list)

    def write(self, out_dir: str | Path) -> dict[str, Path]:
        """写出契约、审计、报告、简报；文件名规则与 pipeline 一致。"""
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        written: dict[str, Path] = {}

        written["contract"] = pipeline.dump_json(out / "router.json", self.contract)
        written["audit"] = pipeline.dump_json(out / "audit.json", {
            "status": self.route_result.status,
            "dropped": self.route_result.dropped,
            "alarms": self.route_result.audit,
            "models": self.models,
            "steps": self.audit.to_dict()["steps"],
            "command_checks": self.command_checks,
        })
        for analysis in self.analyses:
            gid = analysis.group.group_id
            stem = _SAFE_NAME.sub("_", gid).strip("_") or "group"
            report_path = out / "reports" / f"{stem}.md"
            brief_path = out / "briefs" / f"{stem}.txt"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            brief_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(self.reports.get(gid, ""), encoding="utf-8")
            brief_path.write_text(self.briefs.get(gid, ""), encoding="utf-8")
            written[f"report:{gid}"] = report_path
            written[f"brief:{gid}"] = brief_path
        return written


def _model_label(outcome: Outcome) -> str:
    return outcome.describe()


def _summarize_models(
    route_outcome: Outcome,
    analyze_outcomes: dict[str, Outcome],
    brief_outcomes: dict[str, Outcome],
) -> dict[str, str]:
    """把各角色实际用到的模型汇总成一段可审计文本（不含密钥）。"""
    analyze_labels = sorted({_model_label(o) for o in analyze_outcomes.values()}) or ["规则引擎"]
    brief_labels = sorted({_model_label(o) for o in brief_outcomes.values()}) or ["规则引擎"]
    return {
        "route": _model_label(route_outcome),
        "analyzer": "、".join(analyze_labels),
        "summarizer": "、".join(brief_labels),
        "safecheck": "规则闸门（静态白名单；模型补充说明仅用于 check-cmd）",
    }


def _recheck_commands(analyses: list[Any]) -> list[dict[str, Any]]:
    """对报告中的每条命令再跑一次静态校验，防止后续改动引入写命令。"""
    results: list[dict[str, Any]] = []
    for analysis in analyses:
        for step in analysis.steps:
            for label, command in step.commands:
                verdict = safecheck.check(command)
                if not verdict.get("safe"):
                    log.error("报告中出现非只读命令，已记录：%s", command)
                results.append({
                    "group_id": analysis.group.group_id,
                    "vendor": label,
                    "command": command,
                    "safe": bool(verdict.get("safe")),
                    "reason": verdict.get("reason", ""),
                })
    return results


def run(
    alarms_payload: Any,
    meta_payload: Any = None,
    devices_payload: Any = None,
    rules: RuleSet | None = None,
    commands_cfg: dict[str, Any] | None = None,
    rule_path: str | Path | None = None,
    command_path: str | Path | None = None,
    client: LLMClient | None = None,
    audit: AuditLog | None = None,
    use_llm: bool = True,
    allow_sensitive: bool = False,
    limits: Limits | None = None,
) -> RunResult:
    """纯内存入口：依次调用四个 Agent，返回完整结果。"""
    limits = limits or load_limits()
    alarms, rejected = parse_alarms(alarms_payload)
    if len(alarms) > limits.max_alarms:
        raise ValueError(
            f"告警条数 {len(alarms)} 超过单批上限 {limits.max_alarms}，请分批分析"
        )
    meta = parse_meta(meta_payload)
    bundle: Bundle = parse_device_output(devices_payload)
    rule_set = rules if rules is not None else load_rules(rule_path)
    commands = commands_cfg if commands_cfg is not None else load_commands(command_path)
    audit_log = audit if audit is not None else AuditLog()
    llm_ready = bool(use_llm and client is not None and client.usable)

    contract, route_result, route_outcome = router_agent.route(
        alarms,
        rule_set,
        meta=meta or None,
        coverage=pipeline.build_coverage(bundle),
        rejected=rejected,
        client=client,
        audit=audit_log,
        use_llm=llm_ready,
        limits=limits,
    )
    if len(route_result.groups) > limits.max_groups:
        raise ValueError(
            f"分组数 {len(route_result.groups)} 超过单次上限 {limits.max_groups}，请分批分析"
        )
    log.info(
        "路由完成：有效 %d 条，丢弃 %d 条，分组 %d 个，status=%s，来源=%s",
        len(alarms) - len(route_result.dropped),
        len(route_result.dropped),
        len(route_result.groups),
        route_result.status,
        route_outcome.describe(),
    )

    analyses, analyze_outcome_list = analyzer_agent.analyze_all(
        route_result,
        rule_set,
        bundle,
        meta,
        commands,
        allow_sensitive=allow_sensitive,
        client=client,
        audit=audit_log,
        use_llm=llm_ready,
        limits=limits,
    )
    analyze_outcomes = {
        analysis.group.group_id: outcome
        for analysis, outcome in zip(analyses, analyze_outcome_list)
    }

    reports: dict[str, str] = {}
    for analysis in analyses:
        reports[analysis.group.group_id] = render_report(analysis)

    def _brief(analysis):
        if llm_ready:
            return summarizer_agent.push_message(
                analysis, client=client, audit=audit_log, use_llm=True
            )
        return rule_push_message(analysis), Outcome()

    # 各分组简报互不依赖，并行生成以缩短总耗时。
    briefs: dict[str, str] = {}
    brief_outcomes: dict[str, Outcome] = {}
    if analyses:
        with ThreadPoolExecutor(max_workers=min(4, len(analyses)), thread_name_prefix="nat-brief") as pool:
            brief_results = list(pool.map(_brief, analyses))
        for analysis, (text, outcome) in zip(analyses, brief_results):
            gid = analysis.group.group_id
            briefs[gid] = text
            brief_outcomes[gid] = outcome

    command_checks = _recheck_commands(analyses)
    return RunResult(
        contract=contract,
        route_result=route_result,
        analyses=analyses,
        reports=reports,
        briefs=briefs,
        route_outcome=route_outcome,
        analyze_outcomes=analyze_outcomes,
        brief_outcomes=brief_outcomes,
        audit=audit_log,
        models=_summarize_models(route_outcome, analyze_outcomes, brief_outcomes),
        command_checks=command_checks,
    )


def run_files(
    alarms_path: str | Path,
    meta_path: str | Path | None = None,
    devices_path: str | Path | None = None,
    out_dir: str | Path | None = None,
    rule_path: str | Path | None = None,
    command_path: str | Path | None = None,
    client: LLMClient | None = None,
    audit: AuditLog | None = None,
    use_llm: bool = True,
    allow_sensitive: bool = False,
) -> RunResult:
    """文件入口：读取 JSON 输入，可顺带把结果写入 out_dir。"""
    alarms_payload = pipeline.load_json(alarms_path)
    meta_payload = pipeline.load_json(meta_path) if meta_path else None
    devices_payload = pipeline.load_json(devices_path) if devices_path else None

    result = run(
        alarms_payload,
        meta_payload,
        devices_payload,
        rule_path=rule_path,
        command_path=command_path,
        client=client,
        audit=audit,
        use_llm=use_llm,
        allow_sensitive=allow_sensitive,
    )
    if out_dir:
        written = result.write(out_dir)
        log.info("已写出 %d 个文件到 %s", len(written), out_dir)
    return result