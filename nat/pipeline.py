"""编排层：告警 JSON → 路由契约 → 根因推理 → 报告/简报落盘。

本模块只做文件 IO 与流程串联，不连接设备、不执行任何命令。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .analyzer import Analysis, analyze_all, render_report
from .evidence import Bundle, parse_device_output
from .models import parse_alarms, parse_meta
from .router import RouteResult, route
from .rules import RuleSet, load_commands, load_rules
from .summarizer import push_message

log = logging.getLogger("nat.pipeline")

_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.\-]+")


@dataclass
class Result:
    contract: dict[str, Any]
    route_result: RouteResult
    analyses: list[Analysis]
    reports: dict[str, str] = field(default_factory=dict)
    briefs: dict[str, str] = field(default_factory=dict)

    def write(self, out_dir: str | Path) -> dict[str, Path]:
        """把契约、审计、每个分组的报告与简报写入目录，返回文件路径表。"""
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        written: dict[str, Path] = {}

        written["contract"] = _dump_json(out / "router.json", self.contract)
        written["audit"] = _dump_json(out / "audit.json", {
            "status": self.route_result.status,
            "dropped": self.route_result.dropped,
            "alarms": self.route_result.audit,
        })
        for analysis in self.analyses:
            stem = _SAFE_NAME.sub("_", analysis.group.group_id).strip("_") or "group"
            report_path = out / "reports" / f"{stem}.md"
            brief_path = out / "briefs" / f"{stem}.txt"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            brief_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(render_report(analysis), encoding="utf-8")
            brief_path.write_text(push_message(analysis), encoding="utf-8")
            self.reports[analysis.group.group_id] = str(report_path)
            self.briefs[analysis.group.group_id] = str(brief_path)
            written[f"report:{analysis.group.group_id}"] = report_path
            written[f"brief:{analysis.group.group_id}"] = brief_path
        return written


def build_coverage(bundle: Bundle) -> dict[str, dict[str, Any]]:
    """把采集回显覆盖情况转成 router 需要的格式。"""
    return {
        name: {"status": item.collection_status, "intents": sorted(item.intents)}
        for name, item in bundle.devices.items()
    }


def run(
    alarms_payload: Any,
    meta_payload: Any = None,
    devices_payload: Any = None,
    rules: RuleSet | None = None,
    commands_cfg: dict[str, Any] | None = None,
    rule_path: str | Path | None = None,
    command_path: str | Path | None = None,
) -> Result:
    """纯内存入口：接收已解析的 JSON 对象，返回完整结果。"""
    alarms, rejected = parse_alarms(alarms_payload)
    meta = parse_meta(meta_payload)
    bundle = parse_device_output(devices_payload)
    rule_set = rules if rules is not None else load_rules(rule_path)
    commands = commands_cfg if commands_cfg is not None else load_commands(command_path)

    contract, route_result = route(
        alarms,
        rule_set,
        meta=meta or None,
        coverage=build_coverage(bundle),
        rejected=rejected,
    )
    log.info(
        "路由完成：输入 %d 条，有效 %d 条，丢弃/失败 %d 条，分组 %d 个，status=%s",
        len(alarms) + len(rejected),
        len(alarms) - len(route_result.dropped),
        len(route_result.dropped),
        len(route_result.groups),
        route_result.status,
    )

    analyses = analyze_all(route_result, rule_set, bundle, meta, commands)
    for analysis in analyses:
        log.info(
            "分组 %s：根因 %s，风险 %s，衍生 %d 条，证据缺口 %d 项",
            analysis.group.group_id,
            analysis.root_alarm.alarm_id if analysis.root_alarm else "无法判定",
            analysis.risk,
            len(analysis.derived),
            len(analysis.missing_evidence),
        )
    return Result(contract=contract, route_result=route_result, analyses=analyses)


def run_files(
    alarms_path: str | Path,
    meta_path: str | Path | None = None,
    devices_path: str | Path | None = None,
    out_dir: str | Path | None = None,
    rule_path: str | Path | None = None,
    command_path: str | Path | None = None,
) -> Result:
    """文件入口：读取 JSON 输入，可顺带把结果写入 out_dir。"""
    alarms_payload = _load_json(alarms_path)
    meta_payload = _load_json(meta_path) if meta_path else None
    devices_payload = _load_json(devices_path) if devices_path else None

    result = run(
        alarms_payload,
        meta_payload,
        devices_payload,
        rule_path=rule_path,
        command_path=command_path,
    )
    if out_dir:
        written = result.write(out_dir)
        log.info("已写出 %d 个文件到 %s", len(written), out_dir)
    return result


def _load_json(path: str | Path) -> Any:
    file = Path(path)
    try:
        return json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"输入文件不存在：{file}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"输入文件不是合法 JSON：{file}（{exc}）") from exc


def _dump_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


# 供 CLI/agent 复用的公开读写入口，错误已包装成中文提示。
load_json = _load_json
dump_json = _dump_json