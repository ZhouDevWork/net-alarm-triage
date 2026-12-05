"""报告摘要 Agent：把根因推理结果压缩为值班推送简报。

约束：只做精简，不新增原报告不存在的推断或猜想。
"""

from __future__ import annotations

from datetime import datetime

from .analyzer import TYPE_LABELS, Analysis

SEVERITY_LABELS = {"critical": "紧急", "major": "高", "minor": "中", "warning": "低", "info": "提示"}
FOOTER = "下方为完整分析报告，供运维人员点开复核。"


def _fmt(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S")


def brief(analysis: Analysis) -> str:
    """生成第一段：可直接发到运维群的简短摘要。"""
    group = analysis.group
    root = analysis.root_alarm
    confidence = analysis.hypotheses[0].confidence if analysis.hypotheses else "低"
    statement = analysis.hypotheses[0].statement if analysis.hypotheses else "无法判定"
    top_step = analysis.steps[0] if analysis.steps else None
    top_action = top_step.action if top_step else "人工登录设备核对"

    lines = [
        f"【网络告警简报】{group.name}",
        f"故障设备：{'、'.join(group.devices)}",
        f"时间窗口：{_fmt(group.start)} ~ {_fmt(group.end)}",
        f"根因结论：{statement}（置信度：{confidence}）",
    ]
    if root is not None:
        lines.append(f"根源告警：{root.alarm_id}（{root.device_name}，类型：{TYPE_LABELS.get(analysis.root_type, analysis.root_type)}）")
    else:
        lines.append("根源告警：无法判定")
    lines.append(f"告警统计：根源 {1 if root else 0} 条，衍生 {len(analysis.derived)} 条，待独立复核 {len(analysis.unrelated)} 条")
    lines.append(f"最高优先级动作：{top_action}")
    lines.append(f"风险等级：{analysis.risk}")
    return "\n".join(lines)


def push_message(analysis: Analysis) -> str:
    """推送用两段式文本：简报 + 完整报告入口提示。"""
    return f"{brief(analysis)}\n\n{FOOTER}"


def push_messages(analyses: list[Analysis]) -> list[str]:
    return [push_message(item) for item in analyses]