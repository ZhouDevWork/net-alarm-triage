"""Agent 闭环编排：路由 → 判断取证缺口 → 补充采集 → 重新推理 → 出报告。

与 pipeline 的区别：pipeline 是一次性执行；本模块在 ``need_collect`` 时把
``tool_calls`` 交给外部采集器（collector），把新回显合并后再跑一轮，直到证据
充足或达到轮次上限。本模块同样不连接设备、不执行命令。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import pipeline
from .pipeline import Result
from .rules import RuleSet

log = logging.getLogger("nat.agent")

# collector(tool_calls, round_no) -> 设备回显 JSON；返回空值表示"本次无法补齐证据"
Collector = Callable[[list[dict[str, Any]], int], Any]


@dataclass
class AgentStep:
    round: int
    status: str
    tool_calls: list[dict[str, Any]]
    groups: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "round": self.round,
            "status": self.status,
            "groups": self.groups,
            "tool_calls": self.tool_calls,
        }


@dataclass
class AgentRun:
    result: Result
    rounds: list[AgentStep] = field(default_factory=list)
    stopped_reason: str = ""

    @property
    def status(self) -> str:
        return self.result.contract["status"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "stopped_reason": self.stopped_reason,
            "rounds": [step.to_dict() for step in self.rounds],
        }

    def write(self, out_dir: str) -> dict[str, Any]:
        written = self.result.write(out_dir)
        written["agent"] = pipeline.dump_json(Path(out_dir) / "agent.json", self.to_dict())
        return written


def _device_map(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    devices = payload.get("devices", payload)
    return devices if isinstance(devices, dict) else {}


def merge_device_payloads(base: Any, extra: Any) -> dict[str, Any]:
    """把多轮回显合并成同一份 device_output 结构，后到者覆盖同名字段/意图。"""
    merged: dict[str, dict[str, Any]] = {}
    for payload in (base, extra):
        for name, entry in _device_map(payload).items():
            if not isinstance(entry, dict):
                continue
            current = merged.setdefault(name, {"intents": {}})
            for key in ("vendor", "collection_status", "collected_at"):
                value = entry.get(key)
                if value:
                    current[key] = value
            intents = entry.get("intents")
            if isinstance(intents, dict):
                current.setdefault("intents", {}).update(intents)
    return {"devices": merged}


def run_agent(
    alarms_payload: Any,
    meta_payload: Any = None,
    devices_payload: Any = None,
    collector: Collector | None = None,
    max_rounds: int = 3,
    rules: RuleSet | None = None,
    commands_cfg: dict[str, Any] | None = None,
    rule_path: str | None = None,
    command_path: str | None = None,
    client: Any = None,
    audit: Any = None,
    use_llm: bool = False,
    allow_sensitive: bool = False,
) -> AgentRun:
    """迭代执行，最多 ``max_rounds`` 轮（默认 3）。

    ``use_llm`` 为真且 ``client`` 可用时，每轮走四 Agent 编排；否则走纯规则版
    pipeline。两种模式的结果对象字段一致，``AgentRun.write`` 行为不变。
    """
    if max_rounds < 1:
        raise ValueError("max_rounds 必须 >= 1")

    devices = devices_payload
    steps: list[AgentStep] = []
    reason = ""

    for round_no in range(1, max_rounds + 1):
        if use_llm and client is not None:
            from . import orchestrator  # 延迟导入，避免规则模式依赖网络模块

            result = orchestrator.run(
                alarms_payload,
                meta_payload,
                devices,
                rules=rules,
                commands_cfg=commands_cfg,
                rule_path=rule_path,
                command_path=command_path,
                client=client,
                audit=audit,
                use_llm=True,
                allow_sensitive=allow_sensitive,
            )
        else:
            result = pipeline.run(
                alarms_payload,
                meta_payload,
                devices,
                rules=rules,
                commands_cfg=commands_cfg,
                rule_path=rule_path,
                command_path=command_path,
            )
        calls = result.contract["tool_calls"]
        steps.append(AgentStep(round_no, result.contract["status"], calls, len(result.analyses)))

        if result.contract["status"] != "need_collect":
            reason = "证据充足，结束采集"
            break
        if not calls:
            reason = "状态为 need_collect 但未给出工具调用，停止"
            break
        if collector is None:
            reason = f"缺少采集器：{len(calls)} 项证据未补齐"
            break
        if round_no >= max_rounds:
            reason = f"达到最大轮次 {max_rounds}：仍有 {len(calls)} 项证据未补齐"
            break

        extra = collector(calls, round_no)
        if not extra:
            reason = f"采集器第 {round_no} 轮未返回数据：{len(calls)} 项证据未补齐"
            break
        devices = merge_device_payloads(devices, extra)
        log.info("第 %d 轮补采 %d 项，已合并回显并重新推理", round_no, len(calls))

    log.info("Agent 结束：%s（%d 轮）", reason, len(steps))
    return AgentRun(result=result, rounds=steps, stopped_reason=reason)