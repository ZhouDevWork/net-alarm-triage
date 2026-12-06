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
    #: 本轮及之前已申请过、但始终没有拿到可用回显的 (设备, 意图)
    failed_evidence: list[dict[str, str]] = field(default_factory=list)
    #: 已申请过的 (设备, 意图)，用于后续轮次去重，避免同一失败持续空转
    attempted: list[dict[str, str]] = field(default_factory=list)

    @property
    def status(self) -> str:
        return self.result.contract["status"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "stopped_reason": self.stopped_reason,
            "rounds": [step.to_dict() for step in self.rounds],
            "failed_evidence": self.failed_evidence,
            "attempted": self.attempted,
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


def _collect_key(call: Any) -> tuple[str, str] | None:
    """从工具调用里取 (设备, 意图)；只处理 device_read_collect，其它调用不参与去重。"""
    if not isinstance(call, dict) or call.get("tool_name") != "device_read_collect":
        return None
    params = call.get("params")
    if not isinstance(params, dict):
        return None
    device = str(params.get("device_name") or "").strip()
    intent = str(params.get("intent") or "").strip()
    return (device, intent) if device and intent else None


def _key_label(key: tuple[str, str]) -> str:
    return f"{key[0]}/{key[1]}"


def _evidence_ok(extra: Any, key: tuple[str, str]) -> bool:
    """判断本轮回显是否真的补齐了该 (设备, 意图)：状态 ok 且原文非空。"""
    entry = _device_map(extra).get(key[0])
    if not isinstance(entry, dict):
        return False
    intents = entry.get("intents")
    if not isinstance(intents, dict):
        return False
    item = intents.get(key[1])
    if not isinstance(item, dict):
        return False
    return item.get("status") == "ok" and bool(str(item.get("raw") or "").strip())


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
    attempted: dict[tuple[str, str], str] = {}  # (device,intent) -> 最近一次结果
    failed: dict[tuple[str, str], str] = {}

    def _missing() -> str:
        if not failed:
            return ""
        return "；始终未补齐：" + "、".join(
            f"{_key_label(key)}（{status}）" for key, status in failed.items()
        )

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
            reason = "证据充足，结束采集" + _missing()
            break
        if not calls:
            reason = "状态为 need_collect 但未给出工具调用，停止" + _missing()
            break

        # 只对 device_read_collect 去重；alarm_meta_query 不触发采集，不参与重复申请判断。
        keys = [key for key in (_collect_key(call) for call in calls) if key is not None]
        new_calls = [
            call for call in calls
            if (_collect_key(call) is None or _collect_key(call) not in attempted)
        ]
        repeats = [key for key in keys if key in attempted]

        if collector is None:
            reason = f"缺少采集器：{len(calls)} 项证据未补齐"
            break
        if round_no >= max_rounds:
            reason = f"达到最大轮次 {max_rounds}：仍有 {len(calls)} 项证据未补齐" + _missing()
            break
        if not new_calls:
            detail = "、".join(_key_label(key) for key in repeats) or "（无新的采集意图）"
            reason = f"以下证据已尝试采集且失败，不再重复申请：{detail}" + _missing()
            if audit is not None:
                audit.add(step="collect", error=f"跳过重复补采：{detail}"[:200])
            log.info("第 %d 轮无新的采集目标，停止（已尝试 %d 项）", round_no, len(attempted))
            break

        for call in new_calls:
            key = _collect_key(call)
            if key is not None:
                attempted[key] = "pending"

        extra = collector(new_calls, round_no)
        if not extra:
            reason = f"采集器第 {round_no} 轮未返回数据：{len(new_calls)} 项证据未补齐" + _missing()
            break
        for call in new_calls:
            key = _collect_key(call)
            if key is None:
                continue
            if _evidence_ok(extra, key):
                attempted[key] = "ok"
                failed.pop(key, None)
            else:
                attempted[key] = "failed"
                failed[key] = "采集失败或无回显"
        devices = merge_device_payloads(devices, extra)
        log.info("第 %d 轮补采 %d 项（累计尝试 %d 项），已合并回显并重新推理",
                 round_no, len(new_calls), len(attempted))

    log.info("Agent 结束：%s（%d 轮）", reason, len(steps))
    return AgentRun(
        result=result,
        rounds=steps,
        stopped_reason=reason,
        failed_evidence=[
            {"device": key[0], "intent": key[1], "status": status}
            for key, status in failed.items()
        ],
        attempted=[
            {"device": key[0], "intent": key[1], "status": status}
            for key, status in attempted.items()
        ],
    )