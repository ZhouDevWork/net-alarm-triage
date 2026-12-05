"""调度路由 Agent：过滤 → 归类 → 关联分组 → 判断证据充足度。

该 Agent 只产出结构化 JSON（字段与提示词约定一致），审计明细单独返回，
避免把调试字段混进对外契约。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Iterable, Sequence

from .models import Alarm, Rejected, extract_ips
from .rules import CATEGORIES, RuleSet

_TEST_TITLE = re.compile(r"^\s*[\[\(（【]?\s*(?:测试|演练|模拟|test|demo|sample)", re.IGNORECASE)

CATEGORY_PRIORITY = {name: index for index, name in enumerate(CATEGORIES)}

# 仅这些故障类型才允许通过「共享对端 IP」跨设备合并，其余类型一律不并组，
# 避免安全告警、资源告警因正文里出现同一管理地址而被误判为同一故障。
_IP_MERGE_TYPES = frozenset({
    "link_down",
    "link_flap",
    "route_adjacency_down",
    "route_flap",
    "vrrp_switch",
})


@dataclass
class Group:
    group_id: str
    name: str
    category: str
    alarms: list[Alarm]
    fault_types: dict[str, str] = field(default_factory=dict)

    @property
    def ids(self) -> list[str]:
        return [a.alarm_id for a in self.alarms]

    @property
    def devices(self) -> list[str]:
        seen: list[str] = []
        for alarm in self.alarms:
            if alarm.device_name not in seen:
                seen.append(alarm.device_name)
        return seen

    @property
    def start(self):
        return min(a.alarm_time for a in self.alarms)

    @property
    def end(self):
        return max(a.alarm_time for a in self.alarms)

    @property
    def object_label(self) -> str:
        for alarm in self.alarms:
            if alarm.identity:
                return alarm.identity
        return ""

    @property
    def max_severity(self) -> str:
        order = {"critical": 0, "major": 1, "minor": 2, "warning": 3, "info": 4}
        return min((a.severity for a in self.alarms), key=lambda s: order.get(s, 9))


@dataclass
class RouteResult:
    contract: dict[str, Any]
    groups: list[Group]
    dropped: list[dict[str, Any]]
    audit: list[dict[str, Any]]
    status: str


class _UnionFind:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _dedupe_key(alarm: Alarm) -> tuple[str, str, str]:
    title = re.sub(r"\s+", " ", alarm.title.strip().lower())
    return (alarm.device_name, title, alarm.identity)


def filter_alarms(alarms: Sequence[Alarm], rules: RuleSet) -> tuple[list[Alarm], list[dict[str, Any]]]:
    """过滤已清除/测试/重复告警，返回 (有效告警, 丢弃明细)。"""
    window = timedelta(seconds=rules.windows.get("dedupe_seconds", 60))
    dropped: list[dict[str, Any]] = []
    kept: list[Alarm] = []
    seen: dict[tuple[str, str, str], Alarm] = {}

    for alarm in sorted(alarms, key=lambda a: a.alarm_time):
        if alarm.status == "cleared":
            dropped.append({"alarm_id": alarm.alarm_id, "reason": "告警已清除/自动恢复"})
            continue
        if alarm.status == "test" or _TEST_TITLE.search(alarm.title):
            dropped.append({"alarm_id": alarm.alarm_id, "reason": "测试/演练类告警"})
            continue
        key = _dedupe_key(alarm)
        previous = seen.get(key)
        if previous is not None and abs(alarm.alarm_time - previous.alarm_time) <= window:
            dropped.append({
                "alarm_id": alarm.alarm_id,
                "reason": f"同设备同对象重复告警，合并到 {previous.alarm_id}",
            })
            continue
        seen[key] = alarm
        kept.append(alarm)
    return kept, dropped


def _classify(alarm: Alarm, rules: RuleSet) -> tuple[str, str]:
    fault_type = rules.fault_type(alarm.text)
    return fault_type, rules.category(alarm.text, fault_type)


def _same_incident(
    key: str,
    left: int,
    right: int,
    alarms: Sequence[Alarm],
    fault_types: Sequence[str],
    window: timedelta,
) -> bool:
    """判断两条告警能否凭同一个显式键并组（只处理接口键与 IP 键）。"""
    a, b = alarms[left], alarms[right]
    if abs(a.alarm_time - b.alarm_time) > window:
        return False
    if key.startswith("ip:"):
        if a.device_name == b.device_name:
            return False
        return fault_types[left] in _IP_MERGE_TYPES and fault_types[right] in _IP_MERGE_TYPES
    return a.device_name == b.device_name


def group_alarms(alarms: Sequence[Alarm], rules: RuleSet) -> list[Group]:
    """两阶段分组，宁可分成多组，也不强行合并无关联告警。"""
    if not alarms:
        return []
    uf = _UnionFind(len(alarms))
    fault_types = [rules.fault_type(a.text) for a in alarms]

    window = timedelta(seconds=rules.windows.get("group_seconds", 300))

    # 阶段 1：显式关联键（关联ID / 设备+接口 / 共享对端IP）
    # 关联ID 由上游显式给出，直接采信；接口/IP 键必须落在同一时间窗内，
    # 且 IP 键只用于「不同设备共享同一对端地址」的场景，避免仅提到同一网关
    # 或管理地址的无关告警被强行合并。
    by_key: dict[str, list[int]] = {}
    for index, alarm in enumerate(alarms):
        if alarm.correlation_id:
            by_key.setdefault(f"corr:{alarm.correlation_id}", []).append(index)
        if alarm.obj:
            by_key.setdefault(f"if:{alarm.device_name}|{alarm.obj.upper()}", []).append(index)
        for ip in _entities(alarm):
            by_key.setdefault(f"ip:{ip}", []).append(index)

    for key, indexes in by_key.items():
        if len(indexes) < 2:
            continue
        if key.startswith("corr:"):
            pairs = [(indexes[0], other) for other in indexes[1:]]
        else:
            pairs = [
                (indexes[pos], other)
                for pos in range(len(indexes))
                for other in indexes[pos + 1:]
                if _same_incident(key, indexes[pos], other, alarms, fault_types, window)
            ]
        for left, right in pairs:
            uf.union(left, right)

    # 阶段 2：同设备 + 时间窗内 + 存在因果关系的故障类型
    for i in range(len(alarms)):
        for j in range(i + 1, len(alarms)):
            if uf.find(i) == uf.find(j):
                continue
            a, b = alarms[i], alarms[j]
            if a.device_name != b.device_name:
                continue
            if abs(a.alarm_time - b.alarm_time) > window:
                continue
            if rules.derives(fault_types[i], fault_types[j]) or rules.derives(fault_types[j], fault_types[i]):
                uf.union(i, j)

    buckets: dict[int, list[int]] = {}
    for index in range(len(alarms)):
        buckets.setdefault(uf.find(index), []).append(index)

    groups: list[Group] = []
    type_by_index = {id(alarms[i]): fault_types[i] for i in range(len(alarms))}
    for members in buckets.values():
        group_alarms_list = sorted((alarms[i] for i in members), key=lambda a: a.alarm_time)
        categories = [_classify(a, rules)[1] for a in group_alarms_list]
        category = max(categories, key=lambda c: (categories.count(c), -CATEGORY_PRIORITY.get(c, 99)))
        groups.append(Group(
            group_id="",
            name="",
            category=category,
            alarms=group_alarms_list,
            fault_types={a.alarm_id: type_by_index[id(a)] for a in group_alarms_list},
        ))

    groups.sort(key=lambda g: (g.start, g.ids[0]))
    for index, group in enumerate(groups, start=1):
        group.group_id = f"g{index}"
        group.name = _group_name(group)
    return groups


def _entities(alarm: Alarm) -> list[str]:
    ips = extract_ips(alarm.text)
    if alarm.obj and re.search(r"\d+\.\d+\.\d+\.\d+", alarm.obj):
        ips.append(alarm.obj)
    return ips


def _group_name(group: Group) -> str:
    devices = "/".join(group.devices[:2])
    if len(group.devices) > 2:
        devices += f" 等{len(group.devices)}台"
    label = group.object_label
    suffix = f"-{label}" if label else ""
    return f"{group.category}类告警-{devices}{suffix}"


def _intents_for_group(group: Group, rules: RuleSet) -> list[str]:
    intents: list[str] = []
    for alarm in group.alarms:
        for name in rules.intents_for(rules.category_of_type(group.fault_types[alarm.alarm_id])):
            if name not in intents:
                intents.append(name)
    if not intents:
        intents = list(rules.intents_by_category.get("其他", []))
    return intents


def _build_tool_calls(
    groups: Sequence[Group],
    rules: RuleSet,
    meta: dict[str, Any] | None,
    coverage: dict[str, dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    if not meta:
        ids = [alarm.alarm_id for group in groups for alarm in group.alarms]
        if ids:
            calls.append({"tool_name": "alarm_meta_query", "params": {"alarm_ids": ids}})
    else:
        known = meta.get("alarms", {}) if isinstance(meta, dict) else {}
        missing = [a.alarm_id for g in groups for a in g.alarms if a.alarm_id not in known]
        if missing:
            calls.append({"tool_name": "alarm_meta_query", "params": {"alarm_ids": missing}})

    seen: set[tuple[str, str]] = set()
    for group in groups:
        required = _intents_for_group(group, rules)
        for device in group.devices:
            info = (coverage or {}).get(device)
            if info is not None and info.get("status") not in {"ok", "partial"}:
                info = None
            collected = set(info.get("intents", [])) if info else set()
            for intent in required:
                if intent in collected:
                    continue
                key = (device, intent)
                if key in seen:
                    continue
                seen.add(key)
                calls.append({
                    "tool_name": "device_read_collect",
                    "params": {"device_name": device, "intent": intent},
                })
    return calls


def route(
    alarms: Sequence[Alarm],
    rules: RuleSet,
    meta: dict[str, Any] | None = None,
    coverage: dict[str, dict[str, Any]] | None = None,
    rejected: Iterable[Rejected] = (),
) -> tuple[dict[str, Any], RouteResult]:
    """返回 (对外 JSON 契约, 含分组与审计的完整结果)。"""
    rejected_list = list(rejected)
    active, dropped = filter_alarms(alarms, rules)
    dropped.extend({"alarm_id": r.alarm_id, "reason": f"输入解析失败：{r.reason}"} for r in rejected_list)

    groups = group_alarms(active, rules)
    tool_calls = _build_tool_calls(groups, rules, meta, coverage)

    if not active:
        status = "useless"
        reason = f"无有效告警：共 {len(alarms) + len(rejected_list)} 条输入，全部被过滤或解析失败"
    elif tool_calls:
        status = "need_collect"
        reason = f"共 {len(active)} 条有效告警、{len(groups)} 个故障分组，证据不足需补采 {len(tool_calls)} 项"
    else:
        status = "continue_analysis"
        reason = f"共 {len(active)} 条有效告警、{len(groups)} 个故障分组，证据充分可进入根因推理"

    contract = {
        "status": status,
        "reason": reason,
        "alarm_group": [
            {"group_name": g.name, "alarm_ids": g.ids, "category": g.category}
            for g in groups
        ],
        "tool_calls": tool_calls,
    }

    audit: list[dict[str, Any]] = []
    for group in groups:
        for alarm in group.alarms:
            fault_type = group.fault_types[alarm.alarm_id]
            audit.append({
                "alarm_id": alarm.alarm_id,
                "device_name": alarm.device_name,
                "group_id": group.group_id,
                "category": group.category,
                "fault_type": fault_type,
                "matched_keywords": rules.matched_keywords(alarm.text, fault_type),
            })

    result = RouteResult(contract=contract, groups=groups, dropped=dropped, audit=audit, status=status)
    return contract, result