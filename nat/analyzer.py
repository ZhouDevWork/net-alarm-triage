"""根因推理 Agent：因果判定 → 根因猜想 → 影响评估 → 排查步骤 → 风险标记。

全部结论都绑定证据（告警ID / 设备 / 回显片段）。证据不足时：
- 置信度降级；
- 明确写出"缺失信息"，不拿空字符串当无异常；
- 低置信度统一追加【证据不足，仅为猜想】。
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Sequence

from . import safecheck
from .evidence import Bundle, Fact
from .models import Alarm
from .router import Group, RouteResult
from .rules import RuleSet

TYPE_LABELS = {
    "device_power": "设备电源异常",
    "device_fan": "风扇故障",
    "device_temp": "设备温度越限",
    "device_reboot": "设备重启",
    "security_attack": "安全攻击/异常流量",
    "optical_fault": "光层异常",
    "link_down": "接口链路中断",
    "link_flap": "接口状态震荡",
    "crc_error": "接口错包/CRC 异常",
    "storm": "二层环路/广播风暴",
    "route_adjacency_down": "路由邻居中断",
    "route_flap": "路由震荡",
    "vrrp_switch": "VRRP 主备切换",
    "cpu_high": "CPU 利用率过高",
    "mem_high": "内存占用过高",
    "device_unreachable": "设备管理面不可达",
    "unknown": "未识别的故障类型",
}

SCOPE_WEIGHT = {"device": 3, "neighbor": 2, "link": 1, "unknown": 0}
SEVERITY_WEIGHT = {"critical": 4, "major": 3, "minor": 2, "warning": 1, "info": 0}

# 告警里的接口名常是缩写（GE1/0/1），回显里是全称（GigabitEthernet1/0/1），
# 比对前统一成同一种写法，避免因缩写差异把真实证据误判成"不相关"。
_IFACE_ALIASES = (
    ("xgigabitethernet", "xge"),
    ("ten-gigabitethernet", "te"),
    ("gigabitethernet", "ge"),
    ("fastethernet", "fa"),
    ("eth-trunk", "eth-trunk"),
    ("ethernet", "eth"),
    ("port-channel", "po"),
    ("xge", "xge"),
    ("ge", "ge"),
    ("te", "te"),
    ("fa", "fa"),
    ("eth", "eth"),
    ("po", "po"),
)


def iface_key(text: str) -> str:
    """把接口名归一化，例如 GigabitEthernet1/0/1 与 GE1/0/1 都得到 ge1/0/1。"""
    value = re.sub(r"\s+", "", text.lower())
    for prefix, short in _IFACE_ALIASES:
        if value.startswith(prefix):
            return short + value[len(prefix):]
    return value


@dataclass
class Step:
    action: str
    purpose: str
    commands: list[tuple[str, str]] = field(default_factory=list)  # (厂商标签, 命令)
    note: str = ""


@dataclass
class Hypothesis:
    statement: str
    confidence: str
    evidence: list[str] = field(default_factory=list)

    @property
    def insufficient(self) -> bool:
        return self.confidence == "低"

    def render(self, index: int) -> list[str]:
        suffix = "【证据不足，仅为猜想】" if self.insufficient else ""
        lines = [f"- 猜想{index}：{self.statement}，置信度：{self.confidence}{suffix}"]
        lines.append("  - 证据：")
        if self.evidence:
            lines.extend(f"    - {item}" for item in self.evidence)
        else:
            lines.append("    - 无直接证据，缺少设备回显或告警详情")
        return lines


@dataclass
class Analysis:
    group: Group
    root_alarm: Alarm | None
    root_type: str
    derived: list[tuple[Alarm, str]]
    unrelated: list[Alarm]
    hypotheses: list[Hypothesis]
    impact: list[str]
    steps: list[Step]
    risk: str
    risk_reasons: list[str]
    missing_evidence: list[str]
    collection_ok: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group.group_id,
            "group_name": self.group.name,
            "category": self.group.category,
            "alarm_ids": self.group.ids,
            "root_alarm_id": self.root_alarm.alarm_id if self.root_alarm else None,
            "root_fault_type": self.root_type,
            "derived_alarm_ids": [alarm.alarm_id for alarm, _ in self.derived],
            "unrelated_alarm_ids": [alarm.alarm_id for alarm in self.unrelated],
            "hypotheses": [
                {"statement": h.statement, "confidence": h.confidence, "evidence": h.evidence}
                for h in self.hypotheses
            ],
            "impact": self.impact,
            "steps": [
                {
                    "action": s.action,
                    "purpose": s.purpose,
                    "commands": [{"vendor": v, "command": c} for v, c in s.commands],
                    "note": s.note,
                }
                for s in self.steps
            ],
            "risk": self.risk,
            "risk_reasons": self.risk_reasons,
            "missing_evidence": self.missing_evidence,
            "collection_ok": self.collection_ok,
        }


def _fmt_time(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _severity_label(value: str) -> str:
    return {"critical": "紧急", "major": "高", "minor": "中", "warning": "低", "info": "提示"}.get(value, value)


def _build_edges(alarms: Sequence[Alarm], types: Sequence[str], rules: RuleSet) -> list[tuple[int, int, float]]:
    edges: list[tuple[int, int, float]] = []
    for i, cause in enumerate(alarms):
        for j, effect in enumerate(alarms):
            if i == j:
                continue
            if not rules.derives(types[i], types[j]):
                continue
            delta = (effect.alarm_time - cause.alarm_time).total_seconds()
            window = rules.window_seconds(types[i], types[j])
            if -30 <= delta <= window:  # 允许 30s 时钟偏差
                edges.append((i, j, delta))
    return edges


def _select_root(
    alarms: Sequence[Alarm], types: Sequence[str], edges: list[tuple[int, int, float]], rules: RuleSet
) -> tuple[int, list[int]]:
    """返回 (根因下标, 与根因同作用域竞争的其它候选下标列表)。"""
    incoming = {i: 0 for i in range(len(alarms))}
    outgoing: dict[int, list[int]] = {}
    for i, j, _ in edges:
        incoming[j] += 1
        outgoing.setdefault(i, []).append(j)

    candidates = [i for i in range(len(alarms)) if incoming[i] == 0]
    if not candidates:
        candidates = list(range(len(alarms)))  # 存在环，退化为按权重选

    def rank(i: int) -> tuple:
        return (
            -SCOPE_WEIGHT.get(rules.scope_of(types[i]), 0),
            -SEVERITY_WEIGHT.get(alarms[i].severity, 0),
            alarms[i].alarm_time,
            alarms[i].alarm_id,
        )

    candidates.sort(key=rank)
    top = candidates[0]
    top_scope = SCOPE_WEIGHT.get(rules.scope_of(types[top]), 0)
    peers = [i for i in candidates[1:] if SCOPE_WEIGHT.get(rules.scope_of(types[i]), 0) == top_scope]
    return top, peers


def _causal_path(
    root: int, target: int, edges: list[tuple[int, int, float]], alarms: Sequence[Alarm], types: Sequence[str]
) -> str:
    adjacency: dict[int, list[int]] = {}
    for i, j, _ in edges:
        adjacency.setdefault(i, []).append(j)
    parent: dict[int, int] = {}
    queue = deque([root])
    visited = {root}
    while queue:
        node = queue.popleft()
        if node == target:
            break
        for nxt in adjacency.get(node, []):
            if nxt not in visited:
                visited.add(nxt)
                parent[nxt] = node
                queue.append(nxt)
    if target not in visited:
        return ""
    chain = [target]
    while chain[-1] != root:
        chain.append(parent[chain[-1]])
    chain.reverse()
    return " → ".join(TYPE_LABELS.get(types[i], types[i]) for i in chain)


def _non_established_peers(facts: list[Fact]) -> list[Fact]:
    result = []
    for fact in facts:
        if fact.kind == "bgp_peer" and fact.value == "established":
            continue
        if fact.kind == "ospf_peer" and fact.value == "full":
            continue
        if fact.kind in {"bgp_peer", "ospf_peer"}:
            result.append(fact)
    return result


_LOG_HINTS_BY_TYPE = {
    "link_down": ("down", "updown", "notconnect", "err-disable", "%link", "状态变为"),
    "link_flap": ("updown", "flapping", "flap", "状态变为", "%link"),
    "crc_error": ("crc", "fcs", "错包", "error"),
    "optical_fault": ("transceiver", "optical", "los", "光", "rx power"),
    "device_reboot": ("reboot", "restart", "重启", "startup", "boot"),
    "route_adjacency_down": ("bgp", "ospf", "neighbor", "邻居", "adjacency"),
    "route_flap": ("bgp", "ospf", "neighbor", "邻居", "flap"),
    "security_attack": ("attack", "攻击", "scan", "扫描", "flood", "syn"),
    "storm": ("storm", "广播风暴", "multicast", "flood"),
    "cpu_high": ("cpu",),
    "mem_high": ("memory", "内存"),
}
_DEFAULT_LOG_HINTS = ("down", "updown", "中断")


_LOG_RECOVERY = re.compile(r"\bto up\b|\blink up\b|\bstate to up\b", re.I)


def _log_relevant(fault_type: str, lowered: str) -> bool:
    """日志关键词命中后再做反向排除：人为 shutdown、链路恢复日志都不算故障证据。"""
    if fault_type in {"link_down", "link_flap"}:
        return (
            "down" in lowered
            and "shutdown" not in lowered
            and _LOG_RECOVERY.search(lowered) is None
        )
    return True


def _evidence_for(
    alarm: Alarm, fault_type: str, facts: list[Fact], group: Group
) -> tuple[bool, list[str]]:
    """返回 (是否有设备回显佐证, 证据文本列表)。只引用真实存在的回显片段。"""
    texts: list[str] = []
    name = (alarm.obj or group.object_label or "").upper()

    def same_object(fact: Fact) -> bool:
        if not name or not fact.key:
            return True
        return iface_key(name) in iface_key(fact.key) or iface_key(fact.key) in iface_key(name)

    for fact in facts:
        if fact.kind == "interface_phy" and fault_type in {"link_down", "link_flap", "crc_error"}:
            if same_object(fact) and fact.value in {"down", "notconnect", "err-disabled", "disabled"}:
                texts.append(fact.cite())
        elif fact.kind == "interface_proto" and fault_type in {"link_down", "link_flap"}:
            if same_object(fact) and fact.value != "up":
                texts.append(fact.cite())
        elif fact.kind == "interface_state_line" and fault_type in {"link_down", "link_flap"}:
            if same_object(fact) and "down" in fact.value.lower():
                texts.append(fact.cite())
        elif fact.kind == "optical" and fault_type in {"link_down", "link_flap", "optical_fault", "crc_error"}:
            if same_object(fact) and fact.value == "low":
                texts.append(fact.cite())
        elif fact.kind == "log_event":
            # 行内能提取到接口的，按接口过滤（排除其它端口的日志）；
            # 提取不到的保留为“对象未知”的通用证据，并注明未关联接口。
            if fact.key and not same_object(fact):
                continue
            hints = _LOG_HINTS_BY_TYPE.get(fault_type, _DEFAULT_LOG_HINTS)
            lowered = fact.snippet.lower()
            if any(word in lowered for word in hints) and _log_relevant(fault_type, lowered):
                text = fact.cite() if fact.key else fact.cite() + "（未关联具体接口）"
                texts.append(text)
        elif fact.kind == "cpu" and fault_type in {"cpu_high", "route_adjacency_down", "route_flap", "storm"}:
            if int(fact.value) >= 80:
                texts.append(fact.cite())
        elif fact.kind == "memory" and fault_type == "mem_high":
            if int(fact.value) >= 80:
                texts.append(fact.cite())
        elif fact.kind in {"bgp_peer", "ospf_peer"} and fault_type in {"route_adjacency_down", "route_flap"}:
            if fact.value not in {"established", "full"}:
                texts.append(fact.cite())
    unique: list[str] = []
    for text in texts:
        if text not in unique:
            unique.append(text)
    return bool(unique), unique[:8]


def _vendor_for(
    alarm: Alarm, meta: dict[str, Any], bundle: Bundle, default_vendor: str
) -> tuple[str, bool]:
    """返回 (厂商, 是否为默认兜底)。"""
    if alarm.vendor:
        return alarm.vendor, False
    per_alarm = (meta.get("alarms") or {}).get(alarm.alarm_id) or {}
    if per_alarm.get("vendor"):
        return str(per_alarm["vendor"]).lower(), False
    bundle_vendor = bundle.vendor_of(alarm.device_name)
    if bundle_vendor:
        return bundle_vendor, False
    return default_vendor, True


def _commands_for(
    commands_cfg: dict[str, Any],
    vendor: str,
    intent: str,
    interface: str,
    default_vendor: str,
    allow_sensitive: bool = False,
) -> tuple[list[str], bool, list[str]]:
    """返回 (可用命令, 是否厂商兜底, 被隐藏的敏感命令)。

    “只读但敏感”的命令（如 display saved-configuration）默认不进报告：
    报告会被推送到值班群，完整配置里的账号/密钥不应随手扩散。
    """
    vendors = commands_cfg.get("vendors", {})
    actual = vendor if vendor in vendors else default_vendor
    fell_back = actual != vendor
    entry = vendors.get(actual, {})
    templates = entry.get("intents", {}).get(intent, [])
    result: list[str] = []
    skipped: list[str] = []
    for template in templates:
        try:
            cmd = safecheck.render_command(template, interface)
        except safecheck.UnsafeCommand:
            continue
        verdict = safecheck.classify(cmd, actual)
        if not verdict["safe"]:
            continue
        if verdict["sensitive"] and not allow_sensitive:
            skipped.append(cmd)
            continue
        result.append(cmd)
    return result, fell_back, skipped


def _intents_for_root(root_type: str, rules: RuleSet) -> list[str]:
    category = rules.category_of_type(root_type)
    intents = list(rules.intents_by_category.get(category, []))
    if root_type in {"link_down", "link_flap", "crc_error", "optical_fault"}:
        intents = ["interface_status", "interface_detail", "optical", "logbuffer"]
    elif root_type in {"route_adjacency_down", "route_flap"}:
        intents = ["protocol_neighbor", "interface_status", "routing_table", "logbuffer"]
    elif root_type in {"cpu_high", "mem_high"}:
        intents = ["cpu_memory", "memory_usage", "device_health", "logbuffer"]
    elif root_type in {"device_power", "device_fan", "device_temp", "device_reboot"}:
        intents = ["device_health", "logbuffer", "cpu_memory"]
    elif root_type == "security_attack":
        intents = ["session_table", "acl_hits", "logbuffer", "cpu_memory"]
    elif root_type == "device_unreachable":
        intents = ["device_health", "logbuffer"]
    return intents


def _build_steps(
    group: Group,
    root_type: str,
    rules: RuleSet,
    meta: dict[str, Any],
    bundle: Bundle,
    commands_cfg: dict[str, Any],
    missing_evidence: list[str],
    allow_sensitive: bool = False,
) -> list[Step]:
    default_vendor = str(commands_cfg.get("default_vendor", "huawei"))
    intents = _intents_for_root(root_type, rules)
    steps: list[Step] = []
    vendor_notes: list[str] = []
    object_label = group.object_label

    for intent in intents:
        actions = {
            "interface_status": ("确认接口物理/协议状态", "定位具体接口的 up/down 状态与协商速率"),
            "interface_detail": ("查看接口详细状态与错误计数", "确认 down 原因及是否伴随错包增长"),
            "optical": ("检查光模块收发光功率", "排除光模块、光纤、对端光口问题"),
            "logbuffer": ("检索设备日志", "定位故障发生时刻的日志事件与变更记录"),
            "protocol_neighbor": ("检查路由邻居状态", "确认 BGP/OSPF 邻居是否中断及中断原因码"),
            "routing_table": ("检查路由表", "确认相关网段是否已撤销或改走备用路径"),
            "cpu_memory": ("检查 CPU 利用率", "确认是否因资源过载导致协议超时"),
            "memory_usage": ("检查内存占用", "确认是否存在内存泄漏或表项耗尽"),
            "device_health": ("检查设备硬件与版本状态", "确认电源、风扇、温度、单板状态"),
            "session_table": ("检查会话表", "确认异常会话数量与会话来源"),
            "acl_hits": ("检查 ACL 命中计数", "确认是否存在异常访问被拦截"),
        }
        action, purpose = actions.get(intent, (f"采集 {intent}", "补充判定证据"))
        step = Step(action=action, purpose=purpose)
        for device in group.devices:
            alarm = next((a for a in group.alarms if a.device_name == device), group.alarms[0])
            vendor, defaulted = _vendor_for(alarm, meta, bundle, default_vendor)
            cmds, fell_back, hidden = _commands_for(
                commands_cfg, vendor, intent, object_label, default_vendor, allow_sensitive
            )
            if hidden:
                note = "含敏感配置的只读命令已默认隐藏（" + "、".join(hidden) + "），需人工确认后执行"
                step.note = f"{step.note}；{note}" if step.note else note
            vendors_cfg = commands_cfg.get("vendors", {})
            used_vendor = vendor if vendor in vendors_cfg else default_vendor
            label = vendors_cfg.get(used_vendor, {}).get("label", used_vendor)
            for cmd in cmds:
                step.commands.append((f"{label}（{device}）", cmd))
            if defaulted or fell_back:
                vendor_notes.append(f"设备 {device} 厂商未知，已按 {default_vendor} 语法给出，执行前需核对")
        if step.commands:
            steps.append(step)

    if not steps:
        steps.append(Step("人工登录设备核对", "自动命令目录未覆盖该故障类型", note="需人工确认设备型号与命令语法"))
    if missing_evidence:
        steps.insert(0, Step(
            action="补齐采集证据",
            purpose="当前回显不足以支撑根因判定",
            commands=[],
            note="缺失项：" + "；".join(missing_evidence),
        ))
    if vendor_notes:
        steps.append(Step("核对命令语法", "厂商兜底提示", note="；".join(sorted(set(vendor_notes)))))
    return steps


def _assess_risk(
    root_alarm: Alarm | None,
    root_type: str,
    group: Group,
    rules: RuleSet,
    meta: dict[str, Any],
) -> tuple[str, list[str]]:
    level = rules.risk_level_for(root_type)
    reasons = [f"根源故障类型为「{TYPE_LABELS.get(root_type, root_type)}」，基础风险等级 {level}"]
    levels = ["低", "中", "高", "紧急"]
    index = levels.index(level)

    roles = {str(k): str(v).lower() for k, v in (meta.get("device_roles") or {}).items()}
    core_roles = {"core", "核心", "骨干", "aggregation", "汇聚"}
    if root_alarm is not None:
        role = roles.get(root_alarm.device_name, "")
        if role in core_roles and index < 2:
            index = 2
            reasons.append(f"根因设备 {root_alarm.device_name} 角色为 {role}，提升至高")
        elif not role:
            reasons.append(f"设备 {root_alarm.device_name} 角色未知，未做降级评估")
    if len(group.devices) >= 3 and index < 3:
        index = 3
        reasons.append(f"同组涉及 {len(group.devices)} 台设备，影响面扩大，提升至紧急")
    if root_type in {"device_power", "device_reboot", "device_fan", "device_temp"} and index < 3:
        index = 3
        reasons.append("设备级硬件故障可能造成整机中断，按紧急处理")
    return levels[index], reasons


def _format_template(template: str, objects: str) -> str:
    """规则模板来自外部 JSON：缺键或多余花括号不得让整份报告崩溃。"""
    try:
        return template.format(objects=objects)
    except (KeyError, IndexError, ValueError):
        return template.replace("{objects}", objects)


def _impact_lines(
    group: Group, root_type: str, rules: RuleSet, meta: dict[str, Any], bundle: Bundle
) -> list[str]:
    objects = (
        group.object_label
        or ", ".join(sorted({a.obj for a in group.alarms if a.obj}))
        or "未提供具体对象"
    )
    template = rules.impact.get(root_type, rules.impact.get("unknown", ""))
    lines = [_format_template(template, objects)] if template else []
    lines.append(f"涉及设备：{'、'.join(group.devices)}；涉及告警：{len(group.alarms)} 条。")

    business = (meta or {}).get("business_map") or {}
    device_set = {device.upper() for device in group.devices}
    object_set = {alarm.obj.upper() for alarm in group.alarms if alarm.obj}
    if group.object_label:
        object_set.add(group.object_label.upper())
    mapped: list[str] = []
    fuzzy: list[str] = []
    for key, value in business.items():
        upper_key = str(key).upper()
        if upper_key in device_set or upper_key in object_set:
            mapped.append(f"{key} → {value}")
        elif any(upper_key in name for name in device_set | object_set):
            fuzzy.append(f"{key} → {value}")
    if mapped:
        lines.append("业务映射：" + "；".join(mapped))
    elif fuzzy:
        lines.append("业务/客户影响无法评估：业务映射无精确匹配（子串命中仅作低可信参考）。")
    else:
        lines.append("业务/客户影响无法评估：缺失业务映射（meta.business_map），仅能判定网络对象范围。")
    if fuzzy:
        lines.append("（低可信）业务关键字仅部分匹配，需人工核对：" + "；".join(fuzzy))

    failed = [device for device in group.devices if bundle.status_of(device) == "failed"]
    if failed:
        lines.append(f"采集失败：{'、'.join(failed)} 的转发面状态未确认，实际影响可能被低估。")
    elif not bundle.provided:
        lines.append("未提供设备采集回显：影响范围仅依据告警文本推断。")
    return lines


def analyze_group(
    group: Group,
    rules: RuleSet,
    bundle: Bundle,
    meta: dict[str, Any] | None,
    commands_cfg: dict[str, Any],
    allow_sensitive: bool = False,
) -> Analysis:
    # 公开 API 允许不传 meta；统一成空字典，避免下游 .get 崩在 None 上
    meta = meta or {}
    alarms = list(group.alarms)
    types = [group.fault_types[a.alarm_id] for a in alarms]
    facts = bundle.facts_for(group.devices)

    edges = _build_edges(alarms, types, rules)
    root_index, peers = _select_root(alarms, types, edges, rules)
    ambiguous = bool(peers)
    root = alarms[root_index]
    root_type = types[root_index]

    derived: list[tuple[Alarm, str]] = []
    unrelated: list[Alarm] = []
    for index, alarm in enumerate(alarms):
        if index == root_index:
            continue
        path = _causal_path(root_index, index, edges, alarms, types)
        if path:
            reason = f"因果链：{path}"
            derived.append((alarm, reason))
        else:
            unrelated.append(alarm)

    supported, evidence_texts = _evidence_for(root, root_type, facts, group)
    derived_ok = all(
        (alarm.alarm_time - root.alarm_time).total_seconds() >= -30 for alarm, _ in derived
    )

    # 置信度打分：时间一致性 + 因果链长度 + 设备回显佐证，歧义直接封顶
    score = 0
    if derived_ok:
        score += 1
    if derived:
        score += 1
    if supported:
        score += 1
    if ambiguous:
        score = min(score, 2)
    if root_type == "unknown":
        score = min(score, 1)
    confidence = "高" if score >= 3 else "中" if score == 2 else "低"

    root_evidence = [f"[{root.alarm_id}] {root.device_name} / {root.title}"]
    root_evidence.extend(evidence_texts)
    hypotheses = [Hypothesis(
        statement=f"根源为 {root.device_name} 的「{TYPE_LABELS.get(root_type, root_type)}」，由告警 {root.alarm_id} 首次上报",
        confidence=confidence,
        evidence=root_evidence,
    )]

    if ambiguous:
        peer_index = peers[0]
        peer = alarms[peer_index]
        evidence = [
            f"[{peer.alarm_id}] {peer.device_name} / {peer.title}",
            "与主猜想同时间窗、同作用域，现有证据无法区分",
        ]
        others = [alarms[i].alarm_id for i in peers[1:]]
        if others:
            evidence.append("同类候选告警：" + "、".join(others))
        hypotheses.append(Hypothesis(
            statement=f"不排除 {peer.device_name} 的「{TYPE_LABELS.get(types[peer_index], types[peer_index])}」（告警 {peer.alarm_id}）为真正根源",
            confidence="低",
            evidence=evidence,
        ))

    upstream = _upstream_hypothesis(root, root_type, facts, bundle)
    if upstream is not None:
        hypotheses.append(upstream)

    missing_evidence: list[str] = []
    if not bundle.provided:
        missing_evidence.append("全部设备采集回显（当前仅有告警文本）")
    else:
        required = _intents_for_root(root_type, rules)
        for device in group.devices:
            status = bundle.status_of(device)
            if status == "failed":
                missing_evidence.append(f"{device} 采集失败（collection_status=failed）")
            elif status == "not_collected":
                missing_evidence.append(f"{device} 未采集")
            else:
                absent = bundle.missing_intents(device, required)
                if absent:
                    missing_evidence.append(f"{device} 缺少 {'/'.join(absent)}")
    if unrelated:
        missing_evidence.append("同组告警因果链不成立：" + "、".join(a.alarm_id for a in unrelated))

    steps = _build_steps(
        group, root_type, rules, meta, bundle, commands_cfg, missing_evidence, allow_sensitive
    )
    impact = _impact_lines(group, root_type, rules, meta, bundle)
    risk, risk_reasons = _assess_risk(root, root_type, group, rules, meta)
    collection_ok = bundle.provided and all(bundle.status_of(d) in {"ok", "partial"} for d in group.devices)

    return Analysis(
        group=group,
        root_alarm=root,
        root_type=root_type,
        derived=derived,
        unrelated=unrelated,
        hypotheses=hypotheses,
        impact=impact,
        steps=steps,
        risk=risk,
        risk_reasons=risk_reasons,
        missing_evidence=missing_evidence,
        collection_ok=collection_ok,
    )


def _upstream_hypothesis(root: Alarm, root_type: str, facts: list[Fact], bundle: Bundle) -> Hypothesis | None:
    """对"根因的上游原因"单独给猜想，避免把未知原因说成已知。"""
    if root_type == "link_down":
        low_power = [f.cite() for f in facts if f.kind == "optical" and f.value == "low"]
        if low_power:
            return Hypothesis(
                statement="光模块收光功率过低导致链路中断",
                confidence="中",
                evidence=low_power[:2],
            )
        return Hypothesis(
            statement="光模块、光纤或对端端口故障导致链路中断（具体器件无法从现有证据区分）",
            confidence="低",
            evidence=[],
        )
    if root_type == "route_adjacency_down":
        link_downs = [f.cite() for f in facts if f.kind in {"interface_phy", "interface_proto"} and f.value not in {"up"}]
        if link_downs:
            return Hypothesis(
                statement="底层接口中断导致路由邻居会话断开",
                confidence="中",
                evidence=link_downs[:2],
            )
        return Hypothesis(
            statement="路由协议配置/认证/对端设备异常导致邻居中断（缺少日志与对端证据）",
            confidence="低",
            evidence=[],
        )
    if root_type in {"cpu_high", "mem_high"}:
        attackers = [f.cite() for f in facts if f.kind == "log_event" and any(w in f.snippet.lower() for w in ("attack", "攻击", "扫描"))]
        if attackers:
            return Hypothesis("异常流量/攻击导致资源过载", "中", attackers[:2])
        return Hypothesis("流量突增、环路或表项规模过大导致资源过载（缺少流量与进程级证据）", "低", [])
    if root_type in {"device_power", "device_fan", "device_temp", "device_reboot"}:
        return Hypothesis(
            statement="硬件（电源/风扇/单板）或外部供电异常导致设备异常",
            confidence="低",
            evidence=[],
        )
    if root_type == "unknown":
        return Hypothesis("故障类型未识别，可能为未纳入规则的新告警", "低", [])
    return None


def render_report(analysis: Analysis) -> str:
    group = analysis.group
    lines: list[str] = ["# 故障分析报告", "", "## 故障分组概况", ""]
    lines.append(f"- 分组名称：{group.name}（{group.group_id}）")
    lines.append(f"- 包含告警：{'、'.join(group.ids)}")
    lines.append(f"- 涉及设备：{'、'.join(group.devices)}")
    lines.append(f"- 时间窗口：{_fmt_time(group.start)} ~ {_fmt_time(group.end)}")
    lines.append(f"- 最高告警级别：{_severity_label(group.max_severity)}")
    lines.append("")

    lines.append("## 告警因果判定")
    lines.append("")
    root = analysis.root_alarm
    if root is not None:
        lines.append(
            f"- 根源告警：{root.alarm_id}（{root.device_name}，{_severity_label(root.severity)}，"
            f"{_fmt_time(root.alarm_time)}，类型：{TYPE_LABELS.get(analysis.root_type, analysis.root_type)}）"
        )
    else:
        lines.append("- 根源告警：无法判定")
    if analysis.derived:
        lines.append("- 衍生告警列表：")
        for alarm, reason in analysis.derived:
            lines.append(f"  - {alarm.alarm_id}（{alarm.device_name}，{_fmt_time(alarm.alarm_time)}）：{reason}")
    else:
        lines.append("- 衍生告警列表：无（该组仅一条有效告警或不存在可判定的因果链）")
    if analysis.unrelated:
        lines.append("- 同组但因果链不成立的告警（需独立复核，未强行归因）：")
        for alarm in analysis.unrelated:
            lines.append(f"  - {alarm.alarm_id}（{alarm.device_name}）：{_severity_label(alarm.severity)} / {alarm.title}")
    lines.append("")

    lines.append("## 根因推测")
    lines.append("")
    for index, hypothesis in enumerate(analysis.hypotheses, start=1):
        lines.extend(hypothesis.render(index))
    lines.append("")

    lines.append("## 影响范围评估")
    lines.append("")
    lines.extend(f"- {item}" for item in analysis.impact)
    if analysis.missing_evidence:
        lines.append("- 证据缺口：")
        lines.extend(f"  - {item}" for item in analysis.missing_evidence)
    lines.append("")

    lines.append("## 优先排查步骤")
    lines.append("")
    for index, step in enumerate(analysis.steps, start=1):
        lines.append(f"{index}. {step.action}（目的：{step.purpose}）")
        for vendor, command in step.commands:
            lines.append(f"   - {vendor}：`{command}`")
        if step.note:
            lines.append(f"   - 说明：{step.note}")
    lines.append("")

    lines.append("## 风险标记")
    lines.append("")
    lines.append(f"风险等级：{analysis.risk}")
    lines.extend(f"- {reason}" for reason in analysis.risk_reasons)
    lines.append("- 人工处置建议：本报告仅基于告警与已采集回显，不替代现场确认；涉及硬件更换、配置变更、重启的操作必须走变更流程并由现场人员执行。")
    lines.append("")
    return "\n".join(lines)


def analyze_all(
    route_result: RouteResult,
    rules: RuleSet,
    bundle: Bundle,
    meta: dict[str, Any],
    commands_cfg: dict[str, Any],
    allow_sensitive: bool = False,
) -> list[Analysis]:
    return [
        analyze_group(group, rules, bundle, meta, commands_cfg, allow_sensitive)
        for group in route_result.groups
    ]