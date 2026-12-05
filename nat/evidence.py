"""设备采集回显解析：把文本回显转成可引用的事实（Fact）。

硬约束：
- 只从回显里"摘取"，不补全、不推测。解析不到就是没有事实。
- 每条事实保留原始片段 snippet，报告引用时直接回显该片段。
- collection_status 为 failed 的设备一律不产出事实，避免把"采集失败"当成"无异常"。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

INTERFACE_STATES = {"up", "down", "*down", "up*", "down*", "connected", "notconnect",
                    "err-disabled", "disabled", "monitoring"}
BGP_STATES = {"idle", "connect", "active", "opensent", "openconfirm", "established"}
OSPF_STATES = {"down", "attempt", "init", "2-way", "exstart", "exchange", "loading", "full"}

_CPU_RE = re.compile(r"(?i)\bcpu[^%\n]{0,60}?(?<!\d)(\d{1,3})(?!\d)\s*%")
_MEM_RE = re.compile(r"(?i)(?:\bmem(?:ory)?[^%\n]{0,60}?|使用率[^%\n]{0,20}?)(?<!\d)(\d{1,3})(?!\d)\s*%")
_BGP_ROW = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+.*?\b(idle|connect|active|opensent|openconfirm|established)\b",
    re.I | re.M,
)
_OSPF_ROW = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+.*?\b(down|attempt|init|2-way|exstart|exchange|loading|full)\b",
    re.I | re.M,
)
_LOG_HINTS = ("%link", "%lineproto", "changed state", "状态变为", "link down", "link up",
              "updown", "transceiver", "光模块", "crc", "error")
_IF_ROW_HUAWEI = re.compile(
    r"^\s*((?:X?GE|XGE|Gi(?:gabitEthernet)?|Eth(?:ernet)?|Ten-GigabitEthernet|"
    r"Eth-Trunk|Vlanif|Tunnel|Port-channel)[\d/.:\-]*)\s+(up|down|\*down|\*up)\s+(up|down|\*down|\*up)\b",
    re.I | re.M,
)
_IF_ROW_CISCO = re.compile(
    r"^\s*((?:Gi|Fa|Te|Eth|Po|Vl|Tu|Lo)[\d/.:\-]*)\s+\S*\s*(connected|notconnect|disabled|err-disabled|monitoring)\b",
    re.I | re.M,
)
# 光模块：兼容 "Rx Power(dBm): -9.00" 与 "RX power: -9.0 dBm" 两种常见回显
_OPTICAL_LABEL = re.compile(
    r"(?i)(?:rx|tx|receive|transmit|收光|发光|接收|发送)[^\n]{0,24}?"
    r"(-?\d{1,2}(?:\.\d+)?)\s*dbm"
)
_OPTICAL_PAREN = re.compile(
    r"(?i)(?:rx|tx)\s*power\s*\(\s*dbm\s*\)\s*[:：]\s*(-?\d{1,2}(?:\.\d+)?)"
)
# 日志行内的接口对象（华为/思科/锐捷常见写法，含缩写与子接口）
# 说明：前置否定环视避免把 XGE1/0/1 里的 GE1/0/1 再切一段出来。
_LOG_IFACE = re.compile(
    r"(?<![A-Za-z0-9-])"
    r"(?P<name>(?:X?GigabitEthernet|Ten-GigabitEthernet|Ethernet|FastEthernet|Eth-Trunk"
    r"|Port-Channel|Vlanif|LoopBack|Tunnel|XGE|GE|TE|FA|ETH|PO)"
    r"\s?\d+(?:/\d+)*(?:\.\d+)?)",
    re.IGNORECASE,
)

_IFACE_TOKEN = re.compile(
    r"\b((?:X?GE|XGE|Gi(?:gabitEthernet)?|Eth(?:ernet)?|Ten-GigabitEthernet|"
    r"Eth-Trunk|Port-channel|Te|Fa)[\d/.:\-]+)",
    re.I,
)
RX_POWER_LOW_DBM = -20.0

# 接口段头：华为 `XGE1/0/1 current state : DOWN`、Cisco `Gi0/1 is up, line protocol is up`
_IFACE_HEADER = re.compile(
    r"^\s*(?P<name>[A-Za-z][A-Za-z0-9/.\-:]{1,63})\s+"
    r"(?:current state|is\s+(?:up|down|administratively\s+down))",
    re.I,
)


@dataclass(frozen=True)
class Fact:
    device: str
    kind: str
    key: str
    value: str
    intent: str
    snippet: str

    def cite(self) -> str:
        return f"[{self.device}/{self.intent}] {self.snippet}"


@dataclass
class DeviceEvidence:
    device: str
    vendor: str = ""
    collection_status: str = "not_collected"
    collected_at: str = ""
    intents: dict[str, str] = field(default_factory=dict)

    @property
    def usable(self) -> bool:
        return self.collection_status in {"ok", "partial"} and bool(self.intents)


@dataclass
class Bundle:
    devices: dict[str, DeviceEvidence] = field(default_factory=dict)
    facts: list[Fact] = field(default_factory=list)
    provided: bool = False

    def facts_for(self, devices: Iterable[str], kinds: Iterable[str] | None = None) -> list[Fact]:
        wanted = set(devices)
        kind_set = set(kinds) if kinds else None
        return [
            f for f in self.facts
            if f.device in wanted and (kind_set is None or f.kind in kind_set)
        ]

    def status_of(self, device: str) -> str:
        item = self.devices.get(device)
        return item.collection_status if item else "not_collected"

    def missing_intents(self, device: str, required: Iterable[str]) -> list[str]:
        item = self.devices.get(device)
        if item is None or not item.usable:
            return list(required)
        return [name for name in required if item.intents.get(name) not in {"ok", "empty", "partial"}]

    def vendor_of(self, device: str, fallback: str = "") -> str:
        item = self.devices.get(device)
        if item and item.vendor:
            return item.vendor
        return fallback


def _snippet(line: str, limit: int = 160) -> str:
    text = " ".join(str(line).split())
    return text[:limit]


def _intent_status(value: Any) -> tuple[str, str]:
    """返回 (status, raw)。兼容 {"raw": "...", "status": "ok"} 和纯字符串。"""
    if isinstance(value, str):
        return ("ok" if value.strip() else "empty"), value
    if isinstance(value, dict):
        raw = value.get("raw") or value.get("output") or ""
        status = str(value.get("status") or ("ok" if str(raw).strip() else "empty")).lower()
        return status, str(raw)
    return "failed", ""


def parse_device_output(payload: Any) -> Bundle:
    """解析采集结果；结构不合法时抛 ValueError，由调用方转为输入错误。"""
    bundle = Bundle(provided=payload not in (None, "", {}))
    if not bundle.provided:
        return bundle
    if not isinstance(payload, dict):
        raise ValueError("device_output 必须是 JSON 对象")
    devices = payload.get("devices", payload)
    if not isinstance(devices, dict):
        raise ValueError("device_output.devices 必须是 JSON 对象")

    for device, item in devices.items():
        if not isinstance(item, dict):
            raise ValueError(f"device_output[{device}] 必须是 JSON 对象")
        evidence = DeviceEvidence(
            device=str(device),
            vendor=str(item.get("vendor") or "").lower(),
            collection_status=str(item.get("collection_status") or "not_collected").lower(),
            collected_at=str(item.get("collected_at") or ""),
        )
        # 只按采集状态判定可用性：intents 尚未填充，不能依赖 usable 属性
        if evidence.collection_status not in {"ok", "partial"}:
            bundle.devices[evidence.device] = evidence
            continue

        intents = item.get("intents") or {}
        if not isinstance(intents, dict):
            raise ValueError(f"device_output[{device}].intents 必须是 JSON 对象")
        for name, value in intents.items():
            status, raw = _intent_status(value)
            evidence.intents[str(name)] = status
            if status in {"ok", "empty", "partial"} and raw.strip():
                bundle.facts.extend(_parse_intent(evidence.device, str(name), raw))
        bundle.devices[evidence.device] = evidence

    return bundle


def _parse_intent(device: str, intent: str, raw: str) -> list[Fact]:
    parsers = {
        "interface_status": _parse_interface_status,
        "interface_detail": _parse_interface_detail,
        "optical": _parse_optical,
        "logbuffer": _parse_logbuffer,
        "cpu_memory": _parse_cpu,
        "memory_usage": _parse_memory,
        "protocol_neighbor": _parse_neighbors,
    }
    parser = parsers.get(intent)
    if parser is None:
        return []
    return parser(device, intent, raw)


def _parse_interface_status(device: str, intent: str, raw: str) -> list[Fact]:
    facts: list[Fact] = []
    for match in _IF_ROW_HUAWEI.finditer(raw):
        iface, phy, proto = match.group(1), match.group(2).lower(), match.group(3).lower()
        facts.append(Fact(device, "interface_phy", iface, phy, intent, _snippet(match.group(0))))
        facts.append(Fact(device, "interface_proto", iface, proto, intent, _snippet(match.group(0))))
    for match in _IF_ROW_CISCO.finditer(raw):
        iface, state = match.group(1), match.group(2).lower()
        facts.append(Fact(device, "interface_phy", iface, state, intent, _snippet(match.group(0))))
    return facts


def _parse_interface_detail(device: str, intent: str, raw: str) -> list[Fact]:
    facts: list[Fact] = []
    current_iface = ""
    for line in raw.splitlines():
        lowered = line.lower()
        header = _IFACE_HEADER.search(line)
        if header:
            current_iface = header.group("name")
        if "current state" in lowered or "line protocol" in lowered or "current interface state" in lowered:
            facts.append(Fact(device, "interface_state_line", current_iface, _snippet(line), intent, _snippet(line)))
        elif "error" in lowered and re.search(r"\d", line):
            facts.append(Fact(device, "interface_errors", current_iface, _snippet(line), intent, _snippet(line)))
    return facts


def _parse_optical(device: str, intent: str, raw: str) -> list[Fact]:
    facts: list[Fact] = []
    current_iface = ""
    for line in raw.splitlines():
        iface_match = _IFACE_TOKEN.search(line)
        if iface_match:
            current_iface = iface_match.group(1)
        match = _OPTICAL_PAREN.search(line) or _OPTICAL_LABEL.search(line)
        if not match:
            continue
        try:
            dbm = float(match.group(1))
        except ValueError:
            continue
        state = "low" if dbm < RX_POWER_LOW_DBM else "ok"
        facts.append(Fact(device, "optical", current_iface, state, intent, _snippet(line)))
    return facts


def _iface_from_log(line: str) -> str:
    """从日志行里提取接口对象；提取不到返回空串。

    只做“摘取”，不做推断：宁可返回空串（调用方按“对象未关联”处理），
    也不把时间戳、槽位号之类的数字误当成接口。
    """
    match = _LOG_IFACE.search(line)
    if not match:
        return ""
    return match.group("name").replace(" ", "")


def _parse_logbuffer(device: str, intent: str, raw: str) -> list[Fact]:
    facts: list[Fact] = []
    for line in raw.splitlines():
        lowered = line.lower()
        if any(hint in lowered for hint in _LOG_HINTS) and line.strip():
            facts.append(
                Fact(device, "log_event", _iface_from_log(line), _snippet(line), intent, _snippet(line))
            )
    return facts


def _parse_cpu(device: str, intent: str, raw: str) -> list[Fact]:
    match = _CPU_RE.search(raw)
    if not match:
        return []
    value = int(match.group(1))
    if value > 100:
        return []
    return [Fact(device, "cpu", "", str(value), intent, _snippet(match.group(0)))]


def _parse_memory(device: str, intent: str, raw: str) -> list[Fact]:
    match = _MEM_RE.search(raw)
    if not match:
        return []
    value = int(match.group(1))
    if value > 100:
        return []
    return [Fact(device, "memory", "", str(value), intent, _snippet(match.group(0)))]


def _parse_neighbors(device: str, intent: str, raw: str) -> list[Fact]:
    facts: list[Fact] = []
    for match in _BGP_ROW.finditer(raw):
        peer, state = match.group(1), match.group(2).lower()
        facts.append(Fact(device, "bgp_peer", peer, state, intent, _snippet(match.group(0))))
    for match in _OSPF_ROW.finditer(raw):
        peer, state = match.group(1), match.group(2).lower()
        facts.append(Fact(device, "ospf_peer", peer, state, intent, _snippet(match.group(0))))
    return facts