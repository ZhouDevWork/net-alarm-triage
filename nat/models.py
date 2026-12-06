"""告警与元数据的数据模型、输入校验。

设计原则：
1. 所有外部输入先在这里收敛为强类型对象，下游不再处理裸 dict 的字段缺失问题；
2. 校验失败不静默丢弃，统一进入 Rejected，由调用方写入审计文件；
3. 时间统一转为带时区的 datetime，避免窗口比较时 naive/aware 混用报错。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

LOCAL_TZ = datetime.now().astimezone().tzinfo or timezone(timedelta(hours=8))

SEVERITY_ALIASES: dict[str, str] = {
    "critical": "critical", "fatal": "critical", "紧急": "critical", "严重": "critical", "5": "critical",
    "major": "major", "重要": "major", "高": "major", "4": "major",
    "minor": "minor", "次要": "minor", "中": "minor", "3": "minor",
    "warning": "warning", "警告": "warning", "低": "warning", "2": "warning",
    "info": "info", "提示": "info", "通知": "info", "正常": "info", "1": "info",
}

VENDOR_ALIASES: dict[str, str] = {
    "huawei": "huawei", "华为": "huawei", "vrp": "huawei", "ce": "huawei", "s": "huawei",
    "h3c": "h3c", "华三": "h3c", "新华三": "h3c", "comware": "h3c",
    "cisco": "cisco", "思科": "cisco", "ios": "cisco", "nxos": "cisco", "ios-xe": "cisco",
    "ruijie": "ruijie", "锐捷": "ruijie", "rgos": "ruijie",
}

CLEARED_STATUS = {"cleared", "auto_cleared", "auto-cleared", "resolved", "clear", "已清除", "自动清除", "已恢复"}
TEST_STATUS = {"test", "testing", "演练", "测试", "模拟"}

_TIME_PATTERNS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y%m%d%H%M%S",
)


class InputError(ValueError):
    """输入不合法。"""


def _parse_time(value: Any) -> datetime:
    """接受 ISO8601 / 常见本地格式 / epoch 秒或毫秒。"""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e11:  # 毫秒
            seconds /= 1000.0
        dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise InputError("告警时间为空")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            dt = None
            for pattern in _TIME_PATTERNS:
                try:
                    dt = datetime.strptime(text, pattern)
                    break
                except ValueError:
                    continue
            if dt is None:
                raise InputError(f"告警时间无法解析：{value!r}")
    else:
        raise InputError(f"告警时间类型不支持：{type(value).__name__}")

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=LOCAL_TZ)
    return dt.astimezone(LOCAL_TZ)


def normalize_severity(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text in SEVERITY_ALIASES:
        return SEVERITY_ALIASES[text]
    for alias, canonical in SEVERITY_ALIASES.items():
        if alias and alias in text:
            return canonical
    return "warning"


def normalize_vendor(value: Any) -> str:
    text = str(value or "").strip().lower()
    return VENDOR_ALIASES.get(text, "")


def normalize_status(value: Any) -> str:
    text = str(value or "active").strip().lower()
    if text in CLEARED_STATUS:
        return "cleared"
    if text in TEST_STATUS:
        return "test"
    return text or "active"


@dataclass
class Alarm:
    alarm_id: str
    device_name: str
    alarm_time: datetime
    title: str
    detail: str
    severity: str
    status: str = "active"
    vendor: str = ""
    obj: str = ""
    source: str = ""
    correlation_id: str = ""
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def text(self) -> str:
        return f"{self.title} {self.detail}".strip()

    @property
    def identity(self) -> str:
        return self.obj or extract_interface(self.text) or extract_ip(self.text) or ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "alarm_id": self.alarm_id,
            "device_name": self.device_name,
            "alarm_time": self.alarm_time.strftime("%Y-%m-%d %H:%M:%S"),
            "title": self.title,
            "detail": self.detail,
            "severity": self.severity,
            "status": self.status,
            "vendor": self.vendor,
            "object": self.obj,
            "source": self.source,
            "correlation_id": self.correlation_id,
        }


@dataclass
class Rejected:
    index: int
    alarm_id: str
    reason: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False)


_INTERFACE_RE = re.compile(
    r"\b((?:Ten-?GigabitEthernet|X?GigabitEthernet|GE|Gi|XGE|Eth-?Trunk|Ethernet|Eth|"
    r"Port-?channel|Po|Vlan-?interface|Vlanif|Tunnel|Te|Fa|FastEthernet)\s?\d[\d/\.:\-]*)",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def extract_interface(text: str) -> str:
    match = _INTERFACE_RE.search(text or "")
    return match.group(1).replace(" ", "") if match else ""


def extract_ip(text: str) -> str:
    for match in _IP_RE.finditer(text or ""):
        ip = match.group(0)
        if ip not in {"0.0.0.0", "255.255.255.255"}:
            return ip
    return ""


def extract_ips(text: str) -> list[str]:
    seen: list[str] = []
    for match in _IP_RE.finditer(text or ""):
        ip = match.group(0)
        if ip not in {"0.0.0.0", "255.255.255.255"} and ip not in seen:
            seen.append(ip)
    return seen


def parse_alarm(raw: Any, index: int) -> tuple[Alarm | None, Rejected | None]:
    """单条告警解析。返回 (Alarm, None) 或 (None, Rejected)。"""
    if not isinstance(raw, dict):
        return None, Rejected(index, "", "告警不是 JSON 对象", {"raw": raw})

    alarm_id = str(raw.get("alarm_id") or raw.get("alarmId") or "").strip()
    generated = False
    if not alarm_id:
        alarm_id = f"NOID-{index:04d}"
        generated = True

    device = str(raw.get("device_name") or raw.get("device") or "").strip()
    if not device:
        return None, Rejected(index, alarm_id, "缺少设备名称 device_name", raw)

    title = str(raw.get("title") or raw.get("alarm_title") or "").strip()
    detail = str(raw.get("detail") or raw.get("alarm_detail") or "").strip()
    if not title and not detail:
        return None, Rejected(index, alarm_id, "告警标题与详情均为空，无有效信息", raw)

    try:
        alarm_time = _parse_time(raw.get("alarm_time") or raw.get("time") or raw.get("timestamp"))
    except InputError as exc:
        return None, Rejected(index, alarm_id, str(exc), raw)

    alarm = Alarm(
        alarm_id=alarm_id,
        device_name=device,
        alarm_time=alarm_time,
        title=title,
        detail=detail,
        severity=normalize_severity(raw.get("severity") or raw.get("level")),
        status=normalize_status(raw.get("status")),
        vendor=normalize_vendor(raw.get("vendor") or raw.get("manufacturer")),
        obj=str(raw.get("object") or "").strip() or extract_interface(f"{title} {detail}"),
        source=str(raw.get("source") or raw.get("alarm_source") or "").strip(),
        correlation_id=str(raw.get("correlation_id") or "").strip(),
        raw=raw,
    )
    alarm.raw["_generated_id"] = generated
    return alarm, None


#: 各家网管/监控导出的告警数组常见键名，按优先顺序尝试
ALARM_LIST_KEYS = (
    "alarms",
    "alarm_list",
    "alarmlist",
    "alarmList",
    "data",
    "result",
    "records",
    "items",
    "list",
    "rows",
)

#: 只有这些字段齐全，才把一个对象当作"单条告警"而不是"包装容器"
_ALARM_ID_FIELDS = frozenset({"alarm_id", "id", "uuid", "alarmid"})
_ALARM_TITLE_FIELDS = frozenset(
    {"title", "alarm_title", "alarm_name", "name", "summary", "description", "content"}
)
_ALARM_DEVICE_FIELDS = frozenset(
    {"device", "device_name", "devicename", "hostname", "host", "source", "object"}
)


def _looks_like_alarm(obj: dict) -> bool:
    """判断一个对象是告警本身，还是 {"data": [...]} 这类包装。"""
    keys = {str(k).lower() for k in obj}
    has_title = bool(keys & _ALARM_TITLE_FIELDS)
    has_device_or_level = bool(keys & _ALARM_DEVICE_FIELDS) or "severity" in keys or "level" in keys
    return (bool(keys & _ALARM_ID_FIELDS) and (has_title or has_device_or_level)) or (
        has_title and has_device_or_level
    )


def _alarm_map_values(obj: dict) -> list[Any] | None:
    """识别「告警 ID → 告警对象」字典；全部值都是告警时才认定，避免误吞 meta。"""
    if not obj:
        return None
    values = list(obj.values())
    if not all(isinstance(value, dict) and _looks_like_alarm(value) for value in values):
        return None
    return values


def _shape_of(payload: Any) -> str:
    """描述收到的结构，供报错时指出"到底哪不对"，避免用户只能猜。"""
    if isinstance(payload, dict):
        keys = [str(k) for k in payload][:8]
        return "JSON 对象（键：" + "、".join(keys) + "）"
    if isinstance(payload, list):
        return "JSON 数组"
    return type(payload).__name__


def extract_alarm_items(payload: Any, depth: int = 0) -> list[Any]:
    """把常见导出形状归一为告警数组。

    支持：数组本身、{"alarms": [...]}、{"data": [...]}、{"data": {"alarms": [...]}}、
    以及单条告警对象；识别不了时抛 InputError 并说明收到的结构。
    """
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        raise InputError(f"无法识别告警数据：收到 {_shape_of(payload)}，需要告警数组或其包装对象")

    lowered = {str(k).lower(): k for k in payload}
    for name in ALARM_LIST_KEYS:
        key = lowered.get(name.lower())
        if key is None:
            continue
        value = payload[key]
        if isinstance(value, list):
            return value
        if isinstance(value, dict) and depth < 2:
            mapped = _alarm_map_values(value)
            if mapped is not None:
                return mapped
            try:
                return extract_alarm_items(value, depth + 1)
            except InputError:
                continue  # 这一层不是数组，继续尝试其它键
    mapped = _alarm_map_values(payload)
    if mapped is not None:
        return mapped
    if _looks_like_alarm(payload):
        return [payload]  # 单条告警直接当成一条
    raise InputError(
        f"无法识别告警列表：收到 {_shape_of(payload)}。"
        "支持直接数组、{\"alarms\": [...]}，或 data/result/records/items 等包装"
    )


def parse_alarms(payload: Any) -> tuple[list[Alarm], list[Rejected]]:
    """接受数组或常见包装对象；结构无法识别时抛 InputError。"""
    items = extract_alarm_items(payload)

    alarms: list[Alarm] = []
    rejected: list[Rejected] = []
    for index, item in enumerate(items):
        alarm, reject = parse_alarm(item, index)
        if alarm is not None:
            alarms.append(alarm)
        if reject is not None:
            rejected.append(reject)
    return alarms, rejected


def parse_meta(payload: Any) -> dict[str, Any]:
    """告警元数据：容忍省略，但类型必须正确。"""
    if payload in (None, ""):
        return {}
    if not isinstance(payload, dict):
        raise InputError("meta 必须是 JSON 对象")
    for key in ("alarms", "device_roles", "business_map"):
        if key in payload and not isinstance(payload[key], dict):
            raise InputError(f"meta.{key} 必须是 JSON 对象")
    return payload


def select(alarms: Iterable[Alarm], **criteria: Any) -> list[Alarm]:
    """按字段精确过滤的小工具，供测试与调试使用。"""
    result = []
    for alarm in alarms:
        if all(getattr(alarm, key, None) == value for key, value in criteria.items()):
            result.append(alarm)
    return result