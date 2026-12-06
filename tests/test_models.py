"""models.py 的单元测试：输入校验、时间解析、字段归一化、对象抽取。"""

from __future__ import annotations

import unittest
from datetime import timezone

from nat import models
from nat.models import (
    InputError,
    extract_interface,
    extract_ip,
    extract_ips,
    normalize_severity,
    normalize_status,
    normalize_vendor,
    parse_alarm,
    parse_alarms,
    parse_meta,
    _parse_time,
)


def raw_alarm(**overrides):
    base = {
        "alarm_id": "alarm-001",
        "device_name": "Core-SW-01",
        "alarm_time": "2026-12-05 10:00:00",
        "title": "接口物理状态Down",
        "detail": "GE1/0/1 down",
        "severity": "critical",
        "status": "active",
    }
    base.update(overrides)
    return base


class ParseAlarmsTest(unittest.TestCase):
    def test_accepts_list_and_wrapper(self):
        for payload in ([raw_alarm()], {"alarms": [raw_alarm()]}):
            alarms, rejected = parse_alarms(payload)
            self.assertEqual(len(alarms), 1)
            self.assertEqual(rejected, [])
            self.assertEqual(alarms[0].alarm_id, "alarm-001")

    def test_rejects_bad_container_shape(self):
        # items 是真的网管导出键，现在会被识别成空数组（见 ExtractAlarmItemsTest）
        for payload in ("x", {"alarms": {}}, 42, {"alarms": "nope"}):
            with self.assertRaises(InputError):
                parse_alarms(payload)

    def test_empty_items_wrapper_is_valid_empty_list(self):
        alarms, rejected = parse_alarms({"items": []})
        self.assertEqual((alarms, rejected), ([], []))

    def test_missing_alarm_id_is_generated_and_flagged(self):
        raw = raw_alarm()
        raw.pop("alarm_id")
        alarm, reject = parse_alarm(raw, 3)
        self.assertIsNone(reject)
        self.assertEqual(alarm.alarm_id, "NOID-0003")
        self.assertTrue(alarm.raw["_generated_id"])

    def test_invalid_entries_are_rejected_with_reason(self):
        cases = [
            ("不是对象", "告警不是 JSON 对象"),
            (raw_alarm(device_name=""), "缺少设备名称"),
            (raw_alarm(title="", detail=""), "标题与详情均为空"),
            (raw_alarm(alarm_time="昨天"), "无法解析"),
        ]
        for raw, expected in cases:
            alarm, reject = parse_alarm(raw, 0)
            self.assertIsNone(alarm)
            self.assertIn(expected, reject.reason)

    def test_object_falls_back_to_interface_in_text(self):
        alarm, _ = parse_alarm(raw_alarm(detail="接口 GigabitEthernet1/0/1 物理状态 down"), 0)
        self.assertEqual(alarm.obj, "GigabitEthernet1/0/1")

    def test_title_can_come_from_alias_field(self):
        alarm, _ = parse_alarm(raw_alarm(title="", alarm_title="CPU 利用率过高", detail=""), 0)
        self.assertEqual(alarm.title, "CPU 利用率过高")


class TimeParsingTest(unittest.TestCase):
    def test_iso_with_utc_suffix(self):
        dt = _parse_time("2026-12-05T10:00:00Z")
        self.assertEqual(dt.astimezone(timezone.utc).hour, 10)

    def test_compat_formats(self):
        for text in ("2026/12/05 10:00:00", "2026-12-05 10:00", "20261205100000"):
            dt = _parse_time(text)
            self.assertEqual((dt.year, dt.month, dt.day, dt.hour, dt.minute), (2026, 12, 5, 10, 0))

    def test_epoch_seconds_and_milliseconds(self):
        seconds = _parse_time(1764919200)
        millis = _parse_time(1764919200000)
        self.assertEqual(seconds, millis)
        self.assertEqual(seconds.tzinfo is not None, True)

    def test_naive_time_is_treated_as_local(self):
        dt = _parse_time("2026-12-05 10:00:00")
        self.assertIsNotNone(dt.tzinfo)
        self.assertEqual(dt.hour, 10)

    def test_garbage_raises(self):
        for value in ("", "abc", None, object()):
            with self.assertRaises(InputError):
                _parse_time(value)


class NormalizationTest(unittest.TestCase):
    def test_severity_aliases(self):
        cases = {"紧急": "critical", "fatal": "critical", "5": "critical", "高": "major",
                 "中": "minor", "低": "warning", "提示": "info", "": "warning", "weird": "warning"}
        for value, expected in cases.items():
            self.assertEqual(normalize_severity(value), expected, value)

    def test_vendor_aliases(self):
        cases = {"华为": "huawei", "VRP": "huawei", "华三": "h3c", "Comware": "h3c",
                 "思科": "cisco", "锐捷": "ruijie", "": "", "unknown-vendor": ""}
        for value, expected in cases.items():
            self.assertEqual(normalize_vendor(value), expected, value)

    def test_status_aliases(self):
        self.assertEqual(normalize_status("已清除"), "cleared")
        self.assertEqual(normalize_status("测试"), "test")
        self.assertEqual(normalize_status(None), "active")
        self.assertEqual(normalize_status("active"), "active")


class ExtractionTest(unittest.TestCase):
    def test_extract_interface_variants(self):
        cases = {
            "接口 GigabitEthernet1/0/1 物理状态 Down": "GigabitEthernet1/0/1",
            "GE1/0/1 down": "GE1/0/1",
            "XGE0/0/1 收光异常": "XGE0/0/1",
            "Vlanif100 协议 down": "Vlanif100",
            "Eth-Trunk1 成员口 down": "Eth-Trunk1",
            "CPU 利用率过高": "",
        }
        for text, expected in cases.items():
            self.assertEqual(extract_interface(text), expected, text)

    def test_extract_ip_skips_unspecified(self):
        self.assertEqual(extract_ip("peer 0.0.0.0 down"), "")
        self.assertEqual(extract_ip("peer 10.0.0.2 down"), "10.0.0.2")

    def test_extract_ips_deduplicates(self):
        self.assertEqual(extract_ips("10.0.0.2 与 10.0.0.3，对端 10.0.0.2"), ["10.0.0.2", "10.0.0.3"])


class ParseMetaTest(unittest.TestCase):
    def test_empty_meta(self):
        for value in (None, ""):
            self.assertEqual(parse_meta(value), {})

    def test_invalid_meta(self):
        with self.assertRaises(InputError):
            parse_meta([1, 2])
        with self.assertRaises(InputError):
            parse_meta({"device_roles": ["Core-SW-01"]})


class ExtractAlarmItemsTest(unittest.TestCase):
    """告警数组的归一化：各家网管导出的包装形状都要能吃下。"""

    def test_plain_list(self):
        items = models.extract_alarm_items([{"alarm_id": "a1"}])
        self.assertEqual(len(items), 1)

    def test_data_wrapper(self):
        items = models.extract_alarm_items({"data": [{"alarm_id": "a1"}, {"alarm_id": "a2"}]})
        self.assertEqual(len(items), 2)

    def test_nested_data_alarms(self):
        items = models.extract_alarm_items({"data": {"alarms": [{"alarm_id": "a1"}]}})
        self.assertEqual(len(items), 1)

    def test_alarm_list_alias(self):
        items = models.extract_alarm_items({"alarm_list": [1, 2, 3]})
        self.assertEqual(items, [1, 2, 3])

    def test_single_alarm_object(self):
        items = models.extract_alarm_items(
            {"alarm_id": "a1", "title": "接口 Down", "device_name": "SW1"}
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["alarm_id"], "a1")

    def test_alarm_id_map(self):
        """合并导出里 alarms 常是「ID → 告警对象」字典，不能当成未知结构。"""
        items = models.extract_alarm_items(
            {
                "alarms": {
                    "a1": {"alarm_id": "a1", "title": "接口 Down", "device_name": "SW1"},
                    "a2": {"alarm_id": "a2", "title": "光模块异常", "device_name": "SW2"},
                }
            }
        )
        self.assertEqual([item["alarm_id"] for item in items], ["a1", "a2"])

    def test_combined_payload_uses_alarm_map(self):
        """一个文件同时含 alarms/meta/devices 时，取 alarms 里的告警。"""
        payload = {
            "alarms": {
                "a1": {"alarm_id": "a1", "title": "接口 Down", "severity": "critical"},
            },
            "meta": {"device_roles": {"SW1": "access"}},
            "devices": {"SW1": {"collection_status": "ok"}},
        }
        items = models.extract_alarm_items(payload)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["alarm_id"], "a1")

    def test_meta_alarm_map_is_not_mistaken_for_alarms(self):
        """meta.alarms 里的厂商映射不是告警，不能误判。"""
        with self.assertRaises(models.InputError):
            models.extract_alarm_items({"alarms": {"a1": {"vendor": "huawei"}}})

    def test_unrecognized_object_reports_shape(self):
        with self.assertRaises(models.InputError) as ctx:
            models.extract_alarm_items({"total": 3, "page": 1, "items_total": 3})
        message = str(ctx.exception)
        self.assertIn("total", message)   # 报错要带收到的键名，用户才知道哪不对
        self.assertIn("page", message)

    def test_scalar_rejected(self):
        with self.assertRaises(models.InputError):
            models.extract_alarm_items("alarms.json")


if __name__ == "__main__":
    unittest.main()