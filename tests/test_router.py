"""调度路由测试：过滤、去重、分组、契约结构。"""

from __future__ import annotations

import unittest

from tests import load_sample
from nat.models import parse_alarms, parse_meta
from nat.router import filter_alarms, group_alarms, route
from nat.rules import load_rules


class RouterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_rules()
        cls.alarms, cls.rejected = parse_alarms(load_sample("alarms.json"))
        cls.meta = parse_meta(load_sample("meta.json"))

    def test_parse_and_filter(self) -> None:
        self.assertEqual(len(self.alarms), 5)
        self.assertEqual(self.rejected, [])
        active, dropped = filter_alarms(self.alarms, self.rules)
        kept = {alarm.alarm_id for alarm in active}
        self.assertIn("alarm-001", kept)
        self.assertIn("alarm-003", kept)
        dropped_ids = {item["alarm_id"] for item in dropped}
        self.assertIn("alarm-004", dropped_ids)  # 测试告警被过滤
        self.assertIn("alarm-005", dropped_ids)  # 60 秒内重复告警被去重
        self.assertNotIn("alarm-001", dropped_ids)

    def test_groups_separate_faults(self) -> None:
        active, _ = filter_alarms(self.alarms, self.rules)
        groups = group_alarms(active, self.rules)
        self.assertEqual(len(groups), 2, [g.ids for g in groups])
        by_ids = {tuple(sorted(group.ids)): group for group in groups}
        self.assertIn(("alarm-001", "alarm-002"), by_ids)
        self.assertIn(("alarm-003",), by_ids)
        core = by_ids[("alarm-001", "alarm-002")]
        self.assertEqual(core.devices, ["Core-SW-01"])
        self.assertEqual(core.fault_types["alarm-001"], "link_down")
        self.assertEqual(core.fault_types["alarm-002"], "route_adjacency_down")

    def test_route_contract(self) -> None:
        contract, result = route(self.alarms, self.rules, meta=self.meta)
        self.assertEqual(set(contract), {"status", "reason", "alarm_group", "tool_calls"})
        self.assertEqual(contract["status"], "need_collect")
        for item in contract["alarm_group"]:
            self.assertEqual(set(item), {"group_name", "alarm_ids", "category"})
        self.assertEqual(len(contract["alarm_group"]), 2)
        names = {call["tool_name"] for call in contract["tool_calls"]}
        self.assertEqual(names, {"device_read_collect"})
        self.assertTrue(result.audit)
        self.assertTrue(all(audit["fault_type"] for audit in result.audit))

    def test_coverage_is_respected(self) -> None:
        coverage = {
            "Core-SW-01": {
                "status": "ok",
                "intents": ["interface_status", "interface_detail", "optical", "logbuffer",
                            "protocol_neighbor", "routing_table"],
            },
            "Agg-SW-02": {
                "status": "ok",
                "intents": ["cpu_memory", "memory_usage", "device_health", "logbuffer"],
            },
        }
        contract, result = route(self.alarms, self.rules, meta=self.meta, coverage=coverage)
        self.assertEqual(contract["tool_calls"], [])
        self.assertEqual(contract["status"], "continue_analysis")

    def test_same_interface_outside_window_stays_separate(self) -> None:
        raw = [
            {
                "alarm_id": "w1", "device_name": "D1", "alarm_time": "2026-12-05 10:00:00",
                "alarm_title": "接口GE1/0/1 Down",
                "alarm_detail": "Interface GigabitEthernet1/0/1 changed state to down",
                "severity": "critical",
            },
            {
                "alarm_id": "w2", "device_name": "D1", "alarm_time": "2026-12-05 12:00:00",
                "alarm_title": "接口GE1/0/1 Down",
                "alarm_detail": "Interface GigabitEthernet1/0/1 changed state to down",
                "severity": "major",
            },
        ]
        alarms, rejected = parse_alarms(raw)
        self.assertEqual(rejected, [])
        active, _ = filter_alarms(alarms, self.rules)
        self.assertEqual(len(active), 2, "超出时间窗的同接口告警不应被去重")
        groups = group_alarms(active, self.rules)
        self.assertEqual(len(groups), 2, [g.ids for g in groups])

    def test_shared_ip_does_not_merge_unrelated_types(self) -> None:
        raw = [
            {
                "alarm_id": "s1", "device_name": "D1", "alarm_time": "2026-12-05 10:00:00",
                "alarm_title": "CPU利用率过高",
                "alarm_detail": "CPU utilization 92%, gateway 10.0.0.1",
                "severity": "major",
            },
            {
                "alarm_id": "s2", "device_name": "D2", "alarm_time": "2026-12-05 10:00:20",
                "alarm_title": "检测到异常攻击流量",
                "alarm_detail": "attack flood from 10.0.0.1",
                "severity": "major",
            },
        ]
        alarms, _ = parse_alarms(raw)
        groups = group_alarms(alarms, self.rules)
        self.assertEqual(len(groups), 2, "仅共享同一 IP 的资源/安全告警不得并组")

    def test_shared_peer_ip_merges_peer_link_down(self) -> None:
        raw = [
            {
                "alarm_id": "p1", "device_name": "D1", "alarm_time": "2026-12-05 10:00:00",
                "alarm_title": "接口GE1/0/1 Down",
                "alarm_detail": "Interface GigabitEthernet1/0/1 down, peer 10.0.0.2",
                "severity": "critical",
            },
            {
                "alarm_id": "p2", "device_name": "D2", "alarm_time": "2026-12-05 10:00:10",
                "alarm_title": "接口GE2/0/1 Down",
                "alarm_detail": "Interface GigabitEthernet2/0/1 down, peer 10.0.0.2",
                "severity": "critical",
            },
        ]
        alarms, _ = parse_alarms(raw)
        groups = group_alarms(alarms, self.rules)
        self.assertEqual(len(groups), 1, [g.ids for g in groups])
        self.assertEqual(groups[0].devices, ["D1", "D2"])

    def test_useless_when_all_filtered(self) -> None:
        alarms = [alarm for alarm in self.alarms if alarm.alarm_id == "alarm-004"]
        contract, result = route(alarms, self.rules)
        self.assertEqual(contract["status"], "useless")
        self.assertEqual(result.groups, [])


if __name__ == "__main__":
    unittest.main()