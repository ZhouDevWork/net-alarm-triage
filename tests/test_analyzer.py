"""根因推理测试：根因判定、因果链、证据、置信度、报告结构与命令安全。"""

from __future__ import annotations

import unittest

from tests import load_sample
from nat import safecheck
from nat.analyzer import _commands_for, _format_template, analyze_all, iface_key, render_report
from nat.evidence import parse_device_output
from nat.models import parse_alarms, parse_meta
from nat.router import route
from nat.rules import load_commands, load_rules
from nat.summarizer import push_message


class AnalyzerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_rules()
        cls.commands = load_commands()
        cls.alarms, _ = parse_alarms(load_sample("alarms.json"))
        cls.meta = parse_meta(load_sample("meta.json"))
        cls.bundle = parse_device_output(load_sample("device_output.json"))
        cls.contract, cls.route_result = route(cls.alarms, cls.rules, meta=cls.meta)
        cls.analyses = analyze_all(cls.route_result, cls.rules, cls.bundle, cls.meta, cls.commands)
        cls.by_root = {analysis.root_alarm.alarm_id: analysis for analysis in cls.analyses}

    def test_core_group_root_and_derived(self) -> None:
        analysis = self.by_root["alarm-001"]
        self.assertEqual(analysis.root_type, "link_down")
        self.assertEqual([alarm.alarm_id for alarm, _ in analysis.derived], ["alarm-002"])
        self.assertEqual(analysis.hypotheses[0].confidence, "高")
        self.assertEqual(analysis.risk, "高")

    def test_core_group_evidence_cited(self) -> None:
        analysis = self.by_root["alarm-001"]
        evidence = " ".join(analysis.hypotheses[0].evidence)
        self.assertIn("Core-SW-01", evidence)
        self.assertIn("-24.30", evidence)  # 收光功率回显被引用
        self.assertIn("changed state to down", evidence)  # 日志被引用

    def test_optical_hypothesis(self) -> None:
        analysis = self.by_root["alarm-001"]
        statements = [item.statement for item in analysis.hypotheses]
        self.assertTrue(any("收光功率过低" in text for text in statements))

    def test_cpu_group_single_root(self) -> None:
        analysis = self.by_root["alarm-003"]
        self.assertEqual(analysis.root_type, "cpu_high")
        self.assertEqual(analysis.derived, [])
        self.assertEqual(analysis.hypotheses[0].confidence, "中")

    def test_report_structure_and_safety(self) -> None:
        report = render_report(self.by_root["alarm-001"])
        for heading in (
            "# 故障分析报告",
            "## 故障分组概况",
            "## 告警因果判定",
            "## 根因推测",
            "## 影响范围评估",
            "## 优先排查步骤",
            "## 风险标记",
        ):
            self.assertIn(heading, report)
        self.assertIn("根源告警：alarm-001", report)
        self.assertIn("衍生告警列表", report)
        self.assertNotIn("system-view", report)
        self.assertNotIn("save", report)

    def test_all_commands_are_read_only(self) -> None:
        for analysis in self.analyses:
            for step in analysis.steps:
                for _vendor, command in step.commands:
                    verdict = safecheck.check(command)
                    self.assertTrue(verdict["safe"], f"出现非只读命令：{command}（{verdict['reason']}）")

    def test_brief_is_subset_of_report(self) -> None:
        analysis = self.by_root["alarm-001"]
        brief = push_message(analysis)
        self.assertIn("下方为完整分析报告，供运维人员点开复核。", brief)
        self.assertIn("风险等级：高", brief)
        self.assertIn("根源 1 条", brief)

    def test_missing_device_output_reduces_confidence(self) -> None:
        contract, result = route(self.alarms, self.rules, meta=self.meta)
        analyses = analyze_all(result, self.rules, parse_device_output(None), self.meta, self.commands)
        core = next(item for item in analyses if item.root_alarm and item.root_alarm.alarm_id == "alarm-001")
        self.assertLessEqual(
            ["高", "中", "低"].index(core.hypotheses[0].confidence),
            1,
        )
        self.assertTrue(any("采集" in text for text in core.missing_evidence))

    # ---- 接口名归一化与证据对象匹配 ----

    def test_iface_key_normalizes_abbreviations(self) -> None:
        self.assertEqual(iface_key("GE1/0/1"), iface_key("GigabitEthernet1/0/1"))
        self.assertEqual(iface_key("XGE1/0/1"), iface_key("XGigabitEthernet1/0/1"))
        self.assertEqual(iface_key("Eth-Trunk1"), iface_key("Eth-Trunk1"))
        self.assertNotEqual(iface_key("GE1/0/1"), iface_key("GE1/0/2"))

    def _single_analysis(self, obj_line: str, intents: dict, detail: str):
        raw = [{
            "alarm_id": "x1", "device_name": "D1", "alarm_time": "2026-12-05 10:00:00",
            "alarm_title": f"接口{obj_line} Down",
            "alarm_detail": detail,
            "severity": "critical",
            "vendor": "huawei",
        }]
        alarms, _ = parse_alarms(raw)
        _, route_result = route(alarms, self.rules, meta=None)
        bundle = parse_device_output({"devices": {"D1": {
            "vendor": "huawei", "collection_status": "ok", "intents": intents,
        }}})
        analyses = analyze_all(route_result, self.rules, bundle, {}, self.commands)
        self.assertEqual(len(analyses), 1)
        return analyses[0]

    def test_abbreviated_object_matches_full_iface_in_output(self) -> None:
        analysis = self._single_analysis(
            "GE1/0/1",
            {"interface_detail": "GigabitEthernet1/0/1 current state : DOWN\nLine protocol current state : DOWN"},
            "Interface GE1/0/1 changed state to down",
        )
        evidence = " ".join(analysis.hypotheses[0].evidence)
        self.assertIn("GigabitEthernet1/0/1 current state", evidence)

    def test_other_port_down_is_not_cited(self) -> None:
        analysis = self._single_analysis(
            "GE1/0/1",
            {"interface_detail": (
                "GigabitEthernet1/0/1 current state : DOWN\n"
                "Line protocol current state : DOWN\n"
                "GigabitEthernet1/0/2 current state : DOWN\n"
                "Line protocol current state : DOWN"
            )},
            "Interface GigabitEthernet1/0/1 changed state to down",
        )
        evidence = " ".join(analysis.hypotheses[0].evidence)
        self.assertIn("GigabitEthernet1/0/1 current state", evidence)
        self.assertNotIn("GigabitEthernet1/0/2", evidence)

    def test_admin_shutdown_log_is_not_cited(self) -> None:
        analysis = self._single_analysis(
            "GE1/0/1",
            {"logbuffer": "Dec  5 09:00:00: Interface GigabitEthernet1/0/1 shutdown by admin"},
            "Interface GigabitEthernet1/0/1 changed state to down",
        )
        evidence = " ".join(analysis.hypotheses[0].evidence)
        self.assertNotIn("shutdown by admin", evidence)

    def test_log_about_other_port_not_cited(self) -> None:
        analysis = self._single_analysis(
            "GE1/0/1",
            {"logbuffer": (
                "Dec  5 10:00:00 %%LINK-3-UPDOWN: GigabitEthernet1/0/1 changed state to down\n"
                "Dec  5 10:00:03 %%LINK-3-UPDOWN: GigabitEthernet1/0/2 changed state to down"
            )},
            "Interface GE1/0/1 changed state to down",
        )
        evidence = " ".join(analysis.hypotheses[0].evidence)
        self.assertIn("GigabitEthernet1/0/1 changed state to down", evidence)
        self.assertNotIn("GigabitEthernet1/0/2", evidence)

    def test_log_without_object_kept_with_note(self) -> None:
        analysis = self._single_analysis(
            "GE1/0/1",
            {"logbuffer": "Dec  5 10:00:00 Interface changed state to down"},
            "Interface GE1/0/1 changed state to down",
        )
        evidence = " ".join(analysis.hypotheses[0].evidence)
        self.assertIn("changed state to down", evidence)
        self.assertIn("未关联具体接口", evidence)

    def test_recovery_log_is_not_cited(self) -> None:
        analysis = self._single_analysis(
            "GE1/0/1",
            {"logbuffer": "Dec  5 10:00:09 %%LINK-3-UPDOWN: GigabitEthernet1/0/1 changed state to up"},
            "Interface GE1/0/1 changed state to down",
        )
        evidence = " ".join(analysis.hypotheses[0].evidence)
        self.assertNotIn("changed state to up", evidence)

    def test_business_mapping_requires_exact_match(self) -> None:
        meta = dict(self.meta)
        meta["business_map"] = {
            "Core-SW-01": "核心业务",       # 精确命中设备名
            "Core-SW": "模糊键",            # 仅子串命中，应降级为低可信
        }
        _, route_result = route(self.alarms, self.rules, meta=meta)
        analyses = analyze_all(route_result, self.rules, self.bundle, meta, self.commands)
        core = next(item for item in analyses if item.root_alarm.alarm_id == "alarm-001")
        mapped_line = next(line for line in core.impact if line.startswith("业务映射："))
        self.assertIn("Core-SW-01 → 核心业务", mapped_line)
        self.assertNotIn("模糊键", mapped_line)
        fuzzy_line = next(line for line in core.impact if line.startswith("（低可信）"))
        self.assertIn("Core-SW → 模糊键", fuzzy_line)

    def test_sensitive_command_hidden_by_default(self) -> None:
        cfg = {
            "default_vendor": "huawei",
            "vendors": {"huawei": {"label": "华为", "intents": {
                "logbuffer": ["display logbuffer", "display saved-configuration"],
            }}},
        }
        cmds, _fell_back, hidden = _commands_for(cfg, "huawei", "logbuffer", "", "huawei")
        self.assertIn("display logbuffer", cmds)
        self.assertNotIn("display saved-configuration", cmds)
        self.assertEqual(hidden, ["display saved-configuration"])
        shown, _, hidden_full = _commands_for(cfg, "huawei", "logbuffer", "", "huawei", allow_sensitive=True)
        self.assertIn("display saved-configuration", shown)
        self.assertEqual(hidden_full, [])

    def test_impact_template_with_stray_braces_does_not_crash(self) -> None:
        self.assertEqual(_format_template("{objects} 中断", "GE1/0/1"), "GE1/0/1 中断")
        self.assertIn("GE1/0/1", _format_template("{objects} {unknown_key}", "GE1/0/1"))


if __name__ == "__main__":
    unittest.main()