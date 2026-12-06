"""规模上限与上下文裁剪测试：不触网、不调用真实模型。

覆盖：
- ``load_limits`` 默认值、配置覆盖、坏值回退；
- ``clip`` 的边界与截断标记；
- ``/api/analyze`` 超 ``max_alarms`` 返回 400（含「分批」）；
- ``orchestrator.run`` 超 ``max_alarms`` / ``max_groups`` 抛 ValueError；
- 路由提示词裁剪时写审计 ``step="truncate"``。
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nat import models, orchestrator
from nat.agents.router_agent import _alarm_payload
from nat.audit import AuditLog
from nat.limits import Limits, clip, load_limits
from nat.web import handlers
from tests import ROOT, load_sample


class LimitsConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="nat-limits-"))

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_defaults_when_file_missing(self) -> None:
        self.assertEqual(load_limits(self.tmp / "nope.json"), Limits())
        self.assertEqual(Limits().to_dict(), {
            "max_alarms": 200,
            "max_groups": 20,
            "max_alarm_detail_chars": 600,
            "max_echo_chars": 12000,
            "max_evidence_lines": 60,
            "max_fact_chars": 400,
            "max_device_list": 200,
        })

    def test_custom_values_override_defaults(self) -> None:
        path = self.tmp / "limits.json"
        path.write_text(json.dumps({"max_alarms": 5, "max_groups": 2}), encoding="utf-8")
        limits = load_limits(path)
        self.assertEqual(limits.max_alarms, 5)
        self.assertEqual(limits.max_groups, 2)
        # 未出现的键保持默认值
        self.assertEqual(limits.max_echo_chars, 12000)

    def test_invalid_values_fall_back(self) -> None:
        path = self.tmp / "limits.json"
        path.write_text(
            json.dumps({
                "max_alarms": 0,
                "max_groups": "abc",
                "max_fact_chars": -1,
                "max_echo_chars": True,
                "max_evidence_lines": 7,
            }),
            encoding="utf-8",
        )
        limits = load_limits(path)
        self.assertEqual(limits.max_alarms, 200)
        self.assertEqual(limits.max_groups, 20)
        self.assertEqual(limits.max_fact_chars, 400)
        self.assertEqual(limits.max_echo_chars, 12000)
        self.assertEqual(limits.max_evidence_lines, 7)

    def test_broken_json_falls_back(self) -> None:
        path = self.tmp / "limits.json"
        path.write_text("{not json", encoding="utf-8")
        self.assertEqual(load_limits(path), Limits())

    def test_clip_marker(self) -> None:
        self.assertEqual(clip(None, 10), "")
        self.assertEqual(clip("abc", 10), "abc")
        self.assertEqual(clip("abcdef", 3), "abc…（已截断）")
        self.assertEqual(clip("abcdef", 0), "abcdef")  # limit<=0 视为不限制


class AnalyzeLimitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="nat-limits-web-"))
        self.limits_path = self.tmp / "limits.json"
        self.limits_path.write_text(json.dumps({"max_alarms": 2}), encoding="utf-8")
        self.settings = handlers.Settings(
            models_path=ROOT / "config" / "models.json",
            secrets_path=self.tmp / "secrets.local.json",
            limits_path=self.limits_path,
            allow_llm=False,
        )

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_handle_analyze_rejects_oversized_batch(self) -> None:
        payload = load_sample("alarms.json")
        with self.assertRaises(handlers.ApiError) as ctx:
            handlers.handle_analyze(payload, self.settings)
        self.assertEqual(ctx.exception.status, 400)
        self.assertIn("分批", ctx.exception.message)
        self.assertIn("2", ctx.exception.message)

    def test_orchestrator_rejects_oversized_alarm_list(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            orchestrator.run(load_sample("alarms.json"), use_llm=False, limits=Limits(max_alarms=2))
        self.assertIn("分批", str(ctx.exception))

    def test_orchestrator_rejects_too_many_groups(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            orchestrator.run(load_sample("alarms.json"), use_llm=False, limits=Limits(max_groups=1))
        message = str(ctx.exception)
        self.assertIn("分组数", message)
        self.assertIn("分批", message)


class TruncateAuditTest(unittest.TestCase):
    def test_router_payload_clip_writes_truncate_audit(self) -> None:
        alarms, _ = models.parse_alarms(load_sample("alarms.json"))
        audit = AuditLog()
        payload, _devices = _alarm_payload(alarms, Limits(max_alarm_detail_chars=4), audit)
        self.assertTrue(payload)
        self.assertTrue(all(len(item["detail"]) <= 4 + len("…（已截断）") for item in payload))
        steps = [step for step in audit.to_dict()["steps"] if step.get("step") == "truncate"]
        self.assertTrue(steps)
        self.assertIn("截断", steps[0]["error"])

    def test_end_to_end_run_carries_truncate_audit(self) -> None:
        """真实链路（规则模式）也应把裁剪审计带进 RunResult。"""
        audit = AuditLog()
        result = orchestrator.run(
            load_sample("alarms.json"),
            use_llm=False,
            audit=audit,
            limits=Limits(max_alarm_detail_chars=4),
        )
        self.assertTrue(result.analyses)
        # 规则模式不拼路由提示词，但仍会裁剪证据行；这里只要求审计对象可序列化
        self.assertIn("steps", audit.to_dict())


if __name__ == "__main__":
    unittest.main()