"""闭环编排（agent）的测试：缺证据 → 补采 → 重推理 → 落盘。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tests import load_sample
from nat.agent import merge_device_payloads, run_agent
from nat.audit import AuditLog


class AgentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.alarms = load_sample("alarms.json")
        self.meta = load_sample("meta.json")
        self.devices = load_sample("device_output.json")
        self.collect = load_sample("collect_round1.json")

    def test_stops_without_collector(self) -> None:
        run = run_agent(self.alarms, self.meta, self.devices)
        self.assertEqual(run.status, "need_collect")
        self.assertEqual(len(run.rounds), 1)
        self.assertIn("缺少采集器", run.stopped_reason)
        self.assertEqual(len(run.rounds[0].tool_calls), 3)

    def test_second_round_completes(self) -> None:
        calls: list[list[dict]] = []

        def collector(tool_calls, round_no):
            calls.append(list(tool_calls))
            return self.collect

        run = run_agent(self.alarms, self.meta, self.devices, collector=collector)
        self.assertEqual(run.status, "continue_analysis")
        self.assertEqual(len(run.rounds), 2)
        self.assertEqual(len(calls), 1)
        self.assertTrue(run.rounds[0].tool_calls)
        self.assertEqual(run.rounds[1].tool_calls, [])
        self.assertIn("证据充足", run.stopped_reason)

    def test_collector_without_data_stops(self) -> None:
        run = run_agent(self.alarms, self.meta, self.devices, collector=lambda calls, n: None)
        self.assertEqual(run.status, "need_collect")
        self.assertEqual(len(run.rounds), 1)
        self.assertIn("未返回数据", run.stopped_reason)

    def test_max_rounds_guard(self) -> None:
        # 采集器始终只返回无关设备的数据，证据永远补不齐
        noise = {"devices": {"Other-SW": {"collection_status": "ok", "intents": {"cpu_memory": "CPU utilization: 10%"}}}}
        run = run_agent(
            self.alarms, self.meta, self.devices,
            collector=lambda calls, n: noise, max_rounds=2,
        )
        self.assertEqual(len(run.rounds), 2)
        self.assertEqual(run.status, "need_collect")
        self.assertIn("最大轮次", run.stopped_reason)

    def test_failed_evidence_is_not_requested_again(self) -> None:
        """同一 (设备, 意图) 失败后不得在下一轮重复申请。"""
        calls: list[list[dict]] = []
        # 只返回无关设备，证据始终补不齐，第二轮应因「无新目标」直接停止
        noise = {"devices": {"Other-SW": {
            "collection_status": "ok",
            "intents": {"cpu_memory": {"status": "ok", "raw": "CPU utilization: 10%"}},
        }}}

        def collector(tool_calls, round_no):
            calls.append(list(tool_calls))
            return noise

        audit = AuditLog()
        with self.assertLogs("nat.agent", level="INFO") as captured:
            run = run_agent(
                self.alarms, self.meta, self.devices,
                collector=collector, max_rounds=4, audit=audit,
            )

        self.assertEqual(run.status, "need_collect")
        self.assertEqual(len(calls), 1, "失败的证据不应再次申请采集")
        expected_failed = sum(
            1 for call in calls[0] if call.get("tool_name") == "device_read_collect"
        )
        self.assertEqual(len(run.failed_evidence), expected_failed)
        self.assertTrue(run.failed_evidence)
        self.assertEqual(run.failed_evidence[0]["status"], "采集失败或无回显")
        self.assertTrue(run.attempted)
        self.assertIn("不再重复申请", run.stopped_reason)
        self.assertIn("始终未补齐", run.stopped_reason)
        # 去重后的 (设备, 意图) 不重复
        keys = [(item["device"], item["intent"]) for item in run.attempted]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertTrue(any("无新的采集目标" in line for line in captured.output))

        collect_steps = [
            step for step in audit.to_dict()["steps"]
            if step.get("step") == "collect" and "跳过重复补采" in str(step.get("error", ""))
        ]
        self.assertTrue(collect_steps, "跳过重复补采应写审计")

    def test_same_device_failed_payload_is_kept_once(self) -> None:
        """采集器返回同设备失败回显：只申请一次，并记录 failed_evidence。"""
        calls: list[list[dict]] = []

        def collector(tool_calls, round_no):
            calls.append(list(tool_calls))
            payload = {"devices": {}}
            for call in tool_calls:
                if call.get("tool_name") != "device_read_collect":
                    continue
                params = call["params"]
                payload["devices"].setdefault(
                    params["device_name"],
                    {"name": params["device_name"], "collection_status": "ok", "intents": {}},
                )["intents"][params["intent"]] = {"status": "failed", "raw": ""}
            return payload

        run = run_agent(
            self.alarms, self.meta, self.devices,
            collector=collector, max_rounds=4,
        )
        self.assertEqual(len(calls), 1)
        self.assertTrue(run.failed_evidence)
        self.assertIn("始终未补齐", run.stopped_reason)
        keys = [(item["device"], item["intent"]) for item in run.attempted]
        self.assertEqual(len(keys), len(set(keys)))

    def test_merge_device_payloads(self) -> None:
        merged = merge_device_payloads(self.devices, self.collect)
        devices = merged["devices"]
        self.assertEqual(devices["Agg-SW-02"]["vendor"], "h3c")
        agg_intents = set(devices["Agg-SW-02"]["intents"])
        # 原有意图保留，新增意图追加
        self.assertIn("cpu_memory", agg_intents)
        self.assertIn("logbuffer", agg_intents)
        self.assertIn("routing_table", devices["Core-SW-01"]["intents"])
        self.assertIn("interface_status", devices["Core-SW-01"]["intents"])

    def test_merge_ignores_bad_shapes(self) -> None:
        self.assertEqual(merge_device_payloads(None, None), {"devices": {}})
        self.assertEqual(merge_device_payloads("oops", [1, 2]), {"devices": {}})
        merged = merge_device_payloads({"devices": {"D1": "not-a-dict"}}, None)
        self.assertEqual(merged, {"devices": {}})

    def test_write_creates_agent_trace(self) -> None:
        run = run_agent(self.alarms, self.meta, self.devices, collector=lambda c, n: self.collect)
        with tempfile.TemporaryDirectory() as tmp:
            written = run.write(tmp)
            trace_path = Path(tmp) / "agent.json"
            self.assertTrue(trace_path.exists())
            trace = json.loads(trace_path.read_text(encoding="utf-8"))
            self.assertEqual(trace["status"], "continue_analysis")
            self.assertEqual(len(trace["rounds"]), 2)
            self.assertIn("agent", written)
            self.assertTrue((Path(tmp) / "router.json").exists())

    def test_invalid_max_rounds(self) -> None:
        with self.assertRaises(ValueError):
            run_agent(self.alarms, self.meta, self.devices, max_rounds=0)


if __name__ == "__main__":
    unittest.main()