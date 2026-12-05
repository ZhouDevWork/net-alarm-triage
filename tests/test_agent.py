"""闭环编排（agent）的测试：缺证据 → 补采 → 重推理 → 落盘。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tests import load_sample
from nat.agent import merge_device_payloads, run_agent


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