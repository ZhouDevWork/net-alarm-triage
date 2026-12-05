"""evidence.py 的单元测试：只摘取原则、采集失败不产出事实、各意图解析。"""

from __future__ import annotations

import unittest

from nat.evidence import parse_device_output


def bundle_for(device="Core-SW-01", status="ok", intents=None):
    return parse_device_output(
        {"devices": {device: {"vendor": "huawei", "collection_status": status,
                              "intents": intents or {}}}}
    )


class CollectionStateTest(unittest.TestCase):
    def test_empty_payload(self):
        for payload in (None, "", {}):
            bundle = parse_device_output(payload)
            self.assertFalse(bundle.provided)
            self.assertEqual(bundle.facts, [])

    def test_failed_collection_produces_no_facts(self):
        bundle = bundle_for(status="failed",
                            intents={"interface_status": "GE1/0/1 down down"})
        self.assertEqual(bundle.facts, [])
        self.assertEqual(bundle.status_of("Core-SW-01"), "failed")
        self.assertEqual(bundle.missing_intents("Core-SW-01", ["interface_status"]),
                         ["interface_status"])

    def test_not_collected_produces_no_facts(self):
        bundle = bundle_for(status="not_collected", intents={"logbuffer": "%LINK down"})
        self.assertEqual(bundle.facts, [])
        self.assertEqual(bundle.status_of("Core-SW-01"), "not_collected")

    def test_unknown_device_status_and_vendor_fallback(self):
        bundle = bundle_for()
        self.assertEqual(bundle.status_of("Nope"), "not_collected")
        self.assertEqual(bundle.vendor_of("Nope", fallback="h3c"), "h3c")
        self.assertEqual(bundle.missing_intents("Nope", ["cpu_memory"]), ["cpu_memory"])

    def test_missing_intent_listed_but_present_intent_not(self):
        bundle = bundle_for(intents={"interface_status": "GE1/0/1 up up"})
        self.assertEqual(bundle.missing_intents("Core-SW-01", ["interface_status", "optical"]),
                         ["optical"])


class ParserTest(unittest.TestCase):
    def test_interface_status(self):
        bundle = bundle_for(intents={"interface_status": "GE1/0/1  down  down\nXGE0/0/1  up  up"})
        facts = bundle.facts_for(["Core-SW-01"], ["interface_phy"])
        self.assertEqual([f.key for f in facts], ["GE1/0/1", "XGE0/0/1"])
        self.assertEqual([f.value for f in facts], ["down", "up"])
        self.assertTrue(facts[0].cite().startswith("[Core-SW-01/interface_status]"))

    def test_optical_low_and_ok(self):
        raw = "GigabitEthernet1/0/1\n  Rx Power(dBm) : -24.30\n  Tx Power(dBm) : -2.10"
        bundle = bundle_for(intents={"optical": raw})
        rx = [f for f in bundle.facts if f.kind == "optical"]
        self.assertEqual(rx[0].key, "GigabitEthernet1/0/1")
        self.assertIn("low", [f.value for f in rx])

        bundle_ok = bundle_for(intents={"optical": "RX power: -9.0 dBm"})
        self.assertEqual([f.value for f in bundle_ok.facts], ["ok"])

    def test_cpu_and_memory(self):
        bundle = bundle_for(intents={"cpu_memory": "CPU utilization for five seconds: 92%",
                                     "memory_usage": "Memory utilization: 63%"})
        self.assertEqual({f.kind: f.value for f in bundle.facts}, {"cpu": "92", "memory": "63"})

    def test_cpu_out_of_range_is_dropped(self):
        bundle = bundle_for(intents={"cpu_memory": "CPU utilization: 1000%"})
        self.assertEqual(bundle.facts, [])

    def test_neighbors(self):
        raw = ("10.0.0.2  1  Full/DR  00:00:39  10.0.0.1  GE1/0/1\n"
               "10.0.0.3  1  Down     00:00:10  10.0.0.1  GE1/0/2")
        bundle = bundle_for(intents={"protocol_neighbor": raw})
        states = {f.key: f.value for f in bundle.facts if f.kind == "ospf_peer"}
        self.assertEqual(states, {"10.0.0.2": "full", "10.0.0.3": "down"})

    def test_logbuffer_keeps_matching_lines_only(self):
        raw = ("2026-12-05 10:00:01 %LINK-3-UPDOWN: Interface GE1/0/1, changed state to down\n"
               "2026-12-05 10:00:02 %SHELL-5-LOGIN: user admin logged in")
        bundle = bundle_for(intents={"logbuffer": raw})
        self.assertEqual(len(bundle.facts), 1)
        self.assertIn("changed state to down", bundle.facts[0].snippet)

    def test_plain_string_intent_is_treated_as_ok(self):
        bundle = bundle_for(intents={"cpu_memory": "CPU utilization: 75%"})
        self.assertEqual(bundle.devices["Core-SW-01"].intents["cpu_memory"], "ok")
        self.assertEqual(bundle.facts[0].value, "75")

    def test_structured_intent_skips_failed_status(self):
        bundle = bundle_for(intents={"cpu_memory": {"raw": "CPU 90%", "status": "failed"}})
        self.assertEqual(bundle.facts, [])


class InvalidShapeTest(unittest.TestCase):
    def test_invalid_structures_raise(self):
        with self.assertRaises(ValueError):
            parse_device_output([1])
        with self.assertRaises(ValueError):
            parse_device_output({"devices": [1]})
        with self.assertRaises(ValueError):
            parse_device_output({"devices": {"Core-SW-01": "raw"}})
        with self.assertRaises(ValueError):
            parse_device_output({"devices": {"Core-SW-01": {"collection_status": "ok",
                                                           "intents": ["x"]}}})


if __name__ == "__main__":
    unittest.main()