"""编排与文件输出测试：契约落盘、报告/简报生成、异常输入。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tests import ROOT, SAMPLES, load_sample
from nat import pipeline


class PipelineTest(unittest.TestCase):
    def test_run_files_writes_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = pipeline.run_files(
                SAMPLES / "alarms.json",
                meta_path=SAMPLES / "meta.json",
                devices_path=SAMPLES / "device_output.json",
                out_dir=tmp,
            )
            out = Path(tmp)
            self.assertTrue((out / "router.json").is_file())
            self.assertTrue((out / "audit.json").is_file())
            self.assertEqual(len(list((out / "reports").glob("*.md"))), 2)
            self.assertEqual(len(list((out / "briefs").glob("*.txt"))), 2)

            contract = json.loads((out / "router.json").read_text(encoding="utf-8"))
            self.assertEqual(set(contract), {"status", "reason", "alarm_group", "tool_calls"})
            self.assertEqual(len(result.reports), 2)

            for report_path in (out / "reports").glob("*.md"):
                text = report_path.read_text(encoding="utf-8")
                self.assertIn("# 故障分析报告", text)
                self.assertIn("## 风险标记", text)
            for brief_path in (out / "briefs").glob("*.txt"):
                self.assertIn("下方为完整分析报告", brief_path.read_text(encoding="utf-8"))

    def test_run_without_device_output(self) -> None:
        result = pipeline.run(load_sample("alarms.json"), load_sample("meta.json"), None)
        self.assertEqual(result.contract["status"], "need_collect")
        self.assertTrue(result.contract["tool_calls"])
        self.assertTrue(all(item.missing_evidence for item in result.analyses))

    def test_bad_json_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                pipeline.run_files(bad)
            with self.assertRaises(FileNotFoundError):
                pipeline.run_files(Path(tmp) / "missing.json")

    def test_input_shape_errors(self) -> None:
        with self.assertRaises(Exception):
            pipeline.run("not-a-list")
        with self.assertRaises(ValueError):
            pipeline.run(load_sample("alarms.json"), None, {"devices": "oops"})


if __name__ == "__main__":
    unittest.main()