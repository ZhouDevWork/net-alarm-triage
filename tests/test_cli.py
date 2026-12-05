"""CLI 兜底测试：异常必须转成中文提示 + 退出码 2，不向用户抛原生栈。"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests import ROOT


class CliErrorTest(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ROOT / "run.py"), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )

    def test_broken_json_exits_2_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not-json", encoding="utf-8")
            proc = self._run("route", "--alarms", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("处理失败", proc.stderr)

    def test_missing_rules_reports_rules_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(
                "--rules", str(Path(tmp) / "absent.json"),
                "route", "--alarms", str(ROOT / "samples" / "alarms.json"),
            )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("规则/命令目录错误", proc.stderr)

    def test_non_utf8_input_reports_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "gbk.json"
            bad.write_bytes(b'{"alarms": []}\xff\xfe')
            proc = self._run("route", "--alarms", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("文件编码不是 UTF-8", proc.stderr)


if __name__ == "__main__":
    unittest.main()