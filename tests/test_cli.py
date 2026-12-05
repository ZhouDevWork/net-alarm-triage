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


    def test_check_cmd_offline_still_returns_verdict(self) -> None:
        """无 key / --no-llm 时 check-cmd 也必须给出静态结论（模型只做补充）。"""
        proc = self._run("--no-llm", "check-cmd", "display version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn('"safe": true', proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)

    def test_check_cmd_rejects_write_command(self) -> None:
        proc = self._run("--no-llm", "check-cmd", "system-view")
        self.assertEqual(proc.returncode, 1)
        self.assertIn('"safe": false', proc.stdout)


if __name__ == "__main__":
    unittest.main()
