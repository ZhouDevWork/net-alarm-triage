"""命令安全校验测试：只读放行、写操作拒绝、注入拒绝。"""

from __future__ import annotations

import unittest

from tests import ROOT  # noqa: F401  确保 sys.path 就绪
from nat import safecheck


class SafeCheckTest(unittest.TestCase):
    def test_read_only_commands_allowed(self) -> None:
        allowed = [
            ("display interface brief", "huawei"),
            ("display current-configuration", "huawei"),
            ("display ospf peer", "h3c"),
            ("show ip route", "cisco"),
            ("show interfaces status", "ruijie"),
            ("display version", ""),
        ]
        for command, vendor in allowed:
            with self.subTest(command=command):
                verdict = safecheck.check(command, vendor)
                self.assertEqual(set(verdict), {"safe", "reason"})
                self.assertTrue(verdict["safe"], verdict["reason"])

    def test_write_commands_rejected(self) -> None:
        blocked = [
            "system-view",
            "save",
            "reboot",
            "undo shutdown",
            "interface GigabitEthernet0/0/1",
            "configure terminal",
            "write memory",
            "reload",
            "delete flash:/vrpcfg.zip",
            "display version ; reboot",
            "display version | include sysname",
            "display version\nreboot",
            "",
        ]
        for command in blocked:
            with self.subTest(command=command):
                verdict = safecheck.check(command, "huawei")
                self.assertFalse(verdict["safe"], command)

    def test_redirect_blocked(self) -> None:
        # 重定向会向设备本地写文件，按写操作拒绝
        self.assertFalse(safecheck.check("display current-configuration > flash:/cfg.txt", "huawei")["safe"])

    def test_assert_safe_raises(self) -> None:
        with self.assertRaises(safecheck.UnsafeCommand):
            safecheck.assert_safe("reboot", "huawei")
        self.assertEqual(safecheck.assert_safe("display clock", "huawei"), "display clock")

    def test_render_command_guards_interface(self) -> None:
        template = "display interface {interface}"
        self.assertEqual(safecheck.render_command(template, "GE1/0/1"), "display interface GE1/0/1")
        with self.assertRaises(safecheck.UnsafeCommand):
            safecheck.render_command(template, "GE1/0/1; reboot")
        with self.assertRaises(safecheck.UnsafeCommand):
            safecheck.render_command(template, "GE1/0/1 all")


if __name__ == "__main__":
    unittest.main()