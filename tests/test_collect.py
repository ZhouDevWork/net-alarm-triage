"""设备采集（v26.1）单元测试：全部离线，用 FakeTransport 代替真实 SSH。

覆盖：清单解析与环境变量密码、只读拦截、接口模板跳过、采集结果形状、
单台失败不影响整体、分页关闭命令仅会话级下发。
"""

import os
import unittest
from pathlib import Path
from unittest import mock

import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from nat import collect, pipeline  # noqa: E402
from nat.evidence import parse_device_output  # noqa: E402


class FakeTransport:
    """按命令回放固定回显；记录收到的命令，便于断言只读。"""

    def __init__(self, replies=None, fail=False):
        self.replies = replies or {}
        self.commands: list[str] = []
        self.fail = fail
        self.closed = False

    def run(self, command: str) -> str:
        self.commands.append(command)
        if self.fail:
            raise RuntimeError("连接中断")
        return self.replies.get(command, "display output\n")

    def close(self) -> None:
        self.closed = True


class InventoryTest(unittest.TestCase):
    def test_parse_dict_inventory(self):
        devices = collect.load_inventory(
            {"devices": [{"name": "SW1", "host": "10.0.0.1", "username": "ops", "password": "p", "vendor": "huawei"}]}
        )
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].port, 22)
        self.assertEqual(devices[0].protocol, "ssh")

    def test_password_from_env(self):
        with mock.patch.dict(os.environ, {"NAT_DEV_SW_2_PASSWORD": "secret"}, clear=False):
            devices = collect.load_inventory(
                {"devices": [{"name": "SW-2", "host": "10.0.0.2", "username": "ops", "password": ""}]}
            )
        self.assertEqual(devices[0].password, "secret")

    def test_missing_password_rejected(self):
        with self.assertRaises(collect.CollectError):
            collect.load_inventory({"devices": [{"name": "SW3", "host": "10.0.0.3", "username": "ops"}]})

    def test_missing_host_rejected(self):
        with self.assertRaises(collect.CollectError):
            collect.load_inventory({"devices": [{"name": "SW4", "username": "ops", "password": "p"}]})

    def test_missing_inventory_file(self):
        with self.assertRaises(collect.CollectError):
            collect.load_inventory(ROOT / "config" / "no-such-devices.json")

    def test_enable_flag_parsing(self):
        devices = collect.load_inventory(
            {
                "devices": [
                    {"name": "ON", "host": "10.0.0.1", "username": "ops", "password": "p"},
                    {"name": "OFF", "host": "10.0.0.2", "username": "ops", "password": "p", "enable": False},
                    {"name": "OFFSTR", "host": "10.0.0.3", "username": "ops", "password": "p",
                     "enable": "false"},
                    {"name": "OFFZERO", "host": "10.0.0.4", "username": "ops", "password": "p",
                     "enable": 0},
                    {"name": "ONSTR", "host": "10.0.0.5", "username": "ops", "password": "p",
                     "enable": "true"},
                    {"name": "ONONE", "host": "10.0.0.6", "username": "ops", "password": "p",
                     "enable": 1},
                ]
            }
        )
        flags = {device.name: device.enabled for device in devices}
        self.assertEqual(
            flags,
            {"ON": True, "OFF": False, "OFFSTR": False, "OFFZERO": False,
             "ONSTR": True, "ONONE": True},
        )


class CollectDeviceTest(unittest.TestCase):
    def setUp(self):
        self.commands_cfg = pipeline.load_commands()

    def test_interface_intent_skipped(self):
        # interface_detail 需要接口参数，未指定接口时不应猜默认接口
        self.assertEqual(collect.intent_commands("interface_detail", "huawei", self.commands_cfg), [])

    def test_collect_success_shape(self):
        transport = FakeTransport()
        device = collect.Device(name="SW1", host="10.0.0.1", username="ops", password="p", vendor="huawei")
        result = collect.collect_device(
            device, ["interface_status", "device_health"], self.commands_cfg, transport_factory=lambda _d: transport
        )
        self.assertEqual(result["collection_status"], "ok")
        self.assertEqual(set(result["intents"]), {"interface_status", "device_health"})
        self.assertTrue(transport.closed)
        self.assertTrue(all(command.startswith("display") for command in transport.commands))

    def test_write_command_blocked(self):
        # 把某条只读命令替换成写命令，验证执行前会被白名单拦下
        bad_cfg = {**self.commands_cfg, "vendors": {**self.commands_cfg["vendors"]}}
        bad_cfg["vendors"]["huawei"] = {
            **bad_cfg["vendors"]["huawei"],
            "intents": {**bad_cfg["vendors"]["huawei"]["intents"], "device_health": ["save"]},
        }
        device = collect.Device(name="SW1", host="10.0.0.1", username="ops", password="p", vendor="huawei")
        with self.assertRaises(collect.CollectError):
            collect.collect_device(device, ["device_health"], bad_cfg, transport_factory=lambda _d: FakeTransport())

    def test_transport_failure_isolated(self):
        device = collect.Device(name="SW1", host="10.0.0.1", username="ops", password="p", vendor="huawei")
        result = collect.collect_device(
            device, ["device_health"], self.commands_cfg, transport_factory=lambda _d: FakeTransport(fail=True)
        )
        self.assertEqual(result["collection_status"], "failed")
        self.assertTrue(result["intents"]["device_health"]["status"].startswith("failed"))

    def test_paging_off_sends_session_command(self):
        transport = FakeTransport()
        device = collect.Device(
            name="SW1", host="10.0.0.1", username="ops", password="p", vendor="huawei", paging_off=True
        )
        collect.collect_device(device, ["device_health"], self.commands_cfg, transport_factory=lambda _d: transport)
        self.assertEqual(transport.commands[0], "screen-length 0 temporary")

    def test_collect_devices_parseable(self):
        devices = [
            collect.Device(name="SW1", host="10.0.0.1", username="ops", password="p", vendor="huawei"),
            collect.Device(name="SW2", host="10.0.0.2", username="ops", password="p", vendor="huawei"),
        ]
        transport = FakeTransport(replies={"display cpu-usage": "CPU utilization for five seconds: 12%"})
        payload = collect.collect_devices(
            devices, ["cpu_memory"], self.commands_cfg, transport_factory=lambda _d: transport
        )
        self.assertEqual(set(payload["devices"]), {"SW1", "SW2"})
        bundle = parse_device_output(payload)
        self.assertEqual(len(bundle.facts_for(["SW1"])), 1)

    def test_collect_devices_skips_disabled_without_transport(self):
        devices = [
            collect.Device(name="SW1", host="10.0.0.1", username="ops", password="p",
                           vendor="huawei", enabled=False),
            collect.Device(name="SW2", host="10.0.0.2", username="ops", password="p",
                           vendor="huawei", enabled=False),
        ]
        factory = mock.Mock()
        with self.assertLogs("nat.collect", level="INFO") as captured:
            payload = collect.collect_devices(
                devices, ["cpu_memory"], self.commands_cfg, transport_factory=factory
            )
        self.assertEqual(payload, {"devices": {}})
        factory.assert_not_called()
        self.assertTrue(any("跳过采集" in line for line in captured.output))


if __name__ == "__main__":
    unittest.main()
