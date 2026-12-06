"""WebUI 测试：真实起一个临时端口服务，用 urllib 走 HTTP。

覆盖：静态页与安全头、分析接口、命令校验、模型设置读写（脱敏）、
非法输入、路径穿越、超大请求、非回环地址拒绝启动。
所有测试离线运行（allow_llm=False 或 secrets 指向临时空文件）。
"""

import json
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request
from argparse import Namespace
from pathlib import Path

from nat import __version__
from nat.web import Settings, make_server
from tests import ROOT


class WebApiTest(unittest.TestCase):
    PASSWORD = "test-pass"

    @classmethod
    def setUpClass(cls):
        # 鉴权密码必须在构造 Settings/SessionStore 之前注入环境变量，
        # 否则 SessionStore 会随机生成密码，测试无法登录。
        cls._old_password = os.environ.get("NAT_ADMIN_PASSWORD")
        cls._had_password = "NAT_ADMIN_PASSWORD" in os.environ
        os.environ["NAT_ADMIN_PASSWORD"] = cls.PASSWORD
        cls.tmp = Path(tempfile.mkdtemp(prefix="nat-web-"))
        cls.secrets_path = cls.tmp / "secrets.local.json"
        # 复制一份注册表到临时目录：save_roles 用例不能改动仓库里的 config/models.json
        cls.models_path = cls.tmp / "models.json"
        shutil.copy(ROOT / "config" / "models.json", cls.models_path)
        cls.settings = Settings(
            models_path=cls.models_path,
            secrets_path=cls.secrets_path,
            allow_llm=False,  # 测试不触网
        )
        cls.server = make_server("127.0.0.1", 0, cls.settings)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        shutil.rmtree(cls.tmp, ignore_errors=True)
        if cls._had_password:
            os.environ["NAT_ADMIN_PASSWORD"] = cls._old_password
        else:
            os.environ.pop("NAT_ADMIN_PASSWORD", None)

    def setUp(self):
        self.cookie = self.login()

    # ---- 辅助 ----
    def login(self, password=None):
        """登录并返回可直接放进 Cookie 头的 ``nat_session=...`` 片段。"""
        status, body, headers = self.request(
            "/api/login",
            {"password": self.PASSWORD if password is None else password},
            auth=False,
        )
        self.assertEqual(status, 200, body)
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("nat_session=", set_cookie)
        return set_cookie.split(";", 1)[0]

    def request(self, path, payload=None, method=None, raw_body=None, headers=None,
                auth=True):
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
        if raw_body is not None:
            data = raw_body
        req = urllib.request.Request(self.base + path, data=data,
                                     method=method or ("POST" if data is not None else "GET"))
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        # 服务端 HTTP/1.0，响应后关闭连接；显式要求关闭，避免复用陈旧连接时
        # Windows 偶发 WinError 10053。
        req.add_header("Connection", "close")
        if payload is not None:
            req.add_header("Content-Type", "application/json")
        # 登录接口本身不带旧 Cookie；其它请求默认携带已登录会话。
        if auth and getattr(self, "cookie", None):
            req.add_header("Cookie", self.cookie)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(), dict(resp.headers)

    def api_error(self, path, payload):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request(path, payload)
        body = json.loads(ctx.exception.read().decode("utf-8"))
        return ctx.exception.code, body.get("error", "")

    def delete_provider(self, name):
        """清理用例写入的临时 provider，避免污染同类的共享注册表。"""
        status, body, _ = self.request(
            "/api/models", {"action": "delete_provider", "name": name}
        )
        self.assertEqual(status, 200, body)

    # ---- 静态页 ----
    def test_index_and_security_headers(self):
        status, body, headers = self.request("/")
        text = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("网络告警根因分析 Agent", text)
        self.assertIn("故障分析", text)
        self.assertIn("/static/app.js", text)
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_static_assets_available(self):
        for name in ("app.js", "style.css"):
            status, body, _ = self.request(f"/static/{name}")
            self.assertEqual(status, 200)
            self.assertTrue(body)

    def test_file_boxes_have_delete_button(self):
        # 上传区是"文件盒子 + 删除按钮"，且分析后会自动清空选择（防重复/混用）
        status, body, _ = self.request("/")
        self.assertEqual(status, 200)
        html = body.decode("utf-8")
        for marker in ('class="file-box"', 'id="del-alarms"', 'id="del-meta"',
                       'id="del-devices"', 'id="btn-clear-files"'):
            self.assertIn(marker, html)

        status, body, _ = self.request("/static/app.js")
        js = body.decode("utf-8")
        self.assertIn("function resetFiles", js)
        self.assertIn("已清空文件选择", js)
        self.assertIn("已移除", js)

    def test_download_buttons_present(self):
        # 分析结果支持下载：TXT / JSON / 全部分析结果 JSON
        status, body, _ = self.request("/")
        html = body.decode("utf-8")
        self.assertIn('id="btn-download-all"', html)

        status, body, _ = self.request("/static/app.js")
        js = body.decode("utf-8")
        for marker in ("下载 TXT", "下载 JSON", "function downloadText",
                       "告警分析结果-", "application/json"):
            self.assertIn(marker, js)

    def test_static_traversal_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/static/../run.py")
        self.assertEqual(ctx.exception.code, 404)

    # ---- 分析 ----
    def test_analyze_sample(self):
        alarms = json.loads((ROOT / "samples" / "alarms.json").read_text(encoding="utf-8"))
        status, body, _ = self.request("/api/analyze", {"alarms": alarms})
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "need_collect")  # 未提供采集回显
        self.assertEqual(len(data["groups"]), 2)
        for group in data["groups"]:
            self.assertTrue(group["brief"])
            self.assertIn("# 故障分析报告", group["report"])
            self.assertIn("## 根因推测", group["report"])
        self.assertEqual(data["models"]["route"], "规则引擎")
        self.assertIn("dropped", data["audit"])

    def test_analyze_accepts_wrapped_object(self):
        raw = json.loads((ROOT / "samples" / "alarms.json").read_text(encoding="utf-8"))
        alarms = raw["alarms"] if isinstance(raw, dict) else raw
        status, body, _ = self.request("/api/analyze", {"alarms": {"alarms": alarms}})
        self.assertEqual(status, 200)

    def test_analyze_accepts_deeply_wrapped_alarm_list(self):
        """华为 eSight / NCE 这类 {"data": {"alarms": [...]}} 也要能直接分析。"""
        raw = json.loads((ROOT / "samples" / "alarms.json").read_text(encoding="utf-8"))
        alarms = raw["alarms"] if isinstance(raw, dict) else raw
        status, body, _ = self.request("/api/analyze", {"alarms": {"data": {"alarms": alarms}}})
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(len(data["groups"]), 2)

    def test_analyze_accepts_single_alarm_object(self):
        status, body, _ = self.request(
            "/api/analyze",
            {
                "alarms": {
                    "alarm_id": "a1",
                    "alarm_time": "2026-12-06 10:00:00",
                    "title": "接口 GE1/0/1 Down",
                    "device_name": "Core-SW-01",
                    "severity": "critical",
                }
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body.decode("utf-8"))["groups"]), 1)

    def test_analyze_unrecognized_object_reports_keys(self):
        code, message = self.api_error("/api/analyze", {"deadline": 3, "offset": 0})
        self.assertEqual(code, 400)
        self.assertIn("deadline", message)  # 报错要指出收到的键，而不是只说"必须是数组"

    def test_analyze_rejects_bad_payload(self):
        code, message = self.api_error("/api/analyze", {"alarms": "not-a-list"})
        self.assertEqual(code, 400)
        self.assertIn("alarms", message)

    def test_sample_endpoint(self):
        status, body, _ = self.request("/api/sample")
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertIn("alarms", data)
        self.assertTrue(data["alarms"])

    # ---- 命令校验 ----
    def test_check_command_safe_and_unsafe(self):
        _, body, _ = self.request("/api/check-command", {"command": "display version"})
        safe = json.loads(body.decode("utf-8"))
        self.assertTrue(safe["safe"])
        self.assertFalse(safe["model_note"])

        _, body, _ = self.request("/api/check-command", {"command": "system-view"})
        unsafe = json.loads(body.decode("utf-8"))
        self.assertFalse(unsafe["safe"])
        self.assertIn("拒绝执行", unsafe["reason"])

    def test_check_command_rejects_empty(self):
        code, _ = self.api_error("/api/check-command", {"command": "  "})
        self.assertEqual(code, 400)

    # ---- 模型设置 ----
    def test_models_get_masked(self):
        status, body, _ = self.request("/api/models")
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(status, 200)
        names = {p["name"] for p in data["providers"]}
        self.assertEqual(names, {"deepseek", "qwen", "kimi"})
        for provider in data["providers"]:
            self.assertNotIn("api_key", provider)  # 绝不回显明文
            self.assertIn("masked_key", provider)
        self.assertEqual(set(data["roles"]), {"router", "analyzer", "summarizer", "safecheck"})

    def test_models_get_exposes_protocol_retry_and_env(self):
        status, body, _ = self.request("/api/models")
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(status, 200)
        for provider in data["providers"]:
            for key in ("protocol", "retry", "env_name", "env_available", "supported"):
                self.assertIn(key, provider, f"{provider['name']} 缺少 {key}")
            self.assertIsInstance(provider["env_available"], bool)
            self.assertIsInstance(provider["supported"], bool)
        deepseek = next(p for p in data["providers"] if p["name"] == "deepseek")
        self.assertEqual(deepseek["protocol"], "openai")
        self.assertEqual(deepseek["retry"], "default")
        self.assertTrue(deepseek["supported"])
        self.assertEqual(data["defaults"]["protocol"], "openai")
        self.assertEqual(data["defaults"]["retry"], "default")

    def test_models_catalog_get(self):
        status, body, _ = self.request("/api/models/catalog")
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(status, 200)
        vendors = {v["id"]: v for v in data["vendors"]}
        self.assertEqual(
            set(vendors), {"openai", "anthropic", "kimi", "qwen", "deepseek", "bedrock"}
        )
        for vendor in vendors.values():
            for key in ("base_url", "model", "protocol", "env_name",
                        "env_available", "supported", "env_hint"):
                self.assertIn(key, vendor, f"{vendor['id']} 缺少 {key}")
        self.assertEqual(vendors["bedrock"]["env_name"], "AWS_BEARER_TOKEN_BEDROCK")
        for name in ("anthropic", "bedrock"):
            self.assertFalse(vendors[name]["supported"], name)
        for name in ("openai", "kimi", "qwen", "deepseek"):
            self.assertTrue(vendors[name]["supported"], name)

    def test_models_catalog_fetch_rejects_unsaved_provider(self):
        code, message = self.api_error("/api/models/catalog", {"name": "not-saved"})
        self.assertEqual(code, 400)
        self.assertIn("尚未保存", message)

    def test_models_catalog_fetch_requires_key(self):
        self.request(
            "/api/models",
            {
                "action": "save_provider",
                "name": "catalog-nokey",
                "base_url": "https://catalog.example/v1",
                "model": "m",
            },
        )
        try:
            code, message = self.api_error("/api/models/catalog", {"name": "catalog-nokey"})
        finally:
            self.delete_provider("catalog-nokey")
        self.assertEqual(code, 400)
        self.assertIn("Key", message)

    def test_models_catalog_fetch_rejects_unsupported_protocol(self):
        self.request(
            "/api/models",
            {
                "action": "save_provider",
                "name": "catalog-anthropic",
                "base_url": "https://anthropic.example/v1",
                "model": "m",
                "protocol": "anthropic",
                "api_key": "sk-anthropic-test",
            },
        )
        try:
            code, message = self.api_error("/api/models/catalog", {"name": "catalog-anthropic"})
        finally:
            self.delete_provider("catalog-anthropic")
        self.assertEqual(code, 400)
        self.assertIn("协议", message)

    def test_models_catalog_fetch_success_uses_mocked_llm(self):
        self.request(
            "/api/models",
            {
                "action": "save_provider",
                "name": "catalog-openai",
                "base_url": "https://catalog.example/v1",
                "model": "m",
                "api_key": "sk-catalog-test",
            },
        )
        try:
            with mock.patch("nat.llm.fetch_models", return_value=["b-model", "a-model"]) as fetched:
                status, body, _ = self.request("/api/models/catalog", {"name": "catalog-openai"})
        finally:
            self.delete_provider("catalog-openai")
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["models"], ["b-model", "a-model"])
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["provider"], "catalog-openai")
        fetched.assert_called_once()
        self.assertEqual(fetched.call_args[0][0], "https://catalog.example/v1")

    def test_save_provider_persists_protocol_and_retry(self):
        status, body, _ = self.request(
            "/api/models",
            {
                "action": "save_provider",
                "name": "proto-anthropic",
                "base_url": "https://proto.example/v1",
                "model": "claude-x",
                "protocol": "anthropic",
                "retry": "strong",
                "api_key": "sk-proto-test",
            },
        )
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(status, 200, data)
        _, body, _ = self.request("/api/models")
        models_data = json.loads(body.decode("utf-8"))
        entry = next(p for p in models_data["providers"] if p["name"] == "proto-anthropic")
        self.assertEqual(entry["protocol"], "anthropic")
        self.assertEqual(entry["retry"], "strong")
        # 协议未接入调用层：必须标记为不支持，usable 不能被这类 provider 撑起来
        self.assertFalse(entry["supported"])

    def test_save_provider_rejects_bad_protocol_and_retry(self):
        code, message = self.api_error(
            "/api/models",
            {
                "action": "save_provider",
                "name": "bad-proto",
                "base_url": "https://bad.example/v1",
                "model": "m",
                "protocol": "grpc",
            },
        )
        self.assertEqual(code, 400)
        self.assertIn("协议", message)

        code, message = self.api_error(
            "/api/models",
            {
                "action": "save_provider",
                "name": "bad-retry",
                "base_url": "https://bad.example/v1",
                "model": "m",
                "retry": "sometimes",
            },
        )
        self.assertEqual(code, 400)
        self.assertIn("重试", message)

    def test_save_keys_masked_and_persisted(self):
        new_key = "sk-unit-test-1234567890"
        status, body, _ = self.request(
            "/api/models", {"action": "save_keys", "keys": {"qwen": new_key}}
        )
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertTrue(data["saved"])
        self.assertNotIn(new_key, body.decode("utf-8"))
        self.assertIn("sk-u****90", data["masked"]["qwen"])
        # 落盘后再次读取仍是脱敏值
        _, body2, _ = self.request("/api/models")
        again = json.loads(body2.decode("utf-8"))
        assert "api_key" not in body2.decode("utf-8")
        qwen = next(p for p in again["providers"] if p["name"] == "qwen")
        self.assertTrue(qwen["has_key"])

    def test_save_keys_rejects_unknown_provider(self):
        code, message = self.api_error("/api/models", {"action": "save_keys", "keys": {"nope": "x"}})
        self.assertEqual(code, 400)
        self.assertIn("nope", message)

    def test_save_keys_never_appears_in_response_or_logs(self):
        """完整 key 不得出现在响应体、脱敏摘要或后端日志里。"""
        full_key = "sk-log-capture-abcdef1234567890"
        with self.assertLogs("nat", level="DEBUG") as captured:
            status, body, _ = self.request(
                "/api/models", {"action": "save_keys", "keys": {"qwen": full_key}}
            )
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertNotIn(full_key, text)
        data = json.loads(text)
        self.assertNotIn(full_key, json.dumps(data, ensure_ascii=False))
        self.assertNotIn(full_key, "\n".join(captured.output))

    def test_save_roles_validates(self):
        roles = {
            "router": {"primary": "qwen", "fallback": None},
            "analyzer": {"primary": "deepseek", "fallback": None},
            "summarizer": {"primary": "kimi", "fallback": None},
            "safecheck": {"primary": "qwen"},
        }
        status, body, _ = self.request("/api/models", {"action": "save_roles", "roles": roles})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body.decode("utf-8"))["saved"])

        bad = {"router": {"primary": "not-exist"}}
        code, _ = self.api_error("/api/models", {"action": "save_roles", "roles": bad})
        self.assertEqual(code, 400)

    # ---- 异常与防护 ----
    def test_get_on_analyze_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/api/analyze")
        self.assertEqual(ctx.exception.code, 405)

    def test_bad_json_body_raw(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/api/analyze", raw_body=b"{not json",
                         headers={"Content-Type": "application/json"})
        self.assertEqual(ctx.exception.code, 400)

    def test_oversized_body(self):
        big = b'{"alarms": ["' + b"a" * (5 * 1024 * 1024 + 16) + b'"]}'
        failed = False
        try:
            self.request("/api/analyze", raw_body=big,
                         headers={"Content-Type": "application/json"})
        except urllib.error.HTTPError as exc:
            failed = exc.code == 413
        except (ConnectionError, OSError):
            failed = True  # 服务端提前关闭连接，同样视为拒绝
        self.assertTrue(failed)
        # 服务仍然健康
        status, _, _ = self.request("/api/models")
        self.assertEqual(status, 200)

    def test_unknown_api_404(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.request("/api/nope")
        self.assertEqual(ctx.exception.code, 404)


class WebStartupGuardTest(unittest.TestCase):
    def test_non_loopback_host_refused(self):
        import run as cli

        args = Namespace(host="0.0.0.0", port="8765", models=None, secrets=None,
                         rules=None, commands=None, llm=True, allow_sensitive=False)
        # 不真正起服务：非法 host 在构造 Settings 之前就返回
        self.assertEqual(cli.cmd_web(args), 2)

    def test_bad_port_refused(self):
        import run as cli

        args = Namespace(host="127.0.0.1", port="abc", models=None, secrets=None,
                         rules=None, commands=None, llm=True, allow_sensitive=False)
        self.assertEqual(cli.cmd_web(args), 2)

    def test_public_bind_requires_env(self):
        """0.0.0.0 仅在 NAT_ALLOW_PUBLIC_BIND=1 时放行（容器场景）。"""
        import os
        from unittest.mock import patch

        import run as cli

        args = Namespace(host="0.0.0.0", port="65535", models=None, secrets=None,
                         rules=None, commands=None, llm=True, allow_sensitive=False)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NAT_ALLOW_PUBLIC_BIND", None)
            self.assertEqual(cli.cmd_web(args), 2)  # 默认拒绝
        with patch.dict(os.environ, {"NAT_ALLOW_PUBLIC_BIND": "1"}, clear=False):
            with patch("nat.web.serve", side_effect=SystemExit(0)) as serve:
                with self.assertRaises(SystemExit):
                    cli.cmd_web(args)
                serve.assert_called_once()  # 已通过守卫并尝试监听


if __name__ == "__main__":
    unittest.main()

class CollectApiTest(unittest.TestCase):
    """v26.1 设备采集与版本历史接口：设备清单用临时文件，采集过程被替换为假数据（不触网）。"""

    PASSWORD = "test-pass"

    @classmethod
    def setUpClass(cls):
        cls._old_password = os.environ.get("NAT_ADMIN_PASSWORD")
        cls._had_password = "NAT_ADMIN_PASSWORD" in os.environ
        os.environ["NAT_ADMIN_PASSWORD"] = cls.PASSWORD
        cls.tmp = Path(tempfile.mkdtemp(prefix="nat-collect-"))
        cls.inventory = cls.tmp / "devices.local.json"
        cls.inventory.write_text(
            json.dumps(
                {
                    "devices": [
                        {"name": "SW1", "host": "10.0.0.1", "username": "ops", "password": "p", "vendor": "huawei"},
                        # enable=false：仍出现在清单里，但 /api/collect 必须跳过并返回 disabled
                        {"name": "SW2", "host": "10.0.0.2", "username": "ops", "password": "p",
                         "vendor": "huawei", "enable": False},
                        # 字符串 "false" 同样按禁用处理
                        {"name": "SW3", "host": "10.0.0.3", "username": "ops", "password": "p",
                         "vendor": "huawei", "enable": "false"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        # 注册表也复制到临时目录：用例会新增/删除自定义 provider，不能改动仓库配置
        cls.models = cls.tmp / "models.json"
        shutil.copy(ROOT / "config" / "models.json", cls.models)
        cls.settings = Settings(
            models_path=cls.models,
            secrets_path=cls.tmp / "secrets.local.json",
            inventory_path=cls.inventory,
            changelog_path=ROOT / "CHANGELOG.md",
            allow_llm=False,
        )
        cls.server = make_server("127.0.0.1", 0, cls.settings)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        shutil.rmtree(cls.tmp, ignore_errors=True)
        if cls._had_password:
            os.environ["NAT_ADMIN_PASSWORD"] = cls._old_password
        else:
            os.environ.pop("NAT_ADMIN_PASSWORD", None)

    def setUp(self):
        self.cookie = self.login()

    def _http(self, path, payload=None, cookie=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data, method="POST" if payload is not None else "GET")
        req.add_header("Content-Type", "application/json")
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers)

    def login(self):
        status, body, headers = self._http("/api/login", {"password": self.PASSWORD})
        self.assertEqual(status, 200, body)
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("nat_session=", set_cookie)
        return set_cookie.split(";", 1)[0]

    def request(self, path, payload=None):
        status, body, _ = self._http(path, payload, cookie=self.cookie)
        return status, json.loads(body.decode())

    def test_version(self):
        status, data = self.request("/api/version")
        self.assertEqual(status, 200)
        self.assertEqual(data["version"], __version__)

    def test_changelog(self):
        status, data = self.request("/api/changelog")
        self.assertEqual(status, 200)
        self.assertIn("v26.1", data["text"])
        self.assertEqual(data["version"], __version__)


    # ---- 自定义模型服务（v26.1.1） ----

    def test_save_custom_provider_and_key(self):
        status, data = self.request(
            "/api/models",
            {
                "action": "save_provider",
                "name": "my-gateway",
                "label": "自建网关",
                "base_url": "https://gateway.example.com/v1",
                "model": "deepseek-v4.1-flash",
                "temperature": 0.3,
                "api_key": "sk-test-1234567890",
            },
        )
        self.assertEqual(status, 200, data)
        self.assertTrue(data["created"])
        self.assertTrue(data["has_key"])
        _, models = self.request("/api/models")
        entry = next(p for p in models["providers"] if p["name"] == "my-gateway")
        self.assertEqual(entry["model"], "deepseek-v4.1-flash")
        self.assertFalse(entry["builtin"])
        self.assertTrue(entry["has_key"])
        # 接口只能回脱敏值，不能出现原文
        self.assertNotIn("sk-test-1234567890", json.dumps(models))
        stored = json.loads(self.settings.secrets_path.read_text(encoding="utf-8"))
        self.assertEqual(stored["providers"]["my-gateway"]["api_key"], "sk-test-1234567890")

    def test_save_provider_rejects_bad_input(self):
        cases = [
            {"name": "Bad Name", "base_url": "https://x.example/v1", "model": "m"},
            {"name": "ok-name", "base_url": "ftp://x.example", "model": "m"},
            {"name": "ok-name", "base_url": "https://x.example/v1", "model": ""},
            {"name": "ok-name", "base_url": "https://x.example/v1", "model": "m", "temperature": "hot"},
            {"name": "ok-name", "base_url": "https://x.example/v1", "model": "m", "temperature": 9},
        ]
        for body in cases:
            with self.subTest(body=body):
                status, data = self.request("/api/models", {"action": "save_provider", **body})
                self.assertEqual(status, 400, data)
                self.assertIn("error", data)

    def test_delete_provider_in_use_is_refused(self):
        # deepseek 默认是 router/analyzer 的主模型，必须先改绑才能删
        status, data = self.request("/api/models", {"action": "delete_provider", "name": "deepseek"})
        self.assertEqual(status, 400, data)
        self.assertIn("角色", data["error"])

    def test_delete_custom_provider_removes_key(self):
        self.request(
            "/api/models",
            {
                "action": "save_provider",
                "name": "tmp-provider",
                "base_url": "https://tmp.example/v1",
                "model": "m",
                "api_key": "sk-tmp-key",
            },
        )
        status, data = self.request("/api/models", {"action": "delete_provider", "name": "tmp-provider"})
        self.assertEqual(status, 200, data)
        self.assertNotIn("tmp-provider", data["remaining"])
        _, models = self.request("/api/models")
        self.assertNotIn("tmp-provider", [p["name"] for p in models["providers"]])
        stored = json.loads(self.settings.secrets_path.read_text(encoding="utf-8"))
        self.assertNotIn("tmp-provider", stored["providers"])

    def test_inventory_masks_password(self):
        status, data = self.request("/api/inventory")
        self.assertEqual(status, 200)
        self.assertEqual(data["devices"][0]["name"], "SW1")
        self.assertTrue(data["devices"][0]["has_password"])
        # 只允许布尔标记，不允许把密码原文或 password 字段带出后端
        self.assertNotIn('"password"', json.dumps(data))

    def test_inventory_returns_enabled_flag(self):
        status, data = self.request("/api/inventory")
        self.assertEqual(status, 200)
        enabled = {item["name"]: item["enabled"] for item in data["devices"]}
        self.assertEqual(enabled, {"SW1": True, "SW2": False, "SW3": False})

    def test_collect_skips_disabled_devices(self):
        fake = {"devices": {"SW1": {"name": "SW1", "collection_status": "ok", "intents": {}}}}
        with mock.patch("nat.collect.collect_devices", return_value=fake) as patched:
            status, data = self.request("/api/collect", {})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["disabled"], ["SW2", "SW3"])
        passed = [device.name for device in patched.call_args[0][0]]
        self.assertEqual(passed, ["SW1"])

    def test_collect_explicit_disabled_device_rejected(self):
        with mock.patch("nat.collect.collect_devices") as patched:
            status, data = self.request("/api/collect", {"devices": ["SW2"]})
            patched.assert_not_called()
        self.assertEqual(status, 400, data)
        self.assertIn("SW2", data["error"])

    def test_collect_calls_collector_without_password_leak(self):
        fake = {
            "devices": {
                "SW1": {
                    "name": "SW1",
                    "vendor": "huawei",
                    "collection_status": "ok",
                    "collected_at": "2026-12-05 22:00:00",
                    "intents": {"device_health": {"raw": "uptime 30 days", "status": "ok"}},
                }
            }
        }
        with mock.patch("nat.collect.collect_devices", return_value=fake) as patched:
            status, data = self.request(
                "/api/collect", {"devices": ["SW1"], "intents": ["device_health"], "paging_off": False}
            )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["summary"][0]["status"], "ok")
        self.assertNotIn('"password"', json.dumps(data))
        passed_devices = patched.call_args[0][0]
        self.assertEqual([device.name for device in passed_devices], ["SW1"])

    def test_collect_unknown_intent(self):
        status, data = self.request("/api/collect", {"intents": ["rm-rf"]})
        self.assertEqual(status, 400)
        self.assertIn("不支持的采集意图", data["error"])

    def test_collect_missing_inventory(self):
        self.settings.inventory_path = self.tmp / "absent.json"
        try:
            status, data = self.request("/api/collect", {})
        finally:
            self.settings.inventory_path = self.inventory
        self.assertEqual(status, 400)
        self.assertIn("设备清单", data["error"])
        # 错误信息不能把宿主机绝对路径回传给浏览器
        self.assertNotIn(str(self.tmp), data["error"])
