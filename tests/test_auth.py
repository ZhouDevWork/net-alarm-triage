"""内存会话鉴权测试（真实起临时端口，用 urllib 走 HTTP）。

覆盖：
- 未登录时业务接口一律 401 JSON，``/api/version`` 与静态资源公开；
- 未登录 GET ``/`` 302 到 ``/login``；
- 错误密码 401、正确密码 200 且 ``Set-Cookie`` 写入会话；
- 携带 Cookie 可访问业务接口；logout 后旧 Cookie 立即失效；
- 伪造 / 垃圾 Cookie 一律 401。

密码通过 ``NAT_ADMIN_PASSWORD`` 注入，且必须在构造 ``Settings`` 之前设置，
否则 ``SessionStore`` 会随机生成密码导致无法登录。
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from nat.web import Settings, make_server
from tests import ROOT


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止 urllib 自动跟随 302，便于断言跳转目标。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AuthApiTest(unittest.TestCase):
    PASSWORD = "test-pass"

    @classmethod
    def setUpClass(cls):
        cls._old_password = os.environ.get("NAT_ADMIN_PASSWORD")
        cls._had_password = "NAT_ADMIN_PASSWORD" in os.environ
        os.environ["NAT_ADMIN_PASSWORD"] = cls.PASSWORD

        cls.tmp = Path(tempfile.mkdtemp(prefix="nat-auth-"))
        models_path = cls.tmp / "models.json"
        shutil.copy(ROOT / "config" / "models.json", models_path)
        cls.settings = Settings(
            models_path=models_path,
            secrets_path=cls.tmp / "secrets.local.json",
            allow_llm=False,
        )
        cls.server = make_server("127.0.0.1", 0, cls.settings)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.opener = urllib.request.build_opener(_NoRedirect)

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

    # ---- 辅助 ----
    def request(self, path, payload=None, cookie=None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            self.base + path,
            data=data,
            method="POST" if data is not None else "GET",
        )
        if payload is not None:
            req.add_header("Content-Type", "application/json")
        # 服务端是 HTTP/1.0（响应后关连接）；显式要求关闭，避免 urllib 复用
        # 已被服务端断开的连接导致 Windows 上偶发 WinError 10053。
        req.add_header("Connection", "close")
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            with self.opener.open(req, timeout=10) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers)

    def login(self, password=None):
        status, body, headers = self.request(
            "/api/login", {"password": self.PASSWORD if password is None else password}
        )
        self.assertEqual(status, 200, body)
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("nat_session=", set_cookie)
        return set_cookie.split(";", 1)[0]

    def assert_401(self, status, body):
        self.assertEqual(status, 401, body)
        payload = json.loads(body.decode("utf-8"))
        self.assertTrue(payload.get("error"))

    # ---- 未登录 ----
    def test_business_endpoints_require_login(self):
        cases = [
            ("GET", "/api/inventory", None),
            ("GET", "/api/models", None),
            ("GET", "/api/models/catalog", None),
            ("GET", "/api/changelog", None),
            ("POST", "/api/analyze", {"alarms": []}),
            ("POST", "/api/collect", {}),
            ("POST", "/api/models/catalog", {"name": "deepseek"}),
        ]
        for method, path, payload in cases:
            with self.subTest(path=path):
                status, body, _ = self.request(path, payload)
                self.assert_401(status, body)

    def test_public_version_and_static(self):
        status, body, _ = self.request("/api/version")
        self.assertEqual(status, 200)
        self.assertIn("version", json.loads(body.decode("utf-8")))

        status, body, _ = self.request("/static/app.js")
        self.assertEqual(status, 200)
        self.assertTrue(body)

    def test_index_redirects_to_login(self):
        status, _, headers = self.request("/")
        self.assertEqual(status, 302)
        self.assertEqual(headers.get("Location"), "/login")

        status, body, _ = self.request("/login")
        self.assertEqual(status, 200)
        self.assertIn("登录", body.decode("utf-8"))

    def test_forged_or_garbage_cookie_rejected(self):
        for cookie in ("nat_session=forged-token", "nat_session=%%%", "other=1"):
            with self.subTest(cookie=cookie):
                status, body, _ = self.request("/api/models", cookie=cookie)
                self.assert_401(status, body)

    # ---- 登录 / 注销 ----
    def test_wrong_password_rejected(self):
        status, body, headers = self.request("/api/login", {"password": "wrong-pass"})
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body.decode("utf-8")), {"error": "密码错误"})
        self.assertNotIn("Set-Cookie", headers)

    def test_login_success_sets_cookie_and_grants_access(self):
        status, body, headers = self.request("/api/login", {"password": self.PASSWORD})
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["ok"])
        # token 只写 Cookie，绝不出现在响应体里给脚本读取
        self.assertNotIn("token", data)
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("nat_session=", set_cookie)
        self.assertIn("HttpOnly", set_cookie)

        cookie = set_cookie.split(";", 1)[0]
        status, body, _ = self.request("/api/models", cookie=cookie)
        self.assertEqual(status, 200, body)

        status, body, _ = self.request("/", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("故障分析", body.decode("utf-8"))

    def test_logout_revokes_old_cookie(self):
        cookie = self.login()
        status, body, headers = self.request("/api/logout", {}, cookie=cookie)
        self.assertEqual(status, 200, body)
        self.assertIn("Max-Age=0", headers.get("Set-Cookie", ""))

        status, body, _ = self.request("/api/models", cookie=cookie)
        self.assert_401(status, body)

    def test_login_empty_password_is_bad_request(self):
        status, body, _ = self.request("/api/login", {"password": ""})
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body.decode("utf-8")))


if __name__ == "__main__":
    unittest.main()