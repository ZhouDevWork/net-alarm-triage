"""零依赖 Web 服务：只监听本机，提供静态页面与只读 JSON 接口（分析/校验/模型/采集/版本）。

安全约束（与 README 一致）：
- 默认只允许回环地址，避免把内网分析能力暴露到办公网；
- 除登录/静态页/``/api/version`` 外，所有业务接口都要求本机会话 Cookie；
- 采集接口只执行命令目录内的 display/show，不提供执行任意命令、下载配置的入口；
- 请求体上限 5 MB，超限直接 413；
- 静态文件按白名单目录解析，防止 ../ 穿越；
- 所有异常转中文 JSON，不返回调用栈与绝对路径。
"""

from __future__ import annotations

import json
import logging
import mimetypes
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .. import __version__, auth
from . import handlers
from .handlers import ApiError, Settings

log = logging.getLogger("nat.web")

MAX_BODY = 5 * 1024 * 1024
STATIC_DIR = Path(__file__).resolve().parent / "static"
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
}

#: 无需登录即可访问的 GET 路径；业务页面/接口在下面单独判断。
PUBLIC_GET = {"/api/version"}


def _session_cookie(token: str, ttl: int) -> str:
    return (
        f"{auth.COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; "
        f"Max-Age={ttl}"
    )


def _clear_cookie() -> str:
    return f"{auth.COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"


def _handler_class(settings: Settings) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "NAT/1.0"

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401 - 静默默认访问日志
            log.debug("web %s - %s", self.address_string(), fmt % args)

        # ---------- 响应工具 ----------

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            headers: list[tuple[str, str]] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'",
            )
            for name, value in headers or []:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            headers: list[tuple[str, str]] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, body, "application/json; charset=utf-8", headers)

        def _fail(
            self,
            status: int,
            message: str,
            headers: list[tuple[str, str]] | None = None,
            extra: dict[str, Any] | None = None,
        ) -> None:
            payload: dict[str, Any] = {"error": message}
            if extra:
                payload.update(extra)
            self._send_json(status, payload, headers)

        def _redirect(self, location: str) -> None:
            self._send_bytes(HTTPStatus.FOUND, b"", "text/plain; charset=utf-8",
                             [("Location", location)])

        def _read_json(self) -> Any:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise ApiError("Content-Length 不合法")
            if length <= 0:
                raise ApiError("请求体为空")
            if length > MAX_BODY:
                raise ApiError("请求体过大（上限 5 MB）", 413)
            raw = self.rfile.read(length)
            try:
                return json.loads(raw.decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise ApiError("请求体不是 UTF-8 编码") from exc
            except ValueError as exc:
                raise ApiError("请求体不是合法 JSON") from exc

        # ---------- 会话 ----------

        def _client_ip(self) -> str:
            try:
                return str(self.client_address[0])
            except (IndexError, TypeError):
                return ""

        def _cookie_token(self) -> str | None:
            raw = self.headers.get("Cookie") or ""
            if not raw:
                return None
            jar = SimpleCookie()
            try:
                jar.load(raw)
            except CookieError:
                return None
            morsel = jar.get(auth.COOKIE_NAME)
            return morsel.value if morsel else None

        def _authenticated(self) -> bool:
            return settings.auth.is_valid(self._cookie_token())

        def _discard_body(self) -> None:
            """返回错误前把请求体读掉。

            Windows 上未读的请求体随连接关闭会触发 RST，客户端拿到的是
            ConnectionAborted 而不是 401 响应；这里按 Content-Length 有界丢弃。
            """
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return
            remaining = min(length, MAX_BODY) if length > 0 else 0
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 64 * 1024))
                if not chunk:
                    break
                remaining -= len(chunk)

        def _require_auth(self) -> None:
            if not self._authenticated():
                # 先读掉请求体，避免客户端收到 RST 而非 401 JSON
                self._discard_body()
                raise ApiError("未登录或会话已过期，请先登录", 401)

        # ---------- 路由 ----------

        def do_GET(self) -> None:  # noqa: N802 - http.server 约定
            path = self.path.split("?", 1)[0]
            try:
                if path in ("/", "/index.html"):
                    # 页面本身不含数据，未登录直接跳登录页，避免暴露主界面
                    if not self._authenticated():
                        self._redirect("/login")
                    else:
                        self._serve_static("index.html")
                elif path == "/login":
                    if self._authenticated():
                        self._redirect("/")
                    else:
                        self._serve_static("login.html")
                elif path.startswith("/static/"):
                    self._serve_static(path[len("/static/"):])
                elif path == "/api/models":
                    self._require_auth()
                    self._send_json(HTTPStatus.OK, handlers.handle_models_get(settings))
                elif path == "/api/models/catalog":
                    self._require_auth()
                    self._send_json(HTTPStatus.OK, handlers.handle_models_catalog(settings))
                elif path == "/api/sample":
                    self._require_auth()
                    self._send_json(HTTPStatus.OK, handlers.handle_sample(settings))
                elif path == "/api/version":
                    self._send_json(HTTPStatus.OK, handlers.handle_version(settings))
                elif path == "/api/inventory":
                    self._require_auth()
                    self._send_json(HTTPStatus.OK, handlers.handle_inventory(settings))
                elif path == "/api/changelog":
                    self._require_auth()
                    self._send_json(HTTPStatus.OK, handlers.handle_changelog(settings))
                elif path == "/api/login":
                    self._fail(HTTPStatus.METHOD_NOT_ALLOWED, "该接口只接受 POST 请求")
                elif path in ("/api/logout", "/api/analyze", "/api/check-command",
                              "/api/selftest", "/api/collect", "/api/models/catalog"):
                    self._require_auth()
                    self._fail(HTTPStatus.METHOD_NOT_ALLOWED, "该接口只接受 POST 请求")
                else:
                    self._fail(HTTPStatus.NOT_FOUND, "页面不存在")
            except ApiError as exc:
                self._fail(exc.status, exc.message)
            except Exception:  # noqa: BLE001 - 兜底，避免把栈吐给浏览器
                log.exception("GET %s 处理失败", path)
                self._fail(HTTPStatus.INTERNAL_SERVER_ERROR, "服务器内部错误，请查看后端日志")

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/login":
                self._handle_login()
                return
            if path == "/api/logout":
                self._handle_logout()
                return
            routes = {
                "/api/analyze": handlers.handle_analyze,
                "/api/check-command": handlers.handle_check_command,
                "/api/models": handlers.handle_models_save,
                "/api/models/catalog": handlers.handle_models_catalog_fetch,
                "/api/selftest": lambda _payload, s: handlers.handle_selftest(s),
                "/api/collect": handlers.handle_collect,
            }
            handler = routes.get(path)
            if handler is None:
                self._discard_body()
                self._fail(HTTPStatus.NOT_FOUND, "接口不存在")
                return
            try:
                self._require_auth()
                payload = self._read_json()
                result = handler(payload, settings)
                self._send_json(HTTPStatus.OK, result)
            except ApiError as exc:
                self._fail(exc.status, exc.message)
            except Exception:  # noqa: BLE001
                log.exception("POST %s 处理失败", path)
                self._fail(HTTPStatus.INTERNAL_SERVER_ERROR, "服务器内部错误，请查看后端日志")

        def _handle_login(self) -> None:
            try:
                payload = self._read_json()
                result = handlers.handle_login(payload, settings, client_ip=self._client_ip())
                token = str(result.pop("token", ""))
                ttl = int(result.get("expires_in") or settings.auth.ttl)
                self._send_json(
                    HTTPStatus.OK,
                    result,
                    headers=[("Set-Cookie", _session_cookie(token, ttl))],
                )
            except ApiError as exc:
                self._fail(exc.status, exc.message)
            except Exception:  # noqa: BLE001
                log.exception("POST /api/login 处理失败")
                self._fail(HTTPStatus.INTERNAL_SERVER_ERROR, "服务器内部错误，请查看后端日志")

        def _handle_logout(self) -> None:
            # 注销不需要请求体，但必须先读掉，避免未读 body 触发 RST
            self._discard_body()
            token = self._cookie_token()
            settings.auth.revoke(token)
            self._send_json(
                HTTPStatus.OK,
                handlers.handle_logout(None, settings),
                headers=[("Set-Cookie", _clear_cookie())],
            )

        # ---------- 静态文件 ----------

        def _serve_static(self, name: str) -> None:
            if not name or "/" in name or "\\\\" in name or name.startswith("."):
                raise ApiError("非法的静态文件路径", 404)
            target = (STATIC_DIR / name).resolve()
            if STATIC_DIR not in target.parents and target.parent != STATIC_DIR:
                raise ApiError("非法的静态文件路径", 404)
            if not target.is_file():
                raise ApiError("页面不存在", 404)
            content_type = CONTENT_TYPES.get(target.suffix.lower()) or (
                mimetypes.guess_type(str(target))[0] or "application/octet-stream"
            )
            self._send_bytes(HTTPStatus.OK, target.read_bytes(), content_type)

    return Handler


def make_server(host: str, port: int, settings: Settings) -> ThreadingHTTPServer:
    """构建（但不启动）服务器；端口传 0 表示随机端口，测试用。"""
    settings.auth.ensure_password()
    handler = _handler_class(settings)
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def serve(host: str, port: int, settings: Settings) -> None:
    """阻塞运行；Ctrl+C 时优雅关闭。"""
    server = make_server(host, port, settings)
    actual_host, actual_port = server.server_address[:2]
    print(f"网络告警根因分析 Agent v{__version__} 已启动：http://{actual_host}:{actual_port}")
    print(settings.auth.announce())
    if actual_host in ("0.0.0.0", "::"):
        print("已放开监听（容器/受控环境）：请只通过 127.0.0.1 端口映射访问，按 Ctrl+C 停止。")
    else:
        print("仅监听本机；按 Ctrl+C 停止。页面不提供命令执行与设备连接入口。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\\n已停止。")
    finally:
        server.server_close()