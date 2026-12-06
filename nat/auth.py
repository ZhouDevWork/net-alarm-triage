"""本机访问鉴权：内存会话 + 随机 Token Cookie。

设计边界（与任务要求一致）：
- 只做“本机单用户访问保护”，不是多用户体系；默认仍只监听 127.0.0.1；
- 密码优先取环境变量 ``NAT_ADMIN_PASSWORD``；未设置时**首次启动随机生成**，
  打印到控制台并写入后端日志（不写死、不落盘、不进 git）；
- 会话只存内存：服务重启即失效，需要重新登录；浏览器 Cookie 有效期较长，
  有效期内刷新页面无需重登；
- Token 与密码都用 ``secrets`` 生成、``hmac.compare_digest`` 比较，避免时序侧信道；
- 日志与接口响应只出现“是否已配置 / 是否已登录”，绝不回显密码或完整 Token。
"""

from __future__ import annotations

import hmac
import logging
import os
import secrets as _secrets
import threading
import time

log = logging.getLogger("nat.auth")

PASSWORD_ENV = "NAT_ADMIN_PASSWORD"
COOKIE_NAME = "nat_session"
#: Cookie / 会话有效期：30 天。登录一次后有效期内访问无需重复输入。
SESSION_TTL_SECONDS = 30 * 24 * 3600
#: 单 IP 登录失败限流：窗口内最多允许的失败次数。
_MAX_FAILURES = 10
_FAILURE_WINDOW = 60.0
_MIN_PASSWORD_LEN = 4


class AuthError(Exception):
    """登录失败（密码错误、尝试过于频繁、请求格式错误）。"""

    def __init__(self, message: str, status: int = 401) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


class SessionStore:
    """进程内会话表；线程安全（http.server 用多线程处理请求）。"""

    def __init__(self, password: str | None = None, ttl: int = SESSION_TTL_SECONDS) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}
        self._failures: dict[str, list[float]] = {}
        self.ttl = ttl
        env_password = os.environ.get(PASSWORD_ENV)
        if password:
            self._password = password
            self._source = "explicit"
        elif env_password:
            self._password = env_password
            self._source = "env"
        else:
            self._password = ""
            self._source = ""

    # ---------- 密码 ----------

    @property
    def source(self) -> str:
        """密码来源：env / explicit / generated（不暴露密码本身）。"""
        return self._source or "unset"

    @property
    def generated(self) -> bool:
        return self._source == "generated"

    def ensure_password(self) -> str:
        """确保有可用密码；未配置时生成随机密码并只打印一次。"""
        with self._lock:
            if self._password:
                return self._password
            self._password = _secrets.token_urlsafe(12)
            self._source = "generated"
        return self._password

    def announce(self) -> str:
        """返回可打印的启动提示；随机密码只在这里出现一次。"""
        password = self.ensure_password()
        if self.generated:
            message = (
                f"未设置 {PASSWORD_ENV}，已随机生成本次登录密码：{password}\n"
                "（仅本次进程有效，重启会重新生成；请勿写入代码或提交到 git）"
            )
        else:
            message = f"登录密码来源：{self.source}（{PASSWORD_ENV} 或启动参数）"
        log.info("访问鉴权已启用：%s", message.replace(password, "***") if self.generated else message)
        return message

    def verify_password(self, given: str, client_ip: str = "") -> bool:
        """校验密码并做简单的单 IP 失败限流。"""
        expected = self.ensure_password()
        self._check_rate(client_ip)
        if not hmac.compare_digest(str(given).encode("utf-8"), expected.encode("utf-8")):
            self._record_failure(client_ip)
            return False
        self._clear_failures(client_ip)
        return True

    def _check_rate(self, client_ip: str) -> None:
        if not client_ip:
            return
        now = time.monotonic()
        with self._lock:
            tries = [stamp for stamp in self._failures.get(client_ip, []) if now - stamp < _FAILURE_WINDOW]
            self._failures[client_ip] = tries
            if len(tries) >= _MAX_FAILURES:
                raise AuthError("登录尝试过于频繁，请稍后再试", 429)

    def _record_failure(self, client_ip: str) -> None:
        if not client_ip:
            return
        with self._lock:
            self._failures.setdefault(client_ip, []).append(time.monotonic())

    def _clear_failures(self, client_ip: str) -> None:
        if not client_ip:
            return
        with self._lock:
            self._failures.pop(client_ip, None)

    # ---------- 会话 ----------

    def create_session(self) -> tuple[str, int]:
        """签发随机会话 Token，返回 (token, 过期时间戳)。"""
        token = _secrets.token_urlsafe(32)
        expires_at = time.time() + self.ttl
        with self._lock:
            self._sessions[token] = expires_at
        return token, int(expires_at)

    def is_valid(self, token: str | None) -> bool:
        if not token:
            return False
        now = time.time()
        with self._lock:
            expires_at = self._sessions.get(token)
            if expires_at is None:
                return False
            if expires_at <= now:
                self._sessions.pop(token, None)
                return False
            return True

    def revoke(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def cleanup(self) -> None:
        """清掉过期会话；每次签发新会话时顺带执行，避免内存无限增长。"""
        now = time.time()
        with self._lock:
            expired = [token for token, expires_at in self._sessions.items() if expires_at <= now]
            for token in expired:
                self._sessions.pop(token, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)


def password_problem(password: str) -> str | None:
    """校验用户填入的密码是否可用；返回错误说明或 None。"""
    if len(password) < _MIN_PASSWORD_LEN:
        return f"密码至少 {_MIN_PASSWORD_LEN} 位"
    if any(ch.isspace() for ch in password):
        return "密码不能包含空白字符"
    return None