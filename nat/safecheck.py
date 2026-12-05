"""网络命令安全校验（默认拒绝，白名单放行）。

设计取舍：
- 采用"默认拒绝 + 首词白名单"，而不是"黑名单过滤写命令"。黑名单永远漏，
  新增的写命令（如 `commit`、`apply`）只要没列进去就会被放行。
- 额外做 shell 元字符与控制字符拦截，防止命令拼接注入到执行器。
- 本模块只做判定，不执行任何命令。
"""

from __future__ import annotations

import re
import unicodedata

# 各厂商只读查询命令的起始动词
READ_ONLY_VERBS: dict[str, tuple[str, ...]] = {
    "huawei": ("display",),
    "h3c": ("display",),
    "cisco": ("show",),
    "ruijie": ("show",),
    "": ("display", "show"),
}

# 出现即判定为写操作/高危操作（词边界匹配，避免 "set" 命中 "reset" 之外的误伤）
_FORBIDDEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsystem-view\b", re.I), "进入系统视图"),
    (re.compile(r"\bconfigure\b|\bconf\s+t(?:erminal)?\b", re.I), "进入配置模式"),
    (re.compile(r"\bsave\b|\bwrite\b|\bcommit\b|\bapply\b", re.I), "保存/提交配置"),
    (re.compile(r"\bundo\b|\bno\b\s+\S+", re.I), "删除/取消配置"),
    (re.compile(r"\bshutdown\b", re.I), "关闭接口或进程"),
    (re.compile(r"\breboot\b|\breload\b|\brestart\b", re.I), "重启设备/进程"),
    (re.compile(r"\bdelete\b|\berase\b|\bformat\b|\bremove\b|\brm\b", re.I), "删除文件或表项"),
    (re.compile(r"\breset\b|\bclear\b", re.I), "清除计数/复位状态"),
    (re.compile(r"\bcopy\b|\btftp\b|\bftp\b|\bscp\b", re.I), "文件传输/覆盖"),
    (re.compile(r"\bupgrade\b|\binstall\b|\bpatch\b|\blicense\b", re.I), "升级/授权变更"),
    (re.compile(r"\bdebug(?:ging)?\b", re.I), "开启调试，影响设备性能"),
    (re.compile(r"\bterminal\s+(?:monitor|length|width)\b", re.I), "修改当前会话参数"),
    (re.compile(r"\brename\b|\bmove\b|\bmkdir\b|\brmdir\b", re.I), "改名/移动/建删目录"),
    (re.compile(r"\bacl\b.*\b(?:deny|permit)\b", re.I), "ACL 规则中包含放行/拒绝动作"),
)

_SHELL_META = re.compile(r"[;|&`$<>(){}\[\]*?~\\\"']")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_INTERFACE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9/.\-:]{0,63}$")

# 只折叠普通空白（含全角空格、制表符、\f\v），保留 \r\n 交给 _CONTROL 拒绝。
# 换行是多条命令的边界，绝不能归一化成空格，否则 "display version\nreboot" 会被拼成一条。
_SPACES = re.compile(r"[ \t\f\v\u00a0\u3000]+")

# 只读但输出含敏感配置（账号、密钥、完整配置），默认不进报告，需人工确认
_SENSITIVE = re.compile(
    r"(?:display|show)\s+"
    r"(?:current-configuration|saved-configuration|startup|running-config|startup-config"
    r"|local-user|aaa)\b",
    re.I,
)

MAX_COMMAND_LENGTH = 256


class UnsafeCommand(ValueError):
    """命令未通过安全校验，调用方不得执行或输出。"""


def _deny(reason: str) -> dict[str, object]:
    return {"safe": False, "reason": reason}


def _normalize(text: str) -> str:
    """判定前归一化：全角转半角、制表符/全角空格折成空格、折叠多空格、去首尾空白。

    NFKC 会把全角 "｜"→"|"、">"→"＞" 等还原，因此归一化必须在元字符检查之前做，
    否则全角写法可以绕过 _SHELL_META（已实测：'display version｜include up' 曾被放行）。
    """
    folded = unicodedata.normalize("NFKC", text)
    return _SPACES.sub(" ", folded).strip()


def check(command: object, vendor: str = "") -> dict[str, object]:
    """返回 {"safe": bool, "reason": str}，严格两字段（存量契约，勿增字段）。"""
    if not isinstance(command, str):
        return _deny("命令不是字符串，拒绝执行")
    text = _normalize(command)
    if not text:
        return _deny("空命令，拒绝执行")
    if len(text) > MAX_COMMAND_LENGTH:
        return _deny(f"命令长度超过 {MAX_COMMAND_LENGTH} 字符，疑似拼接，拒绝执行")
    if _CONTROL.search(text):
        return _deny("命令包含控制字符或换行，疑似命令注入，拒绝执行")
    if _SHELL_META.search(text):
        return _deny("命令包含管道/重定向/引号等 shell 元字符，拒绝执行")

    lowered = text.lower()
    first = re.split(r"\s+", lowered, maxsplit=1)[0]
    allowed = READ_ONLY_VERBS.get(vendor, READ_ONLY_VERBS[""])
    if first in {"ping", "tracert", "traceroute"}:
        return _deny("探测类命令会产生主动流量，需人工确认后执行")
    if first not in allowed:
        expected = "/".join(allowed)
        return _deny(f"首词 '{first}' 不在只读白名单（{expected}）内，拒绝执行")

    for pattern, label in _FORBIDDEN_PATTERNS:
        if pattern.search(lowered):
            return _deny(f"命中高危关键字：{label}，属于写配置/高危命令，禁止执行")

    return {"safe": True, "reason": "只读查询命令，允许执行"}


def classify(command: object, vendor: str = "") -> dict[str, object]:
    """在 check() 两字段契约之外，额外标记“只读但敏感”的命令。

    返回值：{"safe": bool, "reason": str, "sensitive": bool}
    sensitive=True 表示命令本身只读，但会把完整配置/账号信息打到终端，默认不进报告。
    """
    verdict = check(command, vendor)
    if not verdict["safe"] or not isinstance(command, str):
        return {**verdict, "sensitive": False}
    if _SENSITIVE.search(_normalize(command)) is None:
        return {**verdict, "sensitive": False}
    return {
        "safe": True,
        "reason": "只读命令，但输出包含敏感配置信息（账号/密钥/完整配置），需人工确认后执行",
        "sensitive": True,
    }


def assert_safe(command: str, vendor: str = "") -> str:
    """校验通过返回原命令，否则抛 UnsafeCommand。"""
    result = check(command, vendor)
    if not result["safe"]:
        raise UnsafeCommand(f"{command!r}: {result['reason']}")
    return command


def render_command(template: str, interface: str = "") -> str:
    """填充 {interface} 占位符，并对接口名做严格白名单校验。"""
    if "{interface}" not in template:
        return template
    if not interface:
        raise UnsafeCommand(f"命令模板需要接口名但未提供：{template!r}")
    if not _INTERFACE_NAME.match(interface):
        raise UnsafeCommand(f"接口名不合法，拒绝拼接：{interface!r}")
    return template.replace("{interface}", interface)