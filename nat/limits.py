"""输入规模与上下文裁剪阈值：防止单批数据撑爆模型上下文、放大调用成本。

默认值写在这里（也是唯一默认来源），可通过 ``config/limits.json`` 覆盖：

    {
      "max_alarms": 200,          # 单批告警条数上限，超出直接拒绝并提示分批
      "max_groups": 20,           # 单次分析的分组数上限，超出拒绝（避免并行调用模型失控）
      "max_alarm_detail_chars": 600,  # 单条告警 detail 拼进提示词前的字符上限
      "max_echo_chars": 12000,    # 单台设备回显原文进入提示词的总字符上限
      "max_evidence_lines": 60,   # 单个分组引用证据行数上限
      "max_fact_chars": 400,      # 单条证据行字符上限
      "max_device_list": 200      # 提示词内已知设备名个数上限
    }

所有裁剪都会汇总成审计条目（step="truncate"），便于排查“为什么模型看到的证据变少了”。
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger("nat.limits")

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
LIMITS_NAME = "limits.json"


@dataclass(frozen=True)
class Limits:
    max_alarms: int = 200
    max_groups: int = 20
    max_alarm_detail_chars: int = 600
    max_echo_chars: int = 12000
    max_evidence_lines: int = 60
    max_fact_chars: int = 400
    max_device_list: int = 200

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


DEFAULTS = Limits()


def load_limits(path: str | Path | None = None) -> Limits:
    """读取 limits.json（缺失/坏值回退默认值，不让配置问题击穿主流程）。"""
    env_path = os.environ.get("NAT_LIMITS_PATH")
    target = Path(path or env_path) if (path or env_path) else CONFIG_DIR / LIMITS_NAME
    if not target.is_file():
        return DEFAULTS
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("limits.json 无法读取，使用默认阈值：%s", exc)
        return DEFAULTS
    if not isinstance(payload, dict):
        log.warning("limits.json 不是对象，使用默认阈值")
        return DEFAULTS
    data = DEFAULTS.to_dict()
    for key in data:
        value = payload.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            if value is not None:
                log.warning("limits.json 的 %s 不是整数，忽略并使用默认值", key)
            continue
        if value <= 0:
            log.warning("limits.json 的 %s 必须 > 0，忽略并使用默认值", key)
            continue
        data[key] = value
    return Limits(**data)


def clip(text: Any, limit: int) -> str:
    """按字符数截断，并补一个显式标记，方便模型与审计识别。"""
    value = "" if text is None else str(text)
    if limit <= 0 or len(value) <= limit:
        return value
    return value[:limit] + "…（已截断）"


def truncate_alarms(alarms: list[Any], limit: int) -> list[Any]:
    return list(alarms)[:limit]


def summary_note(items: list[str]) -> str:
    """把多项裁剪说明合成一条审计文本（超长时自行截断）。"""
    return clip("；".join(item for item in items if item), 800)