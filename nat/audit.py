"""步骤审计：记录每一步用了哪个 provider/model、耗时、是否回退。

硬约束：审计条目只允许白名单字段，**绝不记录 api_key**。调用方传错字段
（例如把 key 塞进 extra）时由 add() 直接拒绝，避免密钥随审计落盘或上屏。
"""

from __future__ import annotations

import threading
from typing import Any, Iterable

# 审计允许的字段；新增字段必须显式在这里登记，形成白名单。
ALLOWED_FIELDS = frozenset(
    {
        "step",          # 步骤名：route / collect / analyze / summarize / safecheck
        "role",          # 模型角色：router / analyzer / summarizer / safecheck
        "provider",      # 模型提供方：deepseek / qwen / kimi
        "model",         # 具体模型名
        "latency_ms",    # 单次调用耗时
        "fallback_from", # 从哪个 provider 回退过来
        "attempt",       # 第几次尝试（含重试）
        "rule_fallback", # 是否最终回退到规则引擎
        "error",         # 失败摘要（已脱敏、截断）
        "group_id",      # 关联的告警分组
    }
)


class AuditLog:
    """有序审计条目集合，可直接 json.dumps(to_dict())。"""

    def __init__(self, entries: Iterable[dict[str, Any]] | None = None) -> None:
        self.entries: list[dict[str, Any]] = [dict(item) for item in (entries or [])]
        # 并行调用多个模型时用锁保护，保证条目完整、不交错。
        self._lock = threading.Lock()

    def add(self, **fields: Any) -> dict[str, Any]:
        unknown = set(fields) - ALLOWED_FIELDS
        if unknown:
            raise ValueError(f"审计字段不在白名单内：{sorted(unknown)}")
        entry = {key: value for key, value in fields.items() if value is not None}
        with self._lock:
            self.entries.append(entry)
        return entry

    def extend(self, items: Iterable[dict[str, Any]]) -> None:
        for item in items:
            self.add(**item)

    def to_dict(self) -> dict[str, Any]:
        return {"steps": [dict(entry) for entry in self.entries]}

    def __len__(self) -> int:
        return len(self.entries)