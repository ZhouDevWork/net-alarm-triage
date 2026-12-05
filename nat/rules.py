"""规则加载与告警分类。

规则全部外置在 config/rules.json，代码里不保留第二份默认值，
避免"配置改了但代码里还有一份旧规则"这类隐性不一致。
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

CATEGORIES = ("链路", "资源", "路由", "安全", "其他")

# 默认路径基于包位置；打包成 exe 后可用环境变量指向 exe 同级目录
DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "config" / "rules.json"
RULES_ENV = "NAT_RULES_PATH"
COMMANDS_ENV = "NAT_COMMANDS_PATH"


class RulesError(RuntimeError):
    """规则文件缺失或格式错误。"""


@dataclass(frozen=True)
class Keyword:
    text: str
    pattern: re.Pattern[str]

    def matches(self, haystack: str) -> bool:
        return self.pattern.search(haystack) is not None


def _compile_keyword(spec: str) -> Keyword:
    if not isinstance(spec, str) or not spec.strip():
        raise RulesError(f"非法关键字：{spec!r}")
    raw = spec.strip()
    try:
        if raw.lower().startswith("re:"):
            return Keyword(raw[3:], re.compile(raw[3:], re.IGNORECASE))
        return Keyword(raw, re.compile(re.escape(raw), re.IGNORECASE))
    except re.error as exc:
        raise RulesError(f"关键字正则无法编译：{raw!r} -> {exc}") from exc


@dataclass(frozen=True)
class FaultType:
    name: str
    category: str
    scope: str
    keywords: tuple[Keyword, ...]


@dataclass(frozen=True)
class CategoryRule:
    name: str
    weight: int
    keywords: tuple[Keyword, ...]


@dataclass(frozen=True)
class RuleSet:
    raw: dict[str, Any]
    categories: tuple[CategoryRule, ...]
    fault_types: tuple[FaultType, ...]
    causality: dict[str, list[tuple[str, int]]]
    intents_by_category: dict[str, list[str]]
    windows: dict[str, int]
    risk: dict[str, list[str]]
    impact: dict[str, str]

    # --- 分类 ---------------------------------------------------------
    def fault_type(self, text: str) -> str:
        """按配置顺序返回第一个命中的故障类型；都不命中返回 unknown。"""
        for item in self.fault_types:
            if any(kw.matches(text) for kw in item.keywords):
                return item.name
        return "unknown"

    def category(self, text: str, fault_type: str | None = None) -> str:
        """优先使用故障类型自带的分类，其次按关键字权重打分。"""
        if fault_type and fault_type != "unknown":
            for item in self.fault_types:
                if item.name == fault_type:
                    return item.category
        best, best_score = "其他", 0
        for rule in self.categories:  # 已按 priority 排序，同分保留靠前项
            score = sum(rule.weight for kw in rule.keywords if kw.matches(text))
            if score > best_score:
                best, best_score = rule.name, score
        return best

    def matched_keywords(self, text: str, fault_type: str | None = None) -> list[str]:
        """返回命中的关键字，作为分类依据写进审计，便于人工复核。"""
        if fault_type and fault_type != "unknown":
            for item in self.fault_types:
                if item.name == fault_type:
                    return [kw.text for kw in item.keywords if kw.matches(text)]
        hits: list[str] = []
        for rule in self.categories:
            hits.extend(kw.text for kw in rule.keywords if kw.matches(text))
        return hits

    def derives(self, cause: str, effect: str) -> bool:
        return any(target == effect for target, _ in self.causality.get(cause, []))

    def window_seconds(self, cause: str, effect: str) -> int:
        for target, window in self.causality.get(cause, []):
            if target == effect:
                return window
        return 0

    def scope_of(self, fault_type: str) -> str:
        for item in self.fault_types:
            if item.name == fault_type:
                return item.scope
        return "unknown"

    def category_of_type(self, fault_type: str) -> str:
        for item in self.fault_types:
            if item.name == fault_type:
                return item.category
        return "其他"

    def intents_for(self, category: str) -> list[str]:
        return list(self.intents_by_category.get(category, self.intents_by_category.get("其他", [])))

    def risk_level_for(self, fault_type: str) -> str:
        for level, types in self.risk.items():
            if fault_type in types:
                return level
        return "中"


_REQUIRED_WINDOWS = ("dedupe_seconds", "group_seconds", "causality_seconds")


def _validate_coverage(
    payload: dict[str, Any],
    fault_types: tuple[FaultType, ...],
    risks: dict[str, list[str]],
    impacts: dict[str, str],
    intents: dict[str, list[str]],
    windows: dict[str, int],
) -> None:
    """配置自检：缺项直接抛 RulesError，避免运行期静默回落。

    背景：risk_level_for() 未命中时回落“中”、impact 缺项回落 unknown，
    这类兜底会让“漏配”看起来像“正常判定”，必须在校验阶段暴露。
    """
    names = [item.name for item in fault_types]
    declared = set(names)
    if len(declared) != len(names):
        raise RulesError("fault_types 存在重名")
    for item in fault_types:
        if item.category not in CATEGORIES:
            raise RulesError(f"故障类型 {item.name} 的分类 {item.category!r} 未在 categories 中声明")

    seen: dict[str, str] = {}
    for level, items in risks.items():
        if not isinstance(items, list):
            raise RulesError(f"risk.{level} 必须是数组")
        for name in items:
            if name not in declared:
                raise RulesError(f"risk.{level} 引用了未声明的故障类型：{name}")
            if name in seen:
                raise RulesError(f"故障类型 {name} 同时出现在 risk.{seen[name]} 与 risk.{level}")
            seen[name] = level
    missing = [name for name in names if name not in seen]
    if missing:
        raise RulesError("risk 未覆盖故障类型：" + "、".join(missing))

    missing = [name for name in names if name not in impacts]
    if missing:
        raise RulesError("impact 未覆盖故障类型：" + "、".join(missing))
    extra = sorted(set(impacts) - declared)
    if extra:
        raise RulesError("impact 含未声明的故障类型：" + "、".join(extra))
    for name, template in impacts.items():
        try:
            template.format(objects="X")
        except (KeyError, IndexError, ValueError) as exc:
            raise RulesError(
                f"impact.{name} 模板无法格式化（占位符只允许 {{objects}}）：{exc}"
            ) from exc

    for item in payload["causality"]:
        for side in ("cause", "effect"):
            value = item.get(side)
            if value not in declared:
                raise RulesError(f"causality 引用了未声明的故障类型：{value!r}")

    for key in _REQUIRED_WINDOWS:
        if key not in windows:
            raise RulesError(f"windows 缺少字段：{key}")
        if windows[key] <= 0:
            raise RulesError(f"windows.{key} 必须为正整数")

    for name in intents:
        if name not in CATEGORIES:
            raise RulesError(f"intents_by_category 的分类 {name!r} 未在 categories 中声明")


def load_rules(path: str | Path | None = None) -> RuleSet:
    target = Path(path) if path else Path(os.environ.get(RULES_ENV) or DEFAULT_RULES_PATH)
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RulesError(f"规则文件不存在：{target}") from exc
    except json.JSONDecodeError as exc:
        raise RulesError(f"规则文件不是合法 JSON：{target} -> {exc}") from exc

    for key in ("categories", "fault_types", "causality", "intents_by_category", "windows"):
        if key not in payload:
            raise RulesError(f"规则文件缺少字段：{key}")

    categories = tuple(
        CategoryRule(
            name=item["name"],
            weight=int(item.get("weight", 1)),
            keywords=tuple(_compile_keyword(k) for k in item.get("keywords", [])),
        )
        for item in payload["categories"]
    )
    if not categories:
        raise RulesError("categories 为空")

    fault_types = tuple(
        FaultType(
            name=item["name"],
            category=item.get("category", "其他"),
            scope=item.get("scope", "unknown"),
            keywords=tuple(_compile_keyword(k) for k in item.get("keywords", [])),
        )
        for item in payload["fault_types"]
    )

    causality: dict[str, list[tuple[str, int]]] = {}
    for item in payload["causality"]:
        causality.setdefault(item["cause"], []).append(
            (item["effect"], int(item.get("window", payload["windows"].get("causality_seconds", 300))))
        )

    try:
        windows = {k: int(v) for k, v in payload["windows"].items()}
        intents = {k: list(v) for k, v in payload["intents_by_category"].items()}
        risk = {k: list(v) for k, v in payload.get("risk", {}).items()}
        impact = {k: str(v) for k, v in payload.get("impact", {}).items()}
    except (TypeError, ValueError) as exc:
        raise RulesError(f"规则字段类型错误：{exc}") from exc

    _validate_coverage(payload, fault_types, risk, impact, intents, windows)

    return RuleSet(
        raw=payload,
        categories=categories,
        fault_types=fault_types,
        causality=causality,
        intents_by_category=intents,
        windows=windows,
        risk=risk,
        impact=impact,
    )


def load_commands(path: str | Path | None = None) -> dict[str, Any]:
    target = Path(path) if path else Path(
        os.environ.get(COMMANDS_ENV) or DEFAULT_RULES_PATH.parent / "commands.json"
    )
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RulesError(f"命令目录不存在：{target}") from exc
    except json.JSONDecodeError as exc:
        raise RulesError(f"命令目录不是合法 JSON：{target} -> {exc}") from exc
    if "vendors" not in payload:
        raise RulesError("命令目录缺少 vendors 字段")
    return payload


def causal_pairs(rule_set: RuleSet, types: Iterable[str]) -> list[tuple[str, str, int]]:
    """列出给定类型集合内部的所有因果关系（含窗口）。"""
    present = set(types)
    pairs = []
    for cause in present:
        for effect, window in rule_set.causality.get(cause, []):
            if effect in present and effect != cause:
                pairs.append((cause, effect, window))
    return pairs