"""规则覆盖校验测试：缺项必须抛 RulesError，而不是静默回落。"""

from __future__ import annotations

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from tests import ROOT
from nat.rules import RulesError, load_rules


class RuleValidationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.base = json.loads((ROOT / "config" / "rules.json").read_text(encoding="utf-8"))

    def _load(self, mutate) -> None:
        payload = deepcopy(self.base)
        mutate(payload)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            load_rules(path)

    def test_risk_missing_fault_type_rejected(self) -> None:
        def mutate(payload: dict) -> None:
            payload["risk"]["高"] = [name for name in payload["risk"]["高"] if name != "cpu_high"]
        with self.assertRaises(RulesError) as ctx:
            self._load(mutate)
        self.assertIn("risk 未覆盖", str(ctx.exception))

    def test_risk_duplicate_fault_type_rejected(self) -> None:
        def mutate(payload: dict) -> None:
            payload["risk"]["低"] = ["cpu_high"]
        with self.assertRaises(RulesError) as ctx:
            self._load(mutate)
        self.assertIn("同时出现在", str(ctx.exception))

    def test_impact_missing_fault_type_rejected(self) -> None:
        def mutate(payload: dict) -> None:
            payload["impact"].pop("storm", None)
        with self.assertRaises(RulesError) as ctx:
            self._load(mutate)
        self.assertIn("impact 未覆盖", str(ctx.exception))

    def test_bad_impact_template_rejected(self) -> None:
        def mutate(payload: dict) -> None:
            payload["impact"]["storm"] = "广播风暴影响 {objects} {unknown_key}"
        with self.assertRaises(RulesError) as ctx:
            self._load(mutate)
        self.assertIn("模板无法格式化", str(ctx.exception))

    def test_causality_unknown_type_rejected(self) -> None:
        def mutate(payload: dict) -> None:
            payload["causality"].append({"cause": "cpu_high", "effect": "made_up_type"})
        with self.assertRaises(RulesError) as ctx:
            self._load(mutate)
        self.assertIn("causality 引用了未声明的故障类型", str(ctx.exception))

    def test_zero_window_rejected(self) -> None:
        def mutate(payload: dict) -> None:
            payload["windows"]["group_seconds"] = 0
        with self.assertRaises(RulesError) as ctx:
            self._load(mutate)
        self.assertIn("必须为正整数", str(ctx.exception))

    def test_unknown_intent_category_rejected(self) -> None:
        def mutate(payload: dict) -> None:
            payload["intents_by_category"]["未知类"] = ["logbuffer"]
        with self.assertRaises(RulesError) as ctx:
            self._load(mutate)
        self.assertIn("未在 categories 中声明", str(ctx.exception))

    def test_current_config_is_valid(self) -> None:
        rules = load_rules()
        self.assertTrue(rules.fault_types)


if __name__ == "__main__":
    unittest.main()