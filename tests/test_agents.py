"""四 Agent 与编排测试：全部离线，transport 注入，不产生网络请求。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nat import orchestrator, pipeline
from nat.agents import analyzer_agent, router_agent, safecheck_agent, summarizer_agent
from nat.agents.base import Outcome
from nat.audit import AuditLog
from nat.llm import LLMClient
from nat.summarizer import push_message as rule_push_message
from tests import fixture_registry

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


def _reply(text: str) -> dict:
    return {"choices": [{"message": {"content": text}}]}


class FakeTransport:
    """按 endpoint 关键字返回预设结果，并记录调用顺序。"""

    def __init__(self, behaviour: dict[str, list[object]]) -> None:
        self.behaviour = behaviour
        self.calls: list[str] = []

    def __call__(self, url: str, api_key: str, payload: dict, timeout: float) -> dict:
        for key, queue in self.behaviour.items():
            if key in url:
                self.calls.append(key)
                item = queue.pop(0) if len(queue) > 1 else queue[0]
                if isinstance(item, Exception):
                    raise item
                return item
        raise AssertionError(f"测试未配置 endpoint：{url}")


def _load(name: str) -> object:
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))


def _client(behaviour: dict[str, list[object]], keys: dict[str, str] | None = None, audit: AuditLog | None = None) -> LLMClient:
    keys = keys if keys is not None else {"deepseek": "sk-deep", "qwen": "sk-qwen", "kimi": "sk-kimi"}
    return LLMClient(fixture_registry(), keys, transport=FakeTransport(behaviour), audit=audit)


ROUTER_JSON = json.dumps({
    "status": "continue_analysis",
    "reason": "两组独立故障",
    "alarm_group": [
        {"group_name": "核心链路中断", "alarm_ids": ["alarm-001", "alarm-002"], "category": "链路"},
        {"group_name": "汇聚 CPU 过高", "alarm_ids": ["alarm-003"], "category": "资源"},
    ],
    "tool_calls": [],
}, ensure_ascii=False)

HYPOTHESES_JSON = json.dumps({
    "hypotheses": [
        {"statement": "GE1/0/1 物理链路中断", "confidence": "高",
         "evidence": ["GigabitEthernet1/0/1 current state : DOWN"]},
        {"statement": "收光功率偏低导致链路不稳", "confidence": "中",
         "evidence": ["Rx Power(dBm): -24.30"]},
    ]
}, ensure_ascii=False)

BRIEF_TEXT = "【告警简报】核心链路中断\n设备：Core-SW-01\n根因：GE1/0/1 链路中断（置信度：高）\n风险：高\n请优先检查接口与光模块"


class RouterAgentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = pipeline.load_rules()
        self.alarms, self.rejected = pipeline.parse_alarms(_load("alarms.json"))
        self.meta = pipeline.parse_meta(_load("meta.json"))

    def test_model_grouping_adopted(self) -> None:
        client = _client({"dashscope": [_reply(ROUTER_JSON)]})
        contract, result, outcome = router_agent.route(
            self.alarms, self.rules, self.meta, {}, self.rejected, client=client, use_llm=True
        )
        self.assertEqual(len(result.groups), 2)
        self.assertEqual(result.groups[0].name, "核心链路中断")
        self.assertFalse(outcome.rule_fallback)
        self.assertEqual(len(contract["alarm_group"]), 2)

    def test_bad_grouping_falls_back(self) -> None:
        bad = json.dumps({"alarm_group": [{"group_name": "x", "alarm_ids": ["alarm-001"], "category": "链路"}]})
        client = _client({"dashscope": [_reply(bad)]})
        contract, result, outcome = router_agent.route(
            self.alarms, self.rules, self.meta, {}, self.rejected, client=client, use_llm=True
        )
        self.assertTrue(outcome.rule_fallback)
        self.assertIn("未覆盖", outcome.error)

    def test_no_client_uses_rules(self) -> None:
        contract, result, outcome = router_agent.route(
            self.alarms, self.rules, self.meta, {}, self.rejected, client=None, use_llm=True
        )
        self.assertEqual(outcome, Outcome())
        self.assertEqual(contract["status"], "need_collect")


class AnalyzerAgentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.result = pipeline.run(
            _load("alarms.json"), _load("meta.json"), _load("device_output.json")
        )
        self.commands = pipeline.load_commands()
        self.rules = pipeline.load_rules()

    def _group(self, index: int = 0):
        return self.result.route_result.groups[index]

    def test_model_hypotheses_adopted(self) -> None:
        client = _client({"deepseek": [_reply(HYPOTHESES_JSON)]})
        analysis, outcome = analyzer_agent.analyze_group(
            self._group(), self.rules, pipeline.parse_device_output(_load("device_output.json")),
            None, self.commands, client=client, use_llm=True,
        )
        self.assertFalse(outcome.rule_fallback)
        self.assertEqual([h.confidence for h in analysis.hypotheses], ["高", "中"])
        # 步骤与命令仍来自规则引擎
        self.assertTrue(analysis.steps)
        for step in analysis.steps:
            for _, command in step.commands:
                self.assertTrue(command.startswith(("display", "show")))

    def test_unmatched_evidence_downgraded(self) -> None:
        payload = json.dumps({"hypotheses": [
            {"statement": "编造的猜想", "confidence": "高", "evidence": ["不存在的日志内容"]}
        ]}, ensure_ascii=False)
        client = _client({"deepseek": [_reply(payload)]})
        analysis, outcome = analyzer_agent.analyze_group(
            self._group(), self.rules, pipeline.parse_device_output(_load("device_output.json")),
            None, self.commands, client=client, use_llm=True,
        )
        self.assertFalse(outcome.rule_fallback)
        self.assertEqual(analysis.hypotheses[0].confidence, "低")
        self.assertEqual(analysis.hypotheses[0].evidence, [])

    def test_invalid_confidence_falls_back(self) -> None:
        bad = json.dumps({"hypotheses": [{"statement": "x", "confidence": "非常高", "evidence": []}]})
        client = _client({"deepseek": [_reply(bad)]})
        baseline, _ = analyzer_agent.analyze_group(
            self._group(), self.rules, pipeline.parse_device_output(_load("device_output.json")),
            None, self.commands, client=None, use_llm=False,
        )
        analysis, outcome = analyzer_agent.analyze_group(
            self._group(), self.rules, pipeline.parse_device_output(_load("device_output.json")),
            None, self.commands, client=client, use_llm=True,
        )
        self.assertTrue(outcome.rule_fallback)
        self.assertEqual([h.statement for h in analysis.hypotheses],
                         [h.statement for h in baseline.hypotheses])


class SummarizerAgentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.result = pipeline.run(
            _load("alarms.json"), _load("meta.json"), _load("device_output.json")
        )
        self.analysis = self.result.analyses[0]

    def test_model_brief_adopted(self) -> None:
        client = _client({"dashscope": [_reply(BRIEF_TEXT)]})
        text, outcome = summarizer_agent.push_message(self.analysis, client=client, use_llm=True)
        self.assertFalse(outcome.rule_fallback)
        self.assertTrue(text.startswith("【告警简报】核心链路中断"))
        self.assertIn("供运维人员点开复核", text)

    def test_unknown_device_rejected(self) -> None:
        bad = "【简报】\n设备：Core-SW-99\n根因：x（置信度：高）"
        client = _client({"dashscope": [_reply(bad)]})
        text, outcome = summarizer_agent.push_message(self.analysis, client=client, use_llm=True)
        self.assertTrue(outcome.rule_fallback)
        self.assertEqual(text, rule_push_message(self.analysis))

    def test_alarm_id_not_mistaken_for_device(self) -> None:
        # 实网联调发现：alarm-001 会被设备名正则误判，必须剔除告警 ID 后再校验
        text = "【简报】\n设备：Core-SW-01\n根源告警：alarm-001（置信度：高）"
        client = _client({"dashscope": [_reply(text)]})
        brief, outcome = summarizer_agent.push_message(self.analysis, client=client, use_llm=True)
        self.assertFalse(outcome.rule_fallback)
        self.assertIn("alarm-001", brief)

    def test_too_many_lines_rejected(self) -> None:
        bad = "\n".join(["行"] * 7) + " 置信度：高"
        client = _client({"dashscope": [_reply(bad)]})
        _, outcome = summarizer_agent.push_message(self.analysis, client=client, use_llm=True)
        self.assertTrue(outcome.rule_fallback)


class SafecheckAgentTest(unittest.TestCase):
    def test_static_verdict_wins(self) -> None:
        client = _client({"moonshot": [_reply("该命令很安全")]})
        verdict, outcome = safecheck_agent.check("system-view", client=client, use_llm=True)
        self.assertFalse(verdict["safe"])
        self.assertEqual(outcome, Outcome())

    def test_model_note_appended(self) -> None:
        client = _client({"moonshot": [_reply("只读命令，可安全执行")]})
        verdict, outcome = safecheck_agent.check(
            "display interface brief", "huawei", client=client, use_llm=True
        )
        self.assertTrue(verdict["safe"])
        self.assertFalse(outcome.rule_fallback)
        self.assertIn("模型提示", verdict["reason"])

    def test_write_keyword_note_rejected(self) -> None:
        client = _client({"moonshot": [_reply("执行 save 后再查看")]})
        verdict, outcome = safecheck_agent.check(
            "display version", "huawei", client=client, use_llm=True
        )
        self.assertTrue(verdict["safe"])
        self.assertTrue(outcome.rule_fallback)
        self.assertNotIn("save", verdict["reason"])


class OrchestratorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = AuditLog()

    def test_llm_path_and_write(self) -> None:
        client = _client(
            {
                "dashscope": [_reply(ROUTER_JSON), _reply(BRIEF_TEXT), _reply(BRIEF_TEXT)],
                "deepseek": [_reply(HYPOTHESES_JSON), _reply(HYPOTHESES_JSON)],
            },
            audit=self.audit,
        )
        result = orchestrator.run(
            _load("alarms.json"), _load("meta.json"), _load("device_output.json"),
            client=client, audit=self.audit, use_llm=True,
        )
        self.assertIn("qwen/", result.models["route"])
        self.assertIn("deepseek/", result.models["analyzer"])
        self.assertTrue(all(item["safe"] for item in result.command_checks))
        self.assertGreaterEqual(len(self.audit), 5)  # 路由 1 + 推理 2 + 简报 2
        with tempfile.TemporaryDirectory() as tmp:
            written = result.write(tmp)
            self.assertIn("contract", written)
            audit_payload = json.loads((Path(tmp) / "audit.json").read_text(encoding="utf-8"))
            self.assertIn("steps", audit_payload)
            self.assertIn("models", audit_payload)
            self.assertTrue(audit_payload["command_checks"])
            self.assertTrue(all("api_key" not in step for step in audit_payload["steps"]))

    def test_rules_fallback_without_key(self) -> None:
        result = orchestrator.run(
            _load("alarms.json"), _load("meta.json"), _load("device_output.json"),
            client=None, use_llm=True,
        )
        self.assertEqual(result.models["route"], "规则引擎")
        self.assertEqual(set(result.models), {"route", "analyzer", "summarizer", "safecheck"})
        for analysis in result.analyses:
            self.assertEqual(result.briefs[analysis.group.group_id], rule_push_message(analysis))

    def test_llm_errors_fall_back_per_step(self) -> None:
        client = _client({"dashscope": [RuntimeError("boom")], "deepseek": [RuntimeError("boom")]})
        result = orchestrator.run(
            _load("alarms.json"), _load("meta.json"), _load("device_output.json"),
            client=client, use_llm=True,
        )
        self.assertEqual(result.models["route"], "规则引擎")
        self.assertIn("规则引擎", result.models["analyzer"])


if __name__ == "__main__":
    unittest.main()