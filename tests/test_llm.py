"""模型适配层测试：全部离线，transport 注入，不产生任何网络请求。"""

from __future__ import annotations

import unittest

from nat.audit import AuditLog
from nat.llm import (
    LLMClient,
    LLMError,
    NoProviderAvailable,
    extract_json,
    load_registry,
)
from tests import fixture_registry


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


def _reply(text: str) -> dict:
    return {"choices": [{"message": {"content": text}}]}


class LLMRegistryTest(unittest.TestCase):
    def test_default_registry_is_closed(self) -> None:
        # 真实配置的端点/模型/角色绑定都会变，这里只校验"能加载且引用闭合"
        registry = load_registry()
        self.assertIn("deepseek", registry.providers)
        for role in ("router", "analyzer", "summarizer", "safecheck"):
            chain = registry.chain(role)
            self.assertTrue(chain, f"{role} 没有可用 provider")
            for name in chain:
                self.assertIn(name, registry.providers)

    def test_chain_order_is_primary_then_fallback(self) -> None:
        registry = fixture_registry()
        self.assertEqual(registry.chain("router"), ["qwen", "deepseek"])
        self.assertEqual(registry.chain("analyzer"), ["deepseek", "qwen"])

    def test_unknown_role_rejected(self) -> None:
        registry = load_registry()
        with self.assertRaises(LLMError):
            registry.chain("nope")


class ExtractJsonTest(unittest.TestCase):
    def test_fenced_json(self) -> None:
        payload = extract_json('```json\n{"safe": true}\n```')
        self.assertEqual(payload, {"safe": True})

    def test_no_json_raises_retryable(self) -> None:
        with self.assertRaises(LLMError) as ctx:
            extract_json("抱歉，我无法回答")
        self.assertTrue(ctx.exception.retryable)

    def test_trailing_prose_after_json(self) -> None:
        # 实网联调发现：qwen 会在 JSON 后追加解释，切片法会报 "Extra data"
        text = '{"safe": true}\n\n补充说明：以上结果来自静态检查 {示例}。'
        self.assertEqual(extract_json(text), {"safe": True})


class LLMClientTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = fixture_registry()
        self.audit = AuditLog()

    def _client(self, behaviour: dict[str, list[object]], keys: dict[str, str] | None = None) -> LLMClient:
        keys = keys if keys is not None else {"deepseek": "sk-deep", "qwen": "sk-qwen"}
        return LLMClient(self.registry, keys, transport=FakeTransport(behaviour), audit=self.audit)

    def test_primary_success_and_audit_has_no_key(self) -> None:
        client = self._client({"api.deepseek.com": [_reply("报告正文")]})
        result = client.call("analyzer", "sys", "user", step="analyze")
        self.assertEqual(result.provider, "deepseek")
        self.assertEqual(result.text, "报告正文")
        self.assertIsNone(result.fallback_from)
        dumped = str(self.audit.to_dict())
        self.assertNotIn("sk-deep", dumped)
        self.assertIn("deepseek-chat", dumped)

    def test_non_retryable_error_switches_to_fallback(self) -> None:
        client = self._client(
            {
                "api.deepseek.com": [LLMError("HTTP 401", retryable=False, status=401)],
                "dashscope": [_reply("备选结果")],
            }
        )
        result = client.call("analyzer", "sys", "user")
        self.assertEqual(result.provider, "qwen")
        self.assertEqual(result.fallback_from, "deepseek")

    def test_retryable_error_is_retried_once(self) -> None:
        client = self._client(
            {"api.deepseek.com": [LLMError("超时", retryable=True), _reply("第二次成功")]}
        )
        result = client.call("analyzer", "sys", "user")
        self.assertEqual(result.text, "第二次成功")
        attempts = [entry for entry in self.audit.entries if entry.get("provider") == "deepseek"]
        self.assertEqual([entry["attempt"] for entry in attempts], [1, 2])

    def test_missing_primary_key_uses_fallback(self) -> None:
        client = self._client({"dashscope": [_reply("来自 qwen")]}, keys={"qwen": "sk-qwen"})
        result = client.call("analyzer", "sys", "user")
        self.assertEqual(result.provider, "qwen")
        self.assertIn("未配置", str(self.audit.to_dict()))

    def test_all_fail_raises_no_provider(self) -> None:
        client = self._client(
            {
                "api.deepseek.com": [LLMError("HTTP 500", retryable=True, status=500)],
                "dashscope": [LLMError("HTTP 500", retryable=True, status=500)],
            }
        )
        with self.assertRaises(NoProviderAvailable) as ctx:
            client.call("analyzer", "sys", "user")
        self.assertIn("deepseek", str(ctx.exception))

    def test_no_keys_means_not_usable(self) -> None:
        client = LLMClient(self.registry, {}, transport=FakeTransport({}), audit=self.audit)
        self.assertFalse(client.usable)

    def test_configured_is_masked(self) -> None:
        client = self._client({})
        shown = client.configured()
        self.assertNotIn("sk-deep", str(shown))
        self.assertTrue(shown["deepseek"].endswith("ep"))


class AuditWhitelistTest(unittest.TestCase):
    def test_rejects_key_like_field(self) -> None:
        audit = AuditLog()
        with self.assertRaises(ValueError):
            audit.add(step="analyze", api_key="sk-should-not-be-recorded")


if __name__ == "__main__":
    unittest.main()