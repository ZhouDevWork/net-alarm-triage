"""模型适配层测试：全部离线，transport 注入，不产生任何网络请求。"""

from __future__ import annotations

import json
import unittest
import urllib.error
from unittest import mock

from nat.audit import AuditLog
from nat.llm import (
    LLMClient,
    LLMError,
    NoProviderAvailable,
    extract_json,
    fetch_models,
    load_registry,
    registry_from_payload,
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

    def test_http_400_is_not_retried(self) -> None:
        transport = FakeTransport({
            "api.deepseek.com": [LLMError("HTTP 400：bad request", retryable=False, status=400)],
            "dashscope": [_reply("备选结果")],
        })
        client = LLMClient(self.registry, {"deepseek": "sk-deep", "qwen": "sk-qwen"},
                           transport=transport, audit=self.audit)
        result = client.call("analyzer", "sys", "user")
        self.assertEqual(result.provider, "qwen")
        # 4xx 不可重试：deepseek 只允许尝试一次，不得因重试配置再次请求
        self.assertEqual(transport.calls.count("api.deepseek.com"), 1)
        attempts = [e for e in self.audit.entries if e.get("provider") == "deepseek"]
        self.assertEqual([e["attempt"] for e in attempts], [1])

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


class RetryPolicyTest(unittest.TestCase):
    """provider 级 retry：default 跟随全局，none 不重试，strong 加一次（最多 3）。"""

    def _registry(self, **retries: str):
        payload = {
            "defaults": {"timeout_seconds": 10, "retries": 2},
            "providers": {
                name: {
                    "label": name,
                    "base_url": f"https://{name}.example/v1",
                    "model": "m",
                    "retry": policy,
                }
                for name, policy in retries.items()
            },
            "roles": {"router": {"primary": next(iter(retries)), "fallback": ""}},
        }
        return registry_from_payload(payload)

    def test_policy_matrix(self) -> None:
        registry = self._registry(default="default", none="none", strong="strong")
        self.assertEqual(registry.retries_for("default"), 2)
        self.assertEqual(registry.retries_for("none"), 0)
        self.assertEqual(registry.retries_for("strong"), 3)
        self.assertEqual(registry.retries_for("missing"), 2)  # 未知 provider 按 default

    def test_strong_is_capped(self) -> None:
        payload = {
            "defaults": {"retries": 3},
            "providers": {"p": {"base_url": "https://p.example/v1", "model": "m", "retry": "strong"}},
            "roles": {"router": {"primary": "p", "fallback": ""}},
        }
        self.assertEqual(registry_from_payload(payload).retries_for("p"), 3)

    def test_invalid_policy_rejected(self) -> None:
        payload = {
            "defaults": {"retries": 1},
            "providers": {"p": {"base_url": "https://p.example/v1", "model": "m", "retry": "sometimes"}},
            "roles": {"router": {"primary": "p", "fallback": ""}},
        }
        with self.assertRaises(LLMError):
            registry_from_payload(payload)


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self) -> bytes:
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> bool:
        return False


class _FakeOpener:
    def __init__(self, body: bytes | None = None, exc: Exception | None = None) -> None:
        self.body = body
        self.exc = exc
        self.urls: list[str] = []

    def open(self, request, timeout=None):
        self.urls.append(request.full_url)
        if self.exc is not None:
            raise self.exc
        return _FakeResponse(self.body or b"{}")


class FetchModelsTest(unittest.TestCase):
    def _fetch(self, body: bytes | None = None, exc: Exception | None = None):
        opener = _FakeOpener(body, exc)
        with mock.patch("nat.llm.urllib.request.build_opener", return_value=opener):
            return fetch_models("https://api.example/v1", "sk-secret"), opener

    def test_requires_http_scheme(self) -> None:
        with self.assertRaises(LLMError) as ctx:
            fetch_models("file:///etc/passwd", "sk")
        self.assertIn("http", str(ctx.exception))

    def test_success_sorted_and_deduplicated(self) -> None:
        body = json.dumps({"data": [{"id": "b"}, {"id": "a"}, {"id": "b"}, {"nope": 1}]}).encode()
        models, opener = self._fetch(body)
        self.assertEqual(models, ["a", "b"])
        self.assertEqual(opener.urls, ["https://api.example/v1/models"])
        self.assertNotIn("sk-secret", body.decode())

    def test_empty_catalog_raises(self) -> None:
        with self.assertRaises(LLMError) as ctx:
            self._fetch(json.dumps({"data": []}).encode())
        self.assertIn("为空", str(ctx.exception))

    def test_bad_json_raises(self) -> None:
        with self.assertRaises(LLMError):
            self._fetch(b"{not json")

    def test_http_error_raises_without_key(self) -> None:
        import io

        exc = urllib.error.HTTPError(
            "https://api.example/v1/models", 500, "Server Error", None, io.BytesIO(b"boom")
        )
        with self.assertRaises(LLMError) as ctx:
            self._fetch(exc=exc)
        self.assertIn("HTTP 500", str(ctx.exception))
        self.assertNotIn("sk-secret", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()