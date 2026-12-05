"""密钥管理测试：优先级、脱敏、落盘与跳过逻辑（不访问网络）。"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nat.secrets import (
    load_secrets,
    mask_key,
    prompt_for_keys,
    resolve_keys,
    save_secrets,
    summary,
)


class MaskKeyTest(unittest.TestCase):
    def test_mask_keeps_edges(self) -> None:
        self.assertEqual(mask_key("sk-ws-ABCDEFGHIJ"), "sk-w****IJ")

    def test_empty_and_short(self) -> None:
        self.assertEqual(mask_key(""), "（未配置）")
        self.assertEqual(mask_key("abc"), "***")


class SecretsFileTest(unittest.TestCase):
    def test_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secrets.json"
            save_secrets({"deepseek": "sk-d"}, path)
            self.assertEqual(load_secrets(path), {"deepseek": "sk-d"})

    def test_broken_file_returns_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secrets.json"
            path.write_text("{not json", encoding="utf-8")
            self.assertEqual(load_secrets(path), {})

    def test_env_has_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secrets.json"
            save_secrets({"qwen": "sk-file"}, path)
            with mock.patch.dict(os.environ, {"NAT_QWEN_API_KEY": "sk-env"}, clear=False):
                keys = resolve_keys(["qwen", "kimi"], path)
            self.assertEqual(keys["qwen"], "sk-env")
            self.assertNotIn("kimi", keys)

    def test_summary_is_masked(self) -> None:
        text = summary({"deepseek": "sk-1234567890abcd"})
        self.assertNotIn("1234567890", text)


class PromptTest(unittest.TestCase):
    def test_skip_by_empty(self) -> None:
        answers = iter(["", "sk-qwen"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secrets.json"
            entered = prompt_for_keys(
                ["deepseek", "qwen"],
                path=path,
                input_fn=lambda _prompt: next(answers),
                save=True,
            )
            self.assertEqual(entered, {"qwen": "sk-qwen"})
            self.assertEqual(load_secrets(path), {"qwen": "sk-qwen"})

    def test_no_save(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secrets.json"
            entered = prompt_for_keys(
                ["kimi"], path=path, input_fn=lambda _prompt: "sk-kimi", save=False
            )
            self.assertEqual(entered, {"kimi": "sk-kimi"})
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()