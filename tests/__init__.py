"""测试辅助：定位项目路径、加载样例数据、提供离线模型注册表。

测试不应依赖仓库里 `config/models.json` 的具体取值（端点、模型名、角色绑定都会变），
因此统一用下面这份固定 fixture 构造注册表；真实配置只在校验类测试里做"能加载、引用闭合"检查。
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

from nat.llm import Registry, registry_from_payload

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def load_sample(name: str):
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))


# 三个 provider 故意使用互不相同的域名，FakeTransport 才能按 endpoint 关键字区分主/备。
FIXTURE_PAYLOAD: dict = {
    "defaults": {"timeout_seconds": 10, "retries": 1, "temperature": 0.2},
    "providers": {
        "deepseek": {
            "label": "DeepSeek",
            "base_url": "https://api.deepseek.com/v1",
            "model": "deepseek-chat",
        },
        "qwen": {
            "label": "Qwen",
            "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
            "model": "qwen-plus",
        },
        "kimi": {
            "label": "Kimi",
            "base_url": "https://api.moonshot.cn/v1",
            "model": "moonshot-v1-8k",
        },
    },
    "roles": {
        "router": {"primary": "qwen", "fallback": "deepseek"},
        "analyzer": {"primary": "deepseek", "fallback": "qwen"},
        "summarizer": {"primary": "qwen", "fallback": "kimi"},
        "safecheck": {"primary": "qwen", "fallback": "kimi"},
    },
}


def fixture_registry() -> Registry:
    """离线测试用注册表（深拷贝，避免用例之间互相污染）。"""
    return registry_from_payload(copy.deepcopy(FIXTURE_PAYLOAD))