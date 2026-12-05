"""测试辅助：定位项目路径与加载样例数据。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def load_sample(name: str):
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))