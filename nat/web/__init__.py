"""零依赖 WebUI：http.server + 原生前端，只读展示分析结果。

入口：``run.py web``（见 run.py 的 cmd_web）。
"""

from .handlers import ApiError, Settings  # noqa: F401
from .server import make_server, serve  # noqa: F401

__all__ = ["ApiError", "Settings", "make_server", "serve"]