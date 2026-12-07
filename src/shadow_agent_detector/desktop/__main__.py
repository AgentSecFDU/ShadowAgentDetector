"""支持 python -m shadow_agent_detector.desktop 启动。"""
from __future__ import annotations

from .app import main

if __name__ == "__main__":
    raise SystemExit(main())
