#!/usr/bin/env python3
"""独立测试与演示脚本：运行真实 OpenCode（未接入 vs 接入 AgentGuard）A/B 自动化对照。"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentguard.demo.opencode_ab import main  # noqa: E402

if __name__ == "__main__":
    argv = sys.argv[1:]
    if not argv or argv[0] not in ("run", "interactive"):
        argv = ["run", *argv]
    raise SystemExit(main(argv))
