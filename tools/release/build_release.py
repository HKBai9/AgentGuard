"""构建 AgentGuard 标准发行包（wheel / sdist）与多宿主自包含发布压缩包。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentguard.integrations.pack import build_release_bundle  # noqa: E402


def main() -> int:
    res = build_release_bundle(ROOT, ROOT / "dist")
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
