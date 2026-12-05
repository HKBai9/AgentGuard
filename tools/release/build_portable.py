"""构建全平台零依赖便携双版本 OpenCode 套装（默认同时生成 4 个平台）。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentguard.integrations.portable import PORTABLE_TARGETS, build_portable_bundle  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Build zero-dependency portable dual OpenCode kits")
    parser.add_argument("--targets", nargs="+", choices=tuple(PORTABLE_TARGETS), default=list(PORTABLE_TARGETS))
    parser.add_argument("--outdir", default=str(ROOT / "dist"))
    parser.add_argument("--seed-bailian-env", help="Optional local env file with DASHSCOPE_API_KEY to pre-seed Bailian models")
    args = parser.parse_args(argv)
    results = [
        build_portable_bundle(ROOT, t, output_dir=args.outdir, seed_bailian_env=args.seed_bailian_env)
        for t in args.targets
    ]
    print(json.dumps({"results": results}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
