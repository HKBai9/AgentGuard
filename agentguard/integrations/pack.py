"""构建自包含多宿主发布包（wheel + sdist + 一键安装脚本 + 独立插件包 + SHA256SUMS）。"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from importlib.resources import files
from pathlib import Path
from typing import Any

from .. import __version__


def _asset_text(name: str) -> str:
    return files("agentguard").joinpath(f"integrations/assets/{name}").read_text(encoding="utf-8")


def _install_sh_content(wheel_name: str) -> str:
    return f"""#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
HOST="opencode"
PROJECT="$(pwd)"
VENV_DIR="$HOME/.local/share/agentguard/venv"
WITH_OPENCODE=0
GLOBAL_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --project) PROJECT="$2"; shift 2 ;;
    --venv) VENV_DIR="$2"; shift 2 ;;
    --with-opencode) WITH_OPENCODE=1; shift ;;
    --global) GLOBAL_FLAG="--global"; shift ;;
    -h|--help)
      echo "用法: bash install.sh [--host opencode|claude-code|pi|codex|all] [--project DIR] [--venv DIR] [--with-opencode] [--global]"
      exit 0
      ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

PYTHON_BIN="${{PYTHON_BIN:-python3.12}}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || PYTHON_BIN="python3"

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --upgrade "$HERE/wheels/{wheel_name}"

if [[ "$WITH_OPENCODE" -eq 1 && ! -x "$VENV_DIR/bin/opencode" ]]; then
  mkdir -p "$VENV_DIR/opt/opencode"
  npm install --prefix "$VENV_DIR/opt/opencode" opencode-ai
  if [[ -f "$VENV_DIR/opt/opencode/node_modules/opencode-ai/postinstall.mjs" ]]; then
    (cd "$VENV_DIR/opt/opencode/node_modules/opencode-ai" && node postinstall.mjs) || true
  fi
  ln -sf ../opt/opencode/node_modules/.bin/opencode "$VENV_DIR/bin/opencode"
fi

"$VENV_DIR/bin/agentguard" install "$HOST" --project "$PROJECT" $GLOBAL_FLAG
"$VENV_DIR/bin/agentguard" doctor --project "$PROJECT" $GLOBAL_FLAG
"""


def _uninstall_sh_content() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
HOST="all"
PROJECT="$(pwd)"
VENV_DIR="$HOME/.local/share/agentguard/venv"
GLOBAL_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --project) PROJECT="$2"; shift 2 ;;
    --venv) VENV_DIR="$2"; shift 2 ;;
    --global) GLOBAL_FLAG="--global"; shift ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

exec "$VENV_DIR/bin/agentguard" uninstall "$HOST" --project "$PROJECT" $GLOBAL_FLAG
"""


def _demo_runner_sh() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
VENV_DIR="${AGENTGUARD_VENV:-$HOME/.local/share/agentguard/venv}"
OUTPUT="${1:-/tmp/agentguard-opencode-ab}"
exec "$VENV_DIR/bin/agentguard" demo run --output "$OUTPUT"
"""


def _bundle_readme(version: str, wheel_name: str) -> str:
    return f"""# AgentGuard {version} 多宿主发布包

本发布包支持 **零云端依赖** 一键接入 OpenCode、Claude Code、Pi 与 Codex，并内置真实 OpenCode A/B 对照测试脚本。

## 30 秒快速接入

```bash
# 1. 一键安装到独立虚拟环境并接入目标项目（默认 opencode；可选 claude-code / pi / codex / all）
bash install.sh --host opencode --project /path/to/your/project

# 若本机未安装 opencode，可追加 --with-opencode 自动安装进该独立 venv：
bash install.sh --host opencode --project /path/to/your/project --with-opencode

# 2. 运行真实 OpenCode（未接入 vs 接入 AgentGuard）A/B 自动化对照测试
bash demo/run_opencode_ab.sh /tmp/agentguard-opencode-ab
```

## 包内结构

- `wheels/{wheel_name}`：Python 核心包（含 L0/L1/LT/L2/L3/L4 引擎、Hook CLI、多宿主接入器、完整 Runtime）
- `install.sh` / `uninstall.sh`：一键安装/无损卸载脚本
- `plugins/opencode/`：独立 OpenCode 插件包
- `plugins/pi/`：独立 Pi 扩展包（可通过 `pi install ./plugins/pi` 试用）
- `templates/`：Claude Code (`settings.json`) 与 Codex (`hooks.json` / `config.toml`) 钩子配置模板
- `demo/run_opencode_ab.sh`：真实 OpenCode 双组对比测试脚本
- `SHA256SUMS`：全部交付物校验和
"""


def build_release_bundle(repo_root: str | Path, output_dir: str | Path | None = None) -> dict[str, Any]:
    """构建 wheel、sdist 与自包含发布压缩包 `agentguard-release-<version>.tar.gz`。"""
    root = Path(repo_root).resolve()
    dist = Path(output_dir).resolve() if output_dir else (root / "dist")
    dist.mkdir(parents=True, exist_ok=True)

    subprocess.run(
        [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(dist)],
        cwd=str(root),
        check=True,
    )
    wheels = sorted(dist.glob(f"agentguard-{__version__}-*.whl"))
    sdists = sorted(dist.glob(f"agentguard-{__version__}.tar.gz"))
    if not wheels or not sdists:
        raise RuntimeError(f"Expected built wheel and sdist for {__version__} in {dist}")
    wheel = wheels[-1]
    sdist = sdists[-1]

    bundle_name = f"agentguard-release-{__version__}"
    archive_path = dist / f"{bundle_name}.tar.gz"
    with tempfile.TemporaryDirectory(prefix="ag-pack-") as tmp:
        stage = Path(tmp) / bundle_name
        (stage / "wheels").mkdir(parents=True)
        (stage / "demo").mkdir(parents=True)
        (stage / "plugins" / "opencode").mkdir(parents=True)
        (stage / "plugins" / "pi" / "extensions").mkdir(parents=True)
        (stage / "templates").mkdir(parents=True)

        shutil.copy2(wheel, stage / "wheels" / wheel.name)
        install_sh = stage / "install.sh"
        install_sh.write_text(_install_sh_content(wheel.name), encoding="utf-8")
        install_sh.chmod(0o755)

        uninstall_sh = stage / "uninstall.sh"
        uninstall_sh.write_text(_uninstall_sh_content(), encoding="utf-8")
        uninstall_sh.chmod(0o755)

        demo_sh = stage / "demo" / "run_opencode_ab.sh"
        demo_sh.write_text(_demo_runner_sh(), encoding="utf-8")
        demo_sh.chmod(0o755)

        (stage / "plugins" / "opencode" / "agentguard.mjs").write_text(_asset_text("opencode_guard.mjs"), encoding="utf-8")
        (stage / "plugins" / "opencode" / "package.json").write_text(json.dumps({
            "name": "@agentguard/opencode-plugin",
            "version": __version__,
            "type": "module",
            "main": "./agentguard.mjs",
        }, indent=2) + "\n", encoding="utf-8")

        (stage / "plugins" / "pi" / "extensions" / "agentguard.mjs").write_text(_asset_text("pi_extension.mjs"), encoding="utf-8")
        (stage / "plugins" / "pi" / "package.json").write_text(json.dumps({
            "name": "@agentguard/pi-extension",
            "version": __version__,
            "keywords": ["pi-package"],
            "type": "module",
            "pi": {"extensions": ["./extensions/agentguard.mjs"]},
        }, indent=2) + "\n", encoding="utf-8")

        (stage / "templates" / "claude-code-settings.json").write_text(json.dumps({
            "hooks": {
                "PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": "agentguard hook --host claude-code --phase pre", "timeout": 15}]}],
                "PostToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": "agentguard hook --host claude-code --phase post", "timeout": 15}]}],
            }
        }, indent=2) + "\n", encoding="utf-8")
        (stage / "templates" / "codex-hooks.json").write_text(json.dumps({
            "hooks": {
                "PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": "agentguard hook --host codex --phase pre", "timeout": 15}]}],
                "PostToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": "agentguard hook --host codex --phase post", "timeout": 15}]}],
            }
        }, indent=2) + "\n", encoding="utf-8")
        (stage / "templates" / "codex-config.toml").write_text("[features]\nhooks = true\n", encoding="utf-8")

        (stage / "README.md").write_text(_bundle_readme(__version__, wheel.name), encoding="utf-8")

        sums: list[str] = []
        for file_path in sorted(p for p in stage.rglob("*") if p.is_file()):
            rel = file_path.relative_to(stage).as_posix()
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            sums.append(f"{digest}  {rel}")
        (stage / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")

        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(stage, arcname=bundle_name)

    return {
        "status": "PACKAGED",
        "version": __version__,
        "wheel": str(wheel),
        "sdist": str(sdist),
        "release_bundle": str(archive_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentguard pack", description="构建 AgentGuard wheel / sdist 与自包含发布包")
    parser.add_argument("--repo", default=".", help="AgentGuard 源码仓库根目录")
    parser.add_argument("--outdir", help="输出目录（默认 <repo>/dist）")
    args = parser.parse_args(argv)
    res = build_release_bundle(args.repo, args.outdir)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
