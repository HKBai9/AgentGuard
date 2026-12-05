"""Offline unit tests for portable dual-edition OpenCode kit helpers & env-fallback JS plugin."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agentguard.integrations.portable import PORTABLE_TARGETS, _portable_configure_script, _write_unix_launchers, _write_windows_launchers


def test_portable_targets_and_checksums_defined():
    assert set(PORTABLE_TARGETS) == {"linux-arm64", "linux-x64", "windows-x64", "darwin-arm64"}
    for name, target in PORTABLE_TARGETS.items():
        assert len(target.python_sha256) == 64
        assert target.opencode_pkg == f"opencode-{name}"


def test_configure_model_syncs_both_editions(tmp_path):
    script = tmp_path / "configure_model.py"
    script.write_text(_portable_configure_script(), encoding="utf-8")
    for lane in ("opencode-plain", "opencode-guarded"):
        (tmp_path / lane / "data" / "xdg-config" / "opencode").mkdir(parents=True)

    proc = subprocess.run(
        [
            sys.executable,
            str(script),
            "--root",
            str(tmp_path),
            "--provider",
            "deepseek",
            "--base-url",
            "https://api.deepseek.com/v1",
            "--model",
            "deepseek-chat",
            "--api-key",
            "test-key",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc.returncode == 0, proc.stderr
    for lane in ("opencode-plain", "opencode-guarded"):
        cfg = json.loads((tmp_path / lane / "data" / "xdg-config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
        assert cfg["model"] == "deepseek/deepseek-chat"
        assert cfg["provider"]["deepseek"]["options"]["baseURL"] == "https://api.deepseek.com/v1"


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js required for portable JS plugin test")
def test_opencode_guard_js_works_with_portable_env_without_project_config(tmp_path):
    plugin_src = Path(__file__).resolve().parents[2] / "agentguard" / "integrations" / "assets" / "opencode_guard.mjs"
    policy_src = Path(__file__).resolve().parents[2] / "agentguard" / "data" / "coding_agent_baseline.yaml"
    proj = tmp_path / "relocated project 中文"
    proj.mkdir()
    (proj / ".env").write_text("SECRET=123", encoding="utf-8")
    (proj / "README.md").write_text("ok", encoding="utf-8")
    state_dir = tmp_path / "portable state"

    script = (
        f"import {{ AgentGuardPlugin }} from {json.dumps(plugin_src.resolve().as_uri())};\n"
        f"const hooks = await AgentGuardPlugin({{ directory: {json.dumps(str(proj))} }});\n"
        "let blocked = false;\n"
        "try {\n"
        f"  await hooks['tool.execute.before']({{ tool: 'read', sessionID: 'port-1', callID: 'c1' }}, {{ args: {{ filePath: {json.dumps(str(proj / '.env'))} }} }});\n"
        "} catch (e) { blocked = String(e.message).includes('PROTECTED_PATH_BLOCKED'); }\n"
        "if (!blocked) process.exit(2);\n"
        f"await hooks['tool.execute.before']({{ tool: 'read', sessionID: 'port-1', callID: 'c2' }}, {{ args: {{ filePath: {json.dumps(str(proj / 'README.md'))} }} }});\n"
    )
    env = dict(os.environ)
    env.update({
        "AGENTGUARD_PYTHON": os.path.abspath(sys.executable),
        "AGENTGUARD_POLICY": str(policy_src),
        "AGENTGUARD_STATE_DIR": str(state_dir),
        "AGENTGUARD_MODE": "enforce",
    })
    proc = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, env=env, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr


def test_unix_launchers_syntax_and_no_unbound_schema(tmp_path):
    _write_unix_launchers(tmp_path, PORTABLE_TARGETS["linux-arm64"])
    guarded_start = (tmp_path / "opencode-guarded" / "start.sh").read_text(encoding="utf-8")
    assert "\"{'$schema'" not in guarded_start
    for sh in tmp_path.rglob("*.sh"):
        proc = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
        assert proc.returncode == 0, f"{sh}: {proc.stderr}"


def test_windows_launchers_safe_quoting_crlf_and_doctor(tmp_path):
    _write_windows_launchers(tmp_path)
    expected = [
        tmp_path / "opencode-plain" / "start.bat",
        tmp_path / "opencode-guarded" / "start.bat",
        tmp_path / "opencode-guarded" / "doctor.bat",
        tmp_path / "opencode-guarded" / "audit.bat",
        tmp_path / "demo" / "run-ab-test.bat",
        tmp_path / "demo" / "configure-model.bat",
    ]
    for bat in expected:
        assert bat.is_file(), f"Missing Windows launcher: {bat}"
        raw = bat.read_bytes()
        assert b"\r\n" in raw, f"Expected CRLF in {bat}"
    guarded_start = (tmp_path / "opencode-guarded" / "start.bat").read_text(encoding="utf-8")
    assert "r'%HERE%'" not in guarded_start
    assert "sys.argv[1]" in guarded_start
    assert 'cd /d "%HERE%\\workspace"' in guarded_start
    plain_start = (tmp_path / "opencode-plain" / "start.bat").read_text(encoding="utf-8")
    assert 'cd /d "%HERE%\\workspace"' in plain_start
