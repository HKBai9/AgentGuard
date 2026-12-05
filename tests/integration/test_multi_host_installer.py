"""Tests for one-command multi-host installer, uninstaller, doctor, and JS assets."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agentguard.integrations.installer import doctor_check, install_host, status_report, uninstall_host


def test_install_all_hosts_idempotent_and_preserves_existing(tmp_path):
    proj = tmp_path / "project"
    proj.mkdir()
    state = tmp_path / "state"

    # Pre-populate existing user configs that must be preserved
    (proj / "opencode.json").write_text(json.dumps({"model": "custom/m", "plugin": ["other-plugin"]}), encoding="utf-8")
    (proj / ".claude").mkdir()
    (proj / ".claude" / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
    (proj / ".codex").mkdir()
    (proj / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")

    res1 = install_host("all", project=proj, state_dir=state)
    res2 = install_host("all", project=proj, state_dir=state)
    assert res1["status"] == "INSTALLED" and res2["status"] == "INSTALLED"

    oc = json.loads((proj / "opencode.json").read_text(encoding="utf-8"))
    assert oc["model"] == "custom/m"
    assert "other-plugin" in oc["plugin"]
    assert sum("agentguard.mjs" in str(p) for p in oc["plugin"]) == 1

    cc = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert cc["theme"] == "dark"
    assert len(cc["hooks"]["PreToolUse"]) == 1
    assert len(cc["hooks"]["PostToolUse"]) == 1

    assert (proj / ".pi" / "extensions" / "agentguard.mjs").is_file()
    assert (proj / ".codex" / "hooks.json").is_file()
    toml_txt = (proj / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert 'model = "gpt-5"' in toml_txt and "# BEGIN AGENTGUARD" in toml_txt

    stat = status_report(project=proj)
    assert all(stat["hosts"][h]["installed"] for h in ("opencode", "claude-code", "pi", "codex"))

    doc = doctor_check(project=proj)
    assert doc["status"] == "READY"

    uninstall_host("all", project=proj)
    oc_after = json.loads((proj / "opencode.json").read_text(encoding="utf-8"))
    assert oc_after["plugin"] == ["other-plugin"]
    cc_after = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert cc_after == {"theme": "dark"}
    assert not (proj / ".pi" / "extensions" / "agentguard.mjs").exists()
    assert 'model = "gpt-5"' in (proj / ".codex" / "config.toml").read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js required for JS extension smoke")
def test_node_pi_and_opencode_js_plugins(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    state = tmp_path / "state"
    install_host("all", project=proj, state_dir=state)

    pi_ext = (proj / ".pi" / "extensions" / "agentguard.mjs").resolve().as_uri()
    script = (
        f"import initPi from {json.dumps(pi_ext)};\n"
        "const handlers = {};\n"
        "const pi = { on: (ev, fn) => { handlers[ev] = fn; }, registerCommand: () => {} };\n"
        "initPi(pi);\n"
        f"const r1 = await handlers.tool_call({{ toolName: 'read', input: {{ path: '.env' }} }}, {{ cwd: {json.dumps(str(proj))}, sessionId: 'pi-1' }});\n"
        "if (!r1 || r1.block !== true) process.exit(2);\n"
        f"const r2 = await handlers.tool_call({{ toolName: 'read', input: {{ path: 'README.md' }} }}, {{ cwd: {json.dumps(str(proj))}, sessionId: 'pi-1' }});\n"
        "if (r2 && r2.block) process.exit(3);\n"
    )
    env = dict(os.environ)
    env["AGENTGUARD_PYTHON"] = sys.executable
    proc = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, env=env, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr
