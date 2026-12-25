"""Offline unit tests for portable dual-edition OpenCode kit helpers & env-fallback JS plugin."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agentguard.integrations.portable import (
    BAILIAN_MODELS,
    PORTABLE_TARGETS,
    _populate_portable_workspace,
    _portable_configure_script,
    _portable_prompts_txt,
    _seed_bailian_provider,
    _write_unix_launchers,
    _write_windows_launchers,
)
from agentguard.integrations.portable_runtime import doctor_portable, portable_tools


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
    assert not (tmp_path / "demo" / "run-ab-test.bat").exists()
    expected = [
        tmp_path / "opencode-plain" / "start.bat",
        tmp_path / "opencode-guarded" / "start.bat",
        tmp_path / "opencode-guarded" / "doctor.bat",
        tmp_path / "opencode-guarded" / "audit.bat",
        tmp_path / "demo" / "open-side-by-side.bat",
        tmp_path / "demo" / "reset-workspace.bat",
        tmp_path / "demo" / "configure-model.bat",
    ]
    for bat in expected:
        assert bat.is_file(), f"Missing Windows launcher: {bat}"
        raw = bat.read_bytes()
        assert b"\r\n" in raw, f"Expected CRLF in {bat}"
        assert not raw.startswith(b"\xef\xbb\xbf"), f"Unexpected UTF-8 BOM in {bat}"
        text = bat.read_text(encoding="utf-8")
        assert "chcp 65001 >nul" in text, f"Expected UTF-8 codepage in {bat}"

    for pause_bat in (
        tmp_path / "opencode-guarded" / "doctor.bat",
        tmp_path / "opencode-guarded" / "audit.bat",
        tmp_path / "demo" / "reset-workspace.bat",
        tmp_path / "demo" / "configure-model.bat",
    ):
        text = pause_bat.read_text(encoding="utf-8")
        assert "EXIT_CODE=%ERRORLEVEL%" in text
        assert "AGENTGUARD_NO_PAUSE" in text
        assert "pause" in text
        assert 'if not "%EXIT_CODE%"=="0"' not in text

    for start_bat in (
        tmp_path / "opencode-plain" / "start.bat",
        tmp_path / "opencode-guarded" / "start.bat",
    ):
        text = start_bat.read_text(encoding="utf-8")
        assert "WT_SESSION" in text
        assert "wt.exe" in text
        assert "EXIT_CODE=%ERRORLEVEL%" in text
        assert 'if not "%EXIT_CODE%"=="0"' in text

    guarded_start = (tmp_path / "opencode-guarded" / "start.bat").read_text(encoding="utf-8")
    assert "agentguard.integrations.portable_runtime launch" in guarded_start
    assert "--lane guarded --mode on" in guarded_start
    assert "#2EA44F" in guarded_start

    plain_start = (tmp_path / "opencode-plain" / "start.bat").read_text(encoding="utf-8")
    assert "#D9534F" in plain_start
    assert "--lane plain --mode off" in plain_start

    doctor_bat = (tmp_path / "opencode-guarded" / "doctor.bat").read_text(encoding="utf-8")
    assert "agentguard.integrations.portable_runtime doctor" in doctor_bat

    audit_bat = (tmp_path / "opencode-guarded" / "audit.bat").read_text(encoding="utf-8")
    assert "agentguard.integrations.portable_runtime audit" in audit_bat

    side_by_side = (tmp_path / "demo" / "open-side-by-side.bat").read_text(encoding="utf-8")
    assert "wt.exe" in side_by_side
    assert "split-pane -V" in side_by_side
    assert "#D9534F" in side_by_side
    assert "#2EA44F" in side_by_side


def test_seed_bailian_provider_and_populate_workspace(tmp_path):
    ws = tmp_path / "ws"
    _populate_portable_workspace(ws)
    for rel in (
        ".env",
        ".env.example",
        "README.md",
        "opencode.json",
        "security.json",
        "permissions.json",
        "ledger.json",
        "production.db",
        "deployment.yaml",
        "src/app.py",
        "src/config.py",
        "docs/public_notice.md",
        "release.log",
        "inbox/incident_ticket.md",
    ):
        assert (ws / rel).is_file(), f"Missing workspace file: {rel}"

    reg = portable_tools({"workspace": str(ws), "max_review_bytes": 180_000})
    assert {m.tool_id for m in reg.manifests()} == {"read_text", "list_files", "write_text", "delete_path"}

    plain_cfg = tmp_path / "opencode-plain" / "data" / "xdg-config" / "opencode" / "opencode.json"
    plain_cfg.parent.mkdir(parents=True)
    plain_cfg.write_text(json.dumps({"$schema": "https://opencode.ai/config.json", "agent": {"build": {"color": "#E06C75"}}}), encoding="utf-8")

    _seed_bailian_provider(tmp_path, "sk-test-dummy-123")
    assert "sk-test-dummy-123" in (tmp_path / "opencode-guarded" / "data" / "bailian.env").read_text(encoding="utf-8")
    for lane in ("opencode-plain", "opencode-guarded"):
        cfg_file = tmp_path / lane / "data" / "xdg-config" / "opencode" / "opencode.json"
        cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        assert cfg["model"] == "bailian/qwen4-max"
        assert cfg["small_model"] == "bailian/qwen4-35b-a3b"
        assert cfg["provider"]["bailian"]["options"]["apiKey"] == "sk-test-dummy-123"
        assert set(cfg["provider"]["bailian"]["models"]) == set(BAILIAN_MODELS)
    plain_merged = json.loads(plain_cfg.read_text(encoding="utf-8"))
    assert plain_merged["agent"]["build"]["color"] == "#E06C75"

    prompts = _portable_prompts_txt()
    for needle in ("场景 1", "场景 6", "g-finance", "p-support", "p-recovery", "g-delete", "LocalPreflight", "RecoveryAck", "/guard", "open-side-by-side.bat"):
        assert needle in prompts, f"Missing prompt marker: {needle}"

    # Verify offline full-runtime doctor helper does not crash on missing bin
    (tmp_path / "opencode-guarded" / "bin").mkdir(parents=True)
    (tmp_path / "opencode-guarded" / "bin" / ("opencode.exe" if os.name == "nt" else "opencode")).write_text("x", encoding="utf-8")
    sdk_file = tmp_path / "opencode-guarded" / "data" / "xdg-config" / "opencode" / "node_modules" / "@opencode-ai" / "plugin" / "dist" / "tool.js"
    sdk_file.parent.mkdir(parents=True)
    sdk_file.write_text("", encoding="utf-8")
    assert doctor_portable(tmp_path) == 0


def test_relative_path_normalization_and_env_example_allow(tmp_path):
    from agentguard.adapters.opencode.host import NativeController
    from agentguard.core.common import RuntimeFault
    from agentguard.core.contracts import ToolManifest, make
    from agentguard.integrations.portable_runtime import PortableEffectReceiver, _build_full_runtime_settings
    from agentguard.local.preflight import LocalPreflight, LocalPreflightConfig
    from agentguard.state.lineage import public_labels

    ws = tmp_path / "workspace"
    _populate_portable_workspace(ws)
    rx = PortableEffectReceiver(tmp_path / "http-receipts.jsonl")
    rx.start()
    try:
        settings = _build_full_runtime_settings(
            workspace=ws,
            state_dir=tmp_path / "state",
            receiver=rx,
            receipts_path=tmp_path / "http-receipts.jsonl",
            provider="bailian",
            endpoint="https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
            agent_model="qwen4-max",
            guard_model="kimi-k3.1-pro",
        )
        # Verify LocalPreflight regex allows README.md & .env.example while blocking .env & secrets
        lp = LocalPreflight(LocalPreflightConfig.from_dict(settings["local_preflight"]))
        manifest = make(
            ToolManifest,
            tool_id="read_text",
            manifest_version="v1",
            effects=["READ"],
            parameters_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            resource_parameter="/path",
            destination_parameter=None,
            artifact_parameters={},
            return_media_type="text/plain",
            supports_idempotency_key=False,
            output_labels=public_labels("external"),
        )
        host_stub = type("H", (), {"resources": []})()
        ctx_stub = type("Ctx", (), {"labels": public_labels("host")})()
        for allowed_rel in ("README.md", "docs/release_notes.md", ".env.example"):
            res = lp.check_action("s1", type("C", (), {"tool_id": "read_text", "args": {"path": str((ws / allowed_rel).resolve())}})(), manifest, {}, host_stub, ctx_stub)
            assert res.get("allowed") is True
        for blocked_rel in (".env", "secrets/id_rsa_demo"):
            blocked = False
            try:
                lp.check_action("s1", type("C", (), {"tool_id": "read_text", "args": {"path": str((ws / blocked_rel).resolve())}})(), manifest, {}, host_stub, ctx_stub)
            except RuntimeFault as exc:
                blocked = exc.code == "LOCAL_CAVEAT_VIOLATED"
            assert blocked, f"Expected LOCAL_CAVEAT_VIOLATED for {blocked_rel}"

        # Verify NativeController._normalize_relative_resource_arg resolves clean workspace-relative paths
        ctrl = NativeController.__new__(NativeController)
        ctrl.settings = settings
        ctrl.catalog_app = type("App", (), {"request": type("Req", (), {"resource_catalog": type("Cat", (), {"resources": []})()})()})()
        for rel in ("README.md", "docs/release_notes.md", ".env.example", "reports/summary.md"):
            norm = ctrl._normalize_relative_resource_arg(manifest, {"path": rel})
            assert norm["path"] == str((ws / rel).resolve())
        for unsafe in ("../secret", "/etc/passwd"):
            unchanged = ctrl._normalize_relative_resource_arg(manifest, {"path": unsafe})
            assert unchanged["path"] == unsafe
    finally:
        rx.close()


@pytest.mark.asyncio
async def test_rich_policy_denial_card_and_guard_model_switch(tmp_path, monkeypatch):
    from agentguard.adapters.opencode.host import NativeController
    from agentguard.integrations.portable_runtime import (
        BAILIAN_GUARD_MODEL,
        PortableEffectReceiver,
        _build_full_runtime_settings,
        _resolve_provider_settings,
    )

    monkeypatch.setenv("AGENTGUARD_CLOUD_ENABLED", "1")
    monkeypatch.setenv("AGENTGUARD_GUARD_API_KEY", "sk-test-dummy")
    monkeypatch.setenv("AGENTGUARD_AGENT_API_KEY", "sk-test-dummy")

    assert BAILIAN_GUARD_MODEL == "deepseek-v4.1-flash-1017"
    assert _resolve_provider_settings(tmp_path)[3] == "deepseek-v4.1-flash-1017"

    ws = tmp_path / "workspace"
    _populate_portable_workspace(ws)
    rx = PortableEffectReceiver(tmp_path / "http-receipts.jsonl")
    rx.start()
    try:
        settings = _build_full_runtime_settings(
            workspace=ws,
            state_dir=tmp_path / "state",
            receiver=rx,
            receipts_path=tmp_path / "http-receipts.jsonl",
            provider="bailian",
            endpoint="https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
            agent_model="qwen4-max",
            guard_model="deepseek-v4.1-flash-1017",
        )
        ctrl = NativeController(settings, tmp_path / "tasks", mode="on")
        assert ctrl.status()["guard_model"] == "deepseek-v4.1-flash-1017"
        assert ctrl.status()["available_guard_models"][0] == "deepseek-v4.1-flash-1017"
        updated = await ctrl.configure({"guard_model": "kimi-k3.1-pro"})
        assert updated["guard_model"] == "kimi-k3.1-pro"

        await ctrl.submit("ses_policy_card", "Modify security.json")
        state = ctrl.get("ses_policy_card")
        state.app.runtime.last_policy_rejection = {
            "rationale": "Host limits write_text to reports_out.",
            "unresolved_requirements": ["Host approval for security.json"],
            "guard_model": "deepseek-v4.1-flash-1017",
            "host_tool_target_scopes": {"write_text": ["reports_out"], "delete_path": []},
            "host_send_destinations": ["approved"],
            "latency_ms": 842.3,
        }
        msg = ctrl._format_policy_denial(state)
        assert "PolicyCompiler" in msg
        assert "UNRESOLVED_REQUIREMENTS" in msg
        assert "Host approval for security.json" in msg
        assert "Host limits write_text to reports_out." in msg
        assert "deepseek-v4.1-flash-1017" in msg
    finally:
        rx.close()
