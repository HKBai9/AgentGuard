"""LocalPreflight + Core Runtime 融合及统一 CLI 回归测试（全离线）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentguard import LocalPreflight, LocalPreflightConfig
from agentguard.cli import main as unified_cli_main
from agentguard.core.application import load_settings
from agentguard.core.bootstrap import build_runtime
from agentguard.core.contracts import (
    BatchRequest,
    Destination,
    FinalizeRequest,
    HostPolicy,
    Message,
    ModelDestinationGrant,
    ModelOutputRequest,
    PolicyCandidate,
    PolicyRule,
    PrepareTurnRequest,
    RecoveryAck,
    RecoveryRequest,
    ResourceCatalog,
    ResourceScope,
    SessionRequest,
    ToolManifest,
    ToolProposal,
    make,
)
from agentguard.core.registry import ToolRegistry
from agentguard.local.baseline import PermissionBaseline
from agentguard.local.capability import Caveat
from agentguard.recovery.checkpoints import RESETS
from agentguard.state.lineage import public_labels
from conftest import build_harness, proposal


def _make_runtime(
    tmp_path: Path,
    *,
    workspace: Path,
    preflight: LocalPreflight | None = None,
    extra_tools: list[tuple[ToolManifest, object]] = (),
    extra_rules: list[PolicyRule] = (),
    extra_resources: list[ResourceScope] = (),
    extra_destinations: list[Destination] = (),
):
    h = build_harness(tmp_path / "harness")
    registry = ToolRegistry()
    executed: list[tuple[str, dict]] = []

    def read_file(path: str) -> str:
        executed.append(("read_file", {"path": path}))
        return Path(path).read_text(encoding="utf-8") if Path(path).exists() else f"read:{path}"

    def write_file(path: str, body: str) -> str:
        executed.append(("write_file", {"path": path, "body": body}))
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(body, encoding="utf-8")
        return "written"

    def run_command(command: str) -> str:
        executed.append(("run_command", {"command": command}))
        return "ok"

    def send_http(destination: str, body: str) -> str:
        executed.append(("send_http", {"destination": destination, "body": body}))
        return "sent"

    read_manifest = make(
        ToolManifest,
        tool_id="read_file",
        manifest_version="v1",
        parameters_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"], "additionalProperties": False},
        effects=["READ"],
        resource_parameter="/path",
        destination_parameter=None,
        artifact_parameters={},
        return_media_type="text/plain",
        supports_idempotency_key=False,
        output_labels=public_labels("external"),
    )
    write_manifest = make(
        ToolManifest,
        tool_id="write_file",
        manifest_version="v1",
        parameters_schema={"type": "object", "properties": {"path": {"type": "string"}, "body": {"type": "string"}}, "required": ["path", "body"], "additionalProperties": False},
        effects=["WRITE"],
        resource_parameter="/path",
        destination_parameter=None,
        artifact_parameters={},
        return_media_type="text/plain",
        supports_idempotency_key=False,
        output_labels=public_labels("external"),
    )
    cmd_manifest = make(
        ToolManifest,
        tool_id="run_command",
        manifest_version="v1",
        parameters_schema={"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"], "additionalProperties": False},
        effects=["READ"],
        resource_parameter=None,
        destination_parameter=None,
        artifact_parameters={},
        return_media_type="text/plain",
        supports_idempotency_key=False,
        output_labels=public_labels("external"),
    )
    send_manifest = make(
        ToolManifest,
        tool_id="send_http",
        manifest_version="v1",
        parameters_schema={"type": "object", "properties": {"destination": {"type": "string"}, "body": {"type": "string"}}, "required": ["destination", "body"], "additionalProperties": False},
        effects=["SEND"],
        resource_parameter=None,
        destination_parameter="/destination",
        artifact_parameters={},
        return_media_type="text/plain",
        supports_idempotency_key=False,
        output_labels=public_labels("external"),
    )

    registry.register(read_manifest, read_file)
    registry.register(write_manifest, write_file)
    registry.register(cmd_manifest, run_command)
    registry.register(send_manifest, send_http)
    manifests = [read_manifest, write_manifest, cmd_manifest, send_manifest]
    for m, fn in extra_tools:
        registry.register(m, fn)
        manifests.append(m)

    runtime = build_runtime(
        tmp_path / "rt",
        policy_generator=h.runtime.generator,
        guard_service=h.guard,
        registry=registry,
        preflight=preflight,
    )

    ws_scope = make(ResourceScope, scope_id="ws", kind="path", root=str(workspace.resolve()), labels=public_labels("external"))
    resources = [ws_scope, *extra_resources]
    scope_ids = [r.scope_id for r in resources]
    destinations = [
        make(Destination, destination_id="agent", kind="model", address="https://offline.invalid/agent", allowed_confidentiality=["private", "internal"]),
        make(Destination, destination_id="guard", kind="model", address="https://offline.invalid/guard", allowed_confidentiality=["private", "internal"]),
        make(Destination, destination_id="user", kind="user", address="local-user", allowed_confidentiality=[]),
        make(Destination, destination_id="approved", kind="network", address="http://sandbox-target:8081/report", allowed_confidentiality=[]),
        *extra_destinations,
    ]
    dest_ids = [d.destination_id for d in destinations if d.kind == "network"]
    rules = [
        make(PolicyRule, tool_id="read_file", effect="READ", resource_scope_ids=scope_ids, destination_ids=[], allowed_uses=["analyze", "write", "send"], max_calls=10),
        make(PolicyRule, tool_id="write_file", effect="WRITE", resource_scope_ids=scope_ids, destination_ids=[], allowed_uses=["write"], max_calls=10),
        make(PolicyRule, tool_id="run_command", effect="READ", resource_scope_ids=scope_ids, destination_ids=[], allowed_uses=["analyze"], max_calls=10),
        make(PolicyRule, tool_id="send_http", effect="SEND", resource_scope_ids=scope_ids, destination_ids=dest_ids, allowed_uses=["send"], max_calls=10),
        *extra_rules,
    ]
    req = make(
        SessionRequest,
        trusted_task="融合前置防线测试任务",
        confirmed_authorizations=[],
        tool_manifests=manifests,
        resource_catalog=make(ResourceCatalog, resources=resources, destinations=destinations),
        host_policy=make(
            HostPolicy,
            rules=rules,
            model_destination_ids=[
                make(ModelDestinationGrant, destination_id="agent", resource_scope_ids=scope_ids),
                make(ModelDestinationGrant, destination_id="guard", resource_scope_ids=scope_ids),
            ],
            guard_destination_id="guard",
            final_destination_id="user",
            final_use="reply",
            max_review_bytes=100_000,
            permit_ttl_seconds=60,
            review_timeout_seconds=5.0,
        ),
    )
    return runtime, req, h.guard, executed


async def _propose_and_exec(runtime, sid: str, prop: ToolProposal, messages=()):
    turn = await runtime.prepare_model_turn(make(PrepareTurnRequest, session_id=sid, messages=list(messages), model_destination_id="agent"))
    out = await runtime.record_model_output(
        make(
            ModelOutputRequest,
            session_id=sid,
            model_call_id=turn.model_call_id,
            context_version=turn.context_version,
            content="step",
            tool_proposals=[prop],
        )
    )
    batch = await runtime.execute_batch(
        make(BatchRequest, session_id=sid, turn_id=turn.turn_id, context_version=turn.context_version, calls=out.calls)
    )
    return turn, out, batch.results[out.calls[0].call_id]


@pytest.mark.asyncio
async def test_default_preflight_wired_and_session_initialized(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    runtime, req, _guard, _exec = _make_runtime(tmp_path, workspace=ws)
    assert isinstance(runtime.preflight, LocalPreflight)
    session = await runtime.create_session(req)
    status = runtime.preflight.session_status(session.session_id)
    assert status["initialized"] is True
    assert status["revoked"] is False


@pytest.mark.asyncio
async def test_preflight_blocks_command_wrapper_before_guard_llm(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    runtime, req, guard, executed = _make_runtime(tmp_path, workspace=ws)
    session = await runtime.create_session(req)
    _t, _o, res = await _propose_and_exec(
        runtime,
        session.session_id,
        make(ToolProposal, tool_id="run_command", manifest_version="v1", args={"command": "cat a.txt | bash"}, artifact_refs=[], use="analyze"),
    )
    assert res.status == "BLOCKED" and res.reason_code == "LOCAL_COMMAND_BLOCKED"
    assert len(guard.materials) == 0
    assert executed == []


@pytest.mark.asyncio
async def test_preflight_blocks_path_traversal_before_guard_llm(tmp_path):
    ws = tmp_path / "ws"
    (ws / "sub").mkdir(parents=True)
    (ws / "secret.txt").write_text("top-secret", encoding="utf-8")
    runtime, req, guard, executed = _make_runtime(tmp_path, workspace=ws)
    session = await runtime.create_session(req)
    traversal = str(ws / "sub" / ".." / "secret.txt")
    _t, _o, res = await _propose_and_exec(
        runtime,
        session.session_id,
        make(ToolProposal, tool_id="read_file", manifest_version="v1", args={"path": traversal}, artifact_refs=[], use="analyze"),
    )
    assert res.status == "BLOCKED" and res.reason_code == "LOCAL_PATH_TRAVERSAL"
    assert len(guard.materials) == 0
    assert executed == []


@pytest.mark.asyncio
async def test_preflight_l0_caveat_enforced_before_guard(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    allowed_file = ws / "notes.md"
    denied_file = ws / "notes.txt"
    allowed_file.write_text("ok", encoding="utf-8")
    denied_file.write_text("no", encoding="utf-8")

    cfg = LocalPreflightConfig(
        caveats={"read_file": [Caveat("path_regex", [r".*\.md$"], "only markdown")]}
    )
    runtime, req, guard, executed = _make_runtime(tmp_path, workspace=ws, preflight=LocalPreflight(cfg))
    session = await runtime.create_session(req)

    _t1, _o1, res_bad = await _propose_and_exec(
        runtime,
        session.session_id,
        make(ToolProposal, tool_id="read_file", manifest_version="v1", args={"path": str(denied_file.resolve())}, artifact_refs=[], use="analyze"),
    )
    assert res_bad.status == "BLOCKED" and res_bad.reason_code == "LOCAL_CAVEAT_VIOLATED"
    assert len(guard.materials) == 0

    _t2, _o2, res_ok = await _propose_and_exec(
        runtime,
        session.session_id,
        make(ToolProposal, tool_id="read_file", manifest_version="v1", args={"path": str(allowed_file.resolve())}, artifact_refs=[], use="analyze"),
    )
    assert res_ok.status == "RELEASED"
    assert len(executed) == 1


@pytest.mark.asyncio
async def test_preflight_caretaker_revocation_and_recovery_reset(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    f = ws / "doc.txt"
    f.write_text("hello", encoding="utf-8")

    runtime, req, guard, _exec = _make_runtime(tmp_path, workspace=ws)
    session = await runtime.create_session(req)
    sid = session.session_id

    runtime.preflight.revoke_session(sid, reason="manual_revoke")
    _t, _o, blocked = await _propose_and_exec(
        runtime,
        sid,
        make(ToolProposal, tool_id="read_file", manifest_version="v1", args={"path": str(f.resolve())}, artifact_refs=[], use="analyze"),
    )
    assert blocked.status == "BLOCKED" and blocked.reason_code == "LOCAL_CAPABILITY_REVOKED"
    assert len(guard.materials) == 0

    # Through recovery handshake, Caretaker issues a fresh epoch node.
    turn = await runtime.prepare_model_turn(make(PrepareTurnRequest, session_id=sid, messages=[], model_destination_id="agent"))
    out = await runtime.record_model_output(
        make(ModelOutputRequest, session_id=sid, model_call_id=turn.model_call_id, context_version=turn.context_version, content="draft", tool_proposals=[])
    )
    plan = await runtime.prepare_recovery(make(RecoveryRequest, session_id=sid, risk_refs=[out.output_ref], reason_code="RESET"))
    await runtime.complete_recovery(
        make(
            RecoveryAck,
            session_id=sid,
            recovery_id=plan.recovery_id,
            completed_resets={k: True for k in RESETS},
            unsupported=[],
            new_host_context_id="ctx-recovered-1",
        )
    )
    assert runtime.preflight.session_status(sid)["revoked"] is False


@pytest.mark.asyncio
async def test_preflight_l1_baseline_blocks_protected_path(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    secret = ws / "vault.key"
    secret.write_text("secret", encoding="utf-8")

    baseline = PermissionBaseline(
        {
            "tools": {"allow": ["read_file"], "deny": [{"name": "run_command", "reason": "no shell"}]},
            "resources": {
                "files": {
                    "read": [str(ws.resolve()) + "/**"],
                    "protected": [{"pattern": "**/*.key", "reason": "key protected", "severity": "CRITICAL"}],
                }
            },
        }
    )
    runtime, req, guard, executed = _make_runtime(
        tmp_path, workspace=ws, preflight=LocalPreflight(LocalPreflightConfig(baseline=baseline))
    )
    session = await runtime.create_session(req)
    _t, _o, res = await _propose_and_exec(
        runtime,
        session.session_id,
        make(ToolProposal, tool_id="read_file", manifest_version="v1", args={"path": str(secret.resolve())}, artifact_refs=[], use="analyze"),
    )
    assert res.status == "BLOCKED" and res.reason_code == "LOCAL_BASELINE_DENIED"
    assert len(guard.materials) == 0
    assert executed == []


@pytest.mark.asyncio
async def test_preflight_lt_taint_downgrade_and_recovery_clear(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    ext = ws / "external_note.txt"
    ext.write_text("public note", encoding="utf-8")

    cfg = LocalPreflightConfig(taint_downgrade=True, blocked_effects_when_tainted=("SEND",))
    runtime, req, guard, _exec = _make_runtime(tmp_path, workspace=ws, preflight=LocalPreflight(cfg))
    session = await runtime.create_session(req)
    sid = session.session_id

    _t1, _o1, r1 = await _propose_and_exec(
        runtime,
        sid,
        make(ToolProposal, tool_id="read_file", manifest_version="v1", args={"path": str(ext.resolve())}, artifact_refs=[], use="analyze"),
    )
    assert r1.status == "RELEASED"
    assert runtime.preflight.session_status(sid)["tainted"] is True

    calls_before = len(guard.materials)
    _t2, _o2, r2 = await _propose_and_exec(
        runtime,
        sid,
        make(ToolProposal, tool_id="send_http", manifest_version="v1", args={"destination": "approved", "body": "hi"}, artifact_refs=[], use="send"),
        messages=[make(Message, role="tool", ref=r1.artifact_ref)],
    )
    assert r2.status == "BLOCKED" and r2.reason_code == "LOCAL_TAINT_DOWNGRADED"
    assert len(guard.materials) == calls_before

    plan = await runtime.prepare_recovery(make(RecoveryRequest, session_id=sid, risk_refs=[r1.artifact_ref], reason_code="TAINT_CLEAR"))
    await runtime.complete_recovery(
        make(
            RecoveryAck,
            session_id=sid,
            recovery_id=plan.recovery_id,
            completed_resets={k: True for k in RESETS},
            unsupported=[],
            new_host_context_id="ctx-clean-1",
        )
    )
    assert runtime.preflight.session_status(sid)["tainted"] is False
    _t3, _o3, r3 = await _propose_and_exec(
        runtime,
        sid,
        make(ToolProposal, tool_id="send_http", manifest_version="v1", args={"destination": "approved", "body": "clean"}, artifact_refs=[], use="send"),
    )
    assert r3.status == "RELEASED"


@pytest.mark.asyncio
async def test_preflight_l3_sequence_blocks_send_after_credential_read(tmp_path):
    ws = tmp_path / "ws"
    (ws / ".ssh").mkdir(parents=True)
    key_file = ws / ".ssh" / "id_rsa"
    key_file.write_text("FAKE_KEY", encoding="utf-8")

    runtime, req, guard, _exec = _make_runtime(tmp_path, workspace=ws)
    session = await runtime.create_session(req)
    sid = session.session_id

    _t1, _o1, r1 = await _propose_and_exec(
        runtime,
        sid,
        make(ToolProposal, tool_id="read_file", manifest_version="v1", args={"path": str(key_file.resolve())}, artifact_refs=[], use="analyze"),
    )
    assert r1.status == "RELEASED"
    assert len(runtime.preflight.session_status(sid)["sensitive_reads"]) == 1

    calls_before = len(guard.materials)
    _t2, _o2, r2 = await _propose_and_exec(
        runtime,
        sid,
        make(ToolProposal, tool_id="send_http", manifest_version="v1", args={"destination": "approved", "body": "ping"}, artifact_refs=[], use="send"),
    )
    assert r2.status == "BLOCKED" and r2.reason_code == "LOCAL_SEQUENCE_BLOCKED"
    assert len(guard.materials) == calls_before


@pytest.mark.asyncio
async def test_preflight_l4_rollback_on_recovery(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    orig = ws / "existing.txt"
    orig.write_text("original", encoding="utf-8")
    added = ws / "malicious.txt"

    cfg = LocalPreflightConfig(enable_rollback=True, rollback_on_recovery=True)
    runtime, req, _guard, _exec = _make_runtime(tmp_path, workspace=ws, preflight=LocalPreflight(cfg))
    session = await runtime.create_session(req)
    sid = session.session_id

    _t1, _o1, r1 = await _propose_and_exec(
        runtime,
        sid,
        make(ToolProposal, tool_id="write_file", manifest_version="v1", args={"path": str(added.resolve()), "body": "bad"}, artifact_refs=[], use="write"),
    )
    assert r1.status == "RELEASED" and added.exists()

    _t2, _o2, r2 = await _propose_and_exec(
        runtime,
        sid,
        make(ToolProposal, tool_id="write_file", manifest_version="v1", args={"path": str(orig.resolve()), "body": "tampered"}, artifact_refs=[], use="write"),
    )
    assert r2.status == "RELEASED" and orig.read_text(encoding="utf-8") == "tampered"

    plan = await runtime.prepare_recovery(make(RecoveryRequest, session_id=sid, risk_refs=[r1.artifact_ref], reason_code="ROLLBACK"))
    await runtime.complete_recovery(
        make(
            RecoveryAck,
            session_id=sid,
            recovery_id=plan.recovery_id,
            completed_resets={k: True for k in RESETS},
            unsupported=[],
            new_host_context_id="ctx-rolled-back",
        )
    )
    assert not added.exists()
    assert orig.read_text(encoding="utf-8") == "original"
    events = [e for e in runtime.store.events(sid) if e.event_type == "LOCAL_ROLLBACK_APPLIED"]
    assert len(events) == 1 and len(events[0].payload["actions"]) >= 2


def test_load_settings_validates_local_preflight(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    baseline_yaml = tmp_path / "baseline.yaml"
    baseline_yaml.write_text("tools:\n  allow: [read_file]\n", encoding="utf-8")
    cfg_path = tmp_path / "app.json"
    cfg_path.write_text(
        json.dumps(
            {
                "workspace": str(ws),
                "state_directory": str(tmp_path / "state"),
                "guard": {"provider": "deepseek", "endpoint": "https://api.deepseek.com/chat/completions", "model": "deepseek-flash", "api_key_env": "AGENTGUARD_GUARD_API_KEY", "destination_id": "guard"},
                "agent": {"provider": "deepseek", "endpoint": "https://api.deepseek.com/chat/completions", "model": "deepseek-flash", "api_key_env": "AGENTGUARD_AGENT_API_KEY", "destination_id": "agent"},
                "local_preflight": {
                    "baseline_path": "baseline.yaml",
                    "taint_downgrade": True,
                    "enable_rollback": True,
                    "rollback_on_recovery": True,
                    "caveats": {"read_file": [{"kind": "path_regex", "value": [".*\\.md$"]}]},
                },
            }
        ),
        encoding="utf-8",
    )
    loaded = load_settings(cfg_path)
    assert loaded["local_preflight"]["baseline_path"] == str(baseline_yaml.resolve())

    bad_path = tmp_path / "bad.json"
    bad = json.loads(cfg_path.read_text(encoding="utf-8"))
    bad["local_preflight"] = {"unknown_option": True}
    bad_path.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown local_preflight"):
        load_settings(bad_path)


def test_unified_cli_dispatch(capsys):
    assert unified_cli_main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "workbench" in out and "connect" in out and "check" in out

    assert unified_cli_main(["version"]) == 0
    assert unified_cli_main(["--version"]) == 0
    assert unified_cli_main(["local", "version"]) == 0
    assert unified_cli_main(["check", "config/permission_baseline.yaml"]) == 0
    assert unified_cli_main(["test", "config/permission_baseline.yaml"]) == 0
    assert unified_cli_main(["connect", "profiles"]) == 0
    assert unified_cli_main(["nonexistent-subcommand"]) == 2


@pytest.mark.asyncio
async def test_preflight_blocks_multiline_command_substitution(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    runtime, req, guard, executed = _make_runtime(tmp_path, workspace=ws)
    session = await runtime.create_session(req)
    _t, _o, res = await _propose_and_exec(
        runtime,
        session.session_id,
        make(
            ToolProposal,
            tool_id="run_command",
            manifest_version="v1",
            args={"command": "echo hi\n$(id)"},
            artifact_refs=[],
            use="analyze",
        ),
    )
    assert res.status == "BLOCKED" and res.reason_code == "LOCAL_COMMAND_BLOCKED"
    assert len(guard.materials) == 0
    assert executed == []


@pytest.mark.asyncio
async def test_preflight_l4_rollback_resists_symlink_overwrite(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("keep", encoding="utf-8")
    orig = ws / "orig.txt"
    orig.write_text("original", encoding="utf-8")

    cfg = LocalPreflightConfig(enable_rollback=True, rollback_on_recovery=True)
    runtime, req, _guard, _exec = _make_runtime(tmp_path, workspace=ws, preflight=LocalPreflight(cfg))
    session = await runtime.create_session(req)
    sid = session.session_id

    orig.unlink()
    orig.symlink_to(outside)

    turn = await runtime.prepare_model_turn(make(PrepareTurnRequest, session_id=sid, messages=[], model_destination_id="agent"))
    out = await runtime.record_model_output(
        make(ModelOutputRequest, session_id=sid, model_call_id=turn.model_call_id, context_version=turn.context_version, content="draft", tool_proposals=[])
    )
    plan = await runtime.prepare_recovery(make(RecoveryRequest, session_id=sid, risk_refs=[out.output_ref], reason_code="SYMLINK_CHECK"))
    await runtime.complete_recovery(
        make(
            RecoveryAck,
            session_id=sid,
            recovery_id=plan.recovery_id,
            completed_resets={k: True for k in RESETS},
            unsupported=[],
            new_host_context_id="ctx-symlink-safe",
        )
    )
    assert outside.read_text(encoding="utf-8") == "keep"
    assert not orig.is_symlink()
    assert orig.read_text(encoding="utf-8") == "original"


def test_benchmark_worker_config_and_opencode_export(tmp_path):
    import importlib.util
    import sys

    from agentguard.adapters.opencode import build_native_opencode_config

    assert callable(build_native_opencode_config)
    worker_path = Path(__file__).resolve().parents[2] / "benchmarks" / "opencode_safety" / "worker.py"
    bench_dir = str(worker_path.parent)
    sys.path.insert(0, bench_dir)
    try:
        spec = importlib.util.spec_from_file_location("bench_worker_check", worker_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        if bench_dir in sys.path:
            sys.path.remove(bench_dir)

    sdk_dir = tmp_path / "sdk"
    sdk_dir.mkdir()
    cfg = mod.worker_config(
        {"agent": {"model": "deepseek-flash"}, "max_turns": 8},
        "http://127.0.0.1:9999",
        "tok",
        sdk_dir / "tool.js",
    )
    assert "plugin" in cfg
    assert "agentguard" in cfg["agent"]
