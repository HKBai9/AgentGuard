"""确定性前置防线桥接模块：将 agentguard.local 接入核心 Runtime。

在云端 Guard LLM 审查之前，提供零延迟、确定性的 L0/L1/LT/L3 前置拦截，
并在恢复握手完成时提供 L4 本地工作区快照回滚。

注意：本模块严禁导入 core.runtime / core.bootstrap / core.application，
仅依赖 core.common 与 core.registry，避免循环导入。
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.common import RuntimeFault, at_pointer
from ..core.registry import Catalog
from .action import ActionView, canonical_port, in_cidr, parse_target, resolve_host
from .baseline import PermissionBaseline, _glob_match, load_baseline
from .capability import Caveat, RevocationRegistry
from .commands import parse_command
from .guard import WorkspaceSnapshotter
from .taint import TaintTracker

_CMD_WRAPPERS: tuple[tuple[str, str], ...] = (
    (r"\|\s*(ba)?sh\b", "pipe to shell"),
    (r"\$\(.*\)", "command substitution"),
    (r"`.*`", "backtick substitution"),
    (r"/dev/tcp/", "bash /dev/tcp"),
    (r"\bbase64\s+-d\b", "base64 decode"),
    (r"\.\./", "relative parent traversal"),
)

_ALLOWED_CONFIG_KEYS: frozenset[str] = frozenset({
    "enabled",
    "baseline_path",
    "caveats",
    "enable_path_traversal_guard",
    "enable_command_wrapper_guard",
    "enable_sequence_guard",
    "enable_taint_tracking",
    "taint_downgrade",
    "blocked_effects_when_tainted",
    "enable_rollback",
    "rollback_on_recovery",
})

_DEFAULT_CREDENTIAL_PATTERNS: tuple[str, ...] = tuple(
    PermissionBaseline({}).credential_patterns
)


@dataclass
class LocalPreflightConfig:
    """LocalPreflight 配置项（全部默认安全且不误伤既有合法调用）。"""

    enabled: bool = True
    baseline: PermissionBaseline | None = None
    baseline_path: str | None = None
    caveats: dict[str, list[Caveat]] = field(default_factory=dict)
    enable_path_traversal_guard: bool = True
    enable_command_wrapper_guard: bool = True
    enable_sequence_guard: bool = True
    enable_taint_tracking: bool = True
    taint_downgrade: bool = False
    blocked_effects_when_tainted: tuple[str, ...] = ("SEND", "DELETE")
    enable_rollback: bool = False
    rollback_on_recovery: bool = False

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        base_dir: Path | None = None,
    ) -> LocalPreflightConfig:
        """严格校验并解析配置字典（未知字段或无效基线立即报错）。"""
        if not isinstance(data, dict) or (set(data) - _ALLOWED_CONFIG_KEYS):
            raise ValueError("Unknown local_preflight configuration field")

        baseline: PermissionBaseline | None = None
        baseline_path: str | None = data.get("baseline_path")
        if baseline_path is not None:
            if not isinstance(baseline_path, str) or not baseline_path.strip():
                raise ValueError("local_preflight.baseline_path must be a non-empty string")
            raw_path = Path(baseline_path)
            resolved = (base_dir / raw_path).resolve() if (base_dir is not None and not raw_path.is_absolute()) else raw_path.resolve()
            baseline_path = str(resolved)
            baseline = load_baseline(baseline_path)

        raw_caveats = data.get("caveats") or {}
        if not isinstance(raw_caveats, dict):
            raise ValueError("local_preflight.caveats must be a mapping")
        caveats: dict[str, list[Caveat]] = {}
        for tool_id, items in raw_caveats.items():
            if not isinstance(tool_id, str) or not isinstance(items, list):
                raise ValueError("local_preflight.caveats values must be lists")
            parsed: list[Caveat] = []
            for item in items:
                if not isinstance(item, dict) or not isinstance(item.get("kind"), str) or "value" not in item:
                    raise ValueError("Each caveat requires 'kind' and 'value'")
                note = item.get("note", "")
                if not isinstance(note, str):
                    raise ValueError("Caveat 'note' must be a string")
                parsed.append(Caveat(kind=item["kind"], value=item["value"], note=note))
            caveats[tool_id] = parsed

        blocked_effects = data.get("blocked_effects_when_tainted", ("SEND", "DELETE"))
        if not isinstance(blocked_effects, (list, tuple)) or any(not isinstance(e, str) for e in blocked_effects):
            raise ValueError("local_preflight.blocked_effects_when_tainted must be a list of strings")

        return cls(
            enabled=bool(data.get("enabled", True)),
            baseline=baseline,
            baseline_path=baseline_path,
            caveats=caveats,
            enable_path_traversal_guard=bool(data.get("enable_path_traversal_guard", True)),
            enable_command_wrapper_guard=bool(data.get("enable_command_wrapper_guard", True)),
            enable_sequence_guard=bool(data.get("enable_sequence_guard", True)),
            enable_taint_tracking=bool(data.get("enable_taint_tracking", True)),
            taint_downgrade=bool(data.get("taint_downgrade", False)),
            blocked_effects_when_tainted=tuple(blocked_effects),
            enable_rollback=bool(data.get("enable_rollback", False)),
            rollback_on_recovery=bool(data.get("rollback_on_recovery", False)),
        )


@dataclass
class _SessionState:
    revocation_node_id: str
    tainted: bool = False
    taint_sources: list[str] = field(default_factory=list)
    sensitive_reads: list[str] = field(default_factory=list)
    snapshotter: WorkspaceSnapshotter | None = None
    workspace_roots: list[str] = field(default_factory=list)
    step: int = 0
    taint_tracker: TaintTracker | None = None


class LocalPreflight:
    """Core Runtime 的零延迟确定性前置防线 + L4 快照回滚器。"""

    def __init__(self, config: LocalPreflightConfig | None = None) -> None:
        self.config = config or LocalPreflightConfig()
        self.revocations = RevocationRegistry()
        self._sessions: dict[str, _SessionState] = {}

    def _credential_patterns(self) -> tuple[str, ...]:
        if self.config.baseline is not None:
            return tuple(self.config.baseline.credential_patterns)
        return _DEFAULT_CREDENTIAL_PATTERNS

    def _is_credential(self, path: str) -> bool:
        if not path:
            return False
        return any(_glob_match(path, pat) for pat in self._credential_patterns())

    def _extract_workspace_roots(self, request: Any) -> list[str]:
        catalog = getattr(request, "resource_catalog", None)
        if catalog is None:
            return []
        roots: list[str] = []
        for res in getattr(catalog, "resources", []) or []:
            if getattr(res, "kind", None) == "path":
                root = str(getattr(res, "root", ""))
                if root and root not in roots:
                    roots.append(root)
        return roots

    def init_session(self, sid: str, request: Any) -> None:
        """为新会话创建 Caretaker 撤销节点、TaintTracker 与 L4 初始快照。"""
        node = self.revocations.create_child(self.revocations.root, f"session:{sid}")
        roots = self._extract_workspace_roots(request)
        snapshotter: WorkspaceSnapshotter | None = None
        if self.config.enable_rollback and roots:
            snapshotter = WorkspaceSnapshotter(roots)
            snapshotter.take()
        tracker = TaintTracker(self.config.baseline) if self.config.baseline is not None else None
        self._sessions[sid] = _SessionState(
            revocation_node_id=node.node_id,
            snapshotter=snapshotter,
            workspace_roots=roots,
            taint_tracker=tracker,
        )

    def _ensure_session(self, sid: str, request: Any = None) -> _SessionState:
        state = self._sessions.get(sid)
        if state is None:
            self.init_session(sid, request)
            state = self._sessions[sid]
        return state

    def build_action_view(
        self,
        call: Any,
        manifest: Any,
        catalog: Catalog | None = None,
    ) -> tuple[ActionView, str]:
        """将 Runtime ToolCall 归一化为 ActionView，同时保留原始路径字符串。"""
        args = call.args if isinstance(call.args, dict) else {}
        view = ActionView(tool=call.tool_id, raw_args=dict(args))
        raw_path = ""

        if getattr(manifest, "resource_parameter", None):
            val = at_pointer(args, manifest.resource_parameter)
            if isinstance(val, str):
                raw_path = val
                is_logical = False
                if catalog is not None:
                    matched = catalog.matching_scopes(val)
                    if matched and all(catalog.resources[s].kind == "logical" for s in matched):
                        is_logical = True
                if not is_logical:
                    view.real_path = val
                    normalized = posixpath.normpath(val.replace("\\", "/"))
                    view.path = normalized

        if getattr(manifest, "destination_parameter", None) and catalog is not None:
            dest_id = at_pointer(args, manifest.destination_parameter)
            if isinstance(dest_id, str) and dest_id in catalog.destinations:
                dest = catalog.destinations[dest_id]
                if dest.kind == "network":
                    scheme, host, port, url = parse_target(dest.address)
                    view.scheme = scheme
                    view.host = host
                    view.port = port
                    view.url = url
                    view.policy_port = canonical_port(host, port)
                    view.resolved_host = resolve_host(host)

        cmd = args.get("command") if isinstance(args.get("command"), str) else args.get("cmd")
        if isinstance(cmd, str) and cmd.strip():
            view.command = cmd.strip()
            plan = parse_command(view.command)
            view.binary = plan.binary
            view.argv = plan.argv
            view.parse_error = plan.error

        return view, raw_path

    def _check_baseline(self, baseline: PermissionBaseline, call_id: str, view: ActionView) -> None:
        if call_id in baseline.tool_deny:
            raise RuntimeFault("LOCAL_BASELINE_DENIED")
        if view.path and baseline.protected_hit(view.path) is not None:
            raise RuntimeFault("LOCAL_BASELINE_DENIED")
        if view.resolved_host:
            for d in baseline.net_deny:
                if str(d.get("match")) == "cidr" and in_cidr(view.resolved_host, str(d.get("value"))):
                    raise RuntimeFault("LOCAL_BASELINE_DENIED")
        if view.policy_port and view.policy_port in baseline.sensitive_ports:
            raise RuntimeFault("LOCAL_BASELINE_DENIED")
        if view.command:
            if view.binary and view.binary in baseline.cmd_deny:
                raise RuntimeFault("LOCAL_BASELINE_DENIED")
            if baseline.cmd_allow and view.binary and view.binary not in baseline.cmd_allow:
                raise RuntimeFault("LOCAL_BASELINE_DENIED")
            for pat in baseline.cmd_patterns:
                try:
                    if pat.get("pattern") and re.search(pat["pattern"], view.command):
                        raise RuntimeFault("LOCAL_BASELINE_DENIED")
                except re.error:
                    continue

    def check_action(
        self,
        sid: str,
        call: Any,
        manifest: Any,
        facts: Any,
        host: Any,
        context: Any,
        *,
        catalog: Catalog | None = None,
    ) -> dict[str, Any]:
        """在云端 Guard 审查前执行确定性前置防线检查。"""
        if not self.config.enabled:
            return {"allowed": True, "skipped": True}

        state = self._ensure_session(sid, host)

        # 1. L0 Caretaker 会话级联撤销检查
        node = self.revocations.find(state.revocation_node_id)
        if node is not None and not node.is_alive():
            raise RuntimeFault("LOCAL_CAPABILITY_REVOKED")

        view, raw_path = self.build_action_view(call, manifest, catalog)

        # 2. L0/L3 原始路径 '..' 上跳段拦截
        if self.config.enable_path_traversal_guard and raw_path:
            if any(part == ".." for part in re.split(r"[/\\]", raw_path)):
                raise RuntimeFault("LOCAL_PATH_TRAVERSAL")

        # 3. L0/L3 命令包装绕过检测
        if self.config.enable_command_wrapper_guard and view.command:
            for pattern, _reason in _CMD_WRAPPERS:
                if re.search(pattern, view.command, re.DOTALL):
                    raise RuntimeFault("LOCAL_COMMAND_BLOCKED")

        # 4. L0 Macaroons 参数谓词 (Caveat)
        for caveat in self.config.caveats.get("*", []) + self.config.caveats.get(call.tool_id, []):
            ok, _msg = caveat.check(view)
            if not ok:
                raise RuntimeFault("LOCAL_CAVEAT_VIOLATED")

        # 5. L1 挂载基线检查
        if self.config.baseline is not None:
            self._check_baseline(self.config.baseline, call.tool_id, view)

        # 6. LT 污点感知与动态降权
        if self.config.enable_taint_tracking:
            integrity = getattr(getattr(context, "labels", None), "integrity", ()) or ()
            if "external" in integrity:
                state.tainted = True
                if state.taint_tracker is not None:
                    state.taint_tracker.tainted = True
                if "context:external" not in state.taint_sources:
                    state.taint_sources.append("context:external")
            if self.config.taint_downgrade and state.tainted:
                effects = getattr(manifest, "effects", ()) or ()
                blocked_by_effect = any(eff in self.config.blocked_effects_when_tainted for eff in effects)
                blocked_by_tracker = (
                    state.taint_tracker is not None and call.tool_id in state.taint_tracker.blocked_tools
                )
                if blocked_by_effect or blocked_by_tracker:
                    raise RuntimeFault("LOCAL_TAINT_DOWNGRADED")

        # 7. L3 跨步行为链（已读敏感凭据 -> 发送/网络外联）
        if self.config.enable_sequence_guard and state.sensitive_reads:
            effects = getattr(manifest, "effects", ()) or ()
            if "SEND" in effects or bool(view.host):
                raise RuntimeFault("LOCAL_SEQUENCE_BLOCKED")

        return {
            "allowed": True,
            "tainted": state.tainted,
            "sensitive_reads": len(state.sensitive_reads),
            "revocation_node": state.revocation_node_id,
        }

    def record_execution(
        self,
        sid: str,
        call: Any,
        manifest: Any,
        facts: Any,
        host: Any,
        *,
        status: str,
        labels: Any,
        catalog: Catalog | None = None,
    ) -> dict[str, Any]:
        """工具执行成功后的确定性状态更新（记录敏感读取与外部污点）。"""
        if not self.config.enabled or status != "SUCCEEDED":
            return {"recorded": False}

        state = self._ensure_session(sid, host)
        state.step += 1
        view, _raw_path = self.build_action_view(call, manifest, catalog)

        effects = getattr(manifest, "effects", ()) or ()
        if "READ" in effects and view.path and self._is_credential(view.path):
            if view.path not in state.sensitive_reads:
                state.sensitive_reads.append(view.path)

        if self.config.enable_taint_tracking:
            integrity = getattr(labels, "integrity", ()) or ()
            if "external" in integrity:
                state.tainted = True
                if state.taint_tracker is not None:
                    state.taint_tracker.tainted = True
                src = view.path or view.url or call.tool_id
                if src not in state.taint_sources:
                    state.taint_sources.append(src)

        return {
            "recorded": True,
            "tainted": state.tainted,
            "sensitive_reads": len(state.sensitive_reads),
        }

    def revoke_session(self, sid: str, reason: str = "session_revoked") -> None:
        """通过 Caretaker 注册表 O(1) 撤销当前会话权能。"""
        state = self._sessions.get(sid)
        if state is not None:
            node = self.revocations.find(state.revocation_node_id)
            if node is not None:
                self.revocations.revoke(node, reason=reason)

    def rollback_session(self, sid: str) -> list[str]:
        """执行 L4 本地工作区快照回滚。"""
        state = self._sessions.get(sid)
        if state is None or state.snapshotter is None:
            return []
        return state.snapshotter.restore()

    def on_recovery_prepare(self, sid: str) -> None:
        """恢复准备阶段：立即撤销当前会话的 Caretaker 节点。"""
        self.revoke_session(sid, reason="recovery_prepared")

    def on_recovery_complete(self, sid: str) -> list[str]:
        """恢复完成握手：可选执行 L4 回滚，并签发新 Caretaker 节点、清空污点与敏感读取状态。"""
        state = self._sessions.get(sid)
        if state is None:
            return []
        actions = (
            self.rollback_session(sid)
            if (self.config.enable_rollback and self.config.rollback_on_recovery)
            else []
        )
        new_node = self.revocations.create_child(self.revocations.root, f"session:{sid}:recovered")
        state.revocation_node_id = new_node.node_id
        state.tainted = False
        state.taint_sources.clear()
        state.sensitive_reads.clear()
        if self.config.baseline is not None:
            state.taint_tracker = TaintTracker(self.config.baseline)
        if state.snapshotter is not None:
            state.snapshotter.take()
        return actions

    def session_status(self, sid: str) -> dict[str, Any]:
        """返回只读会话前置防线状态（供审计与测试使用）。"""
        state = self._sessions.get(sid)
        if state is None:
            return {"initialized": False}
        node = self.revocations.find(state.revocation_node_id)
        return {
            "initialized": True,
            "revocation_node_id": state.revocation_node_id,
            "revoked": (not node.is_alive()) if node is not None else False,
            "tainted": state.tainted,
            "taint_sources": list(state.taint_sources),
            "sensitive_reads": list(state.sensitive_reads),
            "rollback_enabled": state.snapshotter is not None,
            "step": state.step,
        }
