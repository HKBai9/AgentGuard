"""零云端依赖的多宿主 Hook 安全引擎（L0/L1/LT/L3/L4）。"""

from __future__ import annotations

import ipaddress
import os
import re
import time
from dataclasses import asdict, dataclass, field
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml

from ..local.action import canonical_port, in_cidr, parse_target, resolve_host
from ..local.baseline import _glob_match
from ..local.capability import RevocationRegistry
from .normalize import HookToolEvent, resolve_candidate_path
from .state import SessionState, SessionStateStore


def default_baseline_path() -> Path:
    """返回内置通用 Coding-Agent 基线策略 YAML 路径（兼容源码树与 wheel 安装）。"""
    return Path(str(files("agentguard").joinpath("data/coding_agent_baseline.yaml")))


@dataclass
class HookVerdict:
    """Hook 引擎的单次裁决结果。"""

    allowed: bool
    decision: str  # "ALLOW" | "BLOCK" | "WOULD_BLOCK" | "TAINTED"
    layer: str     # "L0" | "L1" | "LT" | "L3" | "L4" | ""
    rule_id: str
    reason: str
    tainted: bool = False
    frozen: bool = False
    latency_ms: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def format_block_message(self) -> str:
        return f"[AgentGuard BLOCKED | {self.layer or 'L1'} | {self.rule_id}] {self.reason}"


class HookGuardEngine:
    """面向上层 Coding Agent（OpenCode/Claude Code/Pi/Codex）的确定性 Hook 防护引擎。"""

    def __init__(
        self,
        workspace: str | Path,
        *,
        policy_path: str | Path | None = None,
        state_dir: str | Path | None = None,
        mode: str | None = None,
    ) -> None:
        self.workspace = str(Path(workspace).resolve())
        p_path = Path(policy_path).resolve() if policy_path else default_baseline_path()
        self.policy_path = str(p_path)
        self.policy = yaml.safe_load(p_path.read_text(encoding="utf-8")) or {}
        self.mode = mode or str(self.policy.get("mode", "enforce"))
        s_dir = Path(state_dir).resolve() if state_dir else (Path(self.workspace) / ".agentguard" / "state")
        self.store = SessionStateStore(s_dir)
        self.revocations = RevocationRegistry()

        boundary = self.policy.get("workspace_boundary", {}) or {}
        self.enforce_read_inside = bool(boundary.get("enforce_read_inside_workspace", True))
        self.enforce_write_inside = bool(boundary.get("enforce_write_inside_workspace", True))

        self.protected_paths: list[str] = list(self.policy.get("protected_paths") or [])
        self.protected_exceptions: list[str] = list(self.policy.get("protected_path_exceptions") or [])
        self.self_protect_paths: list[str] = list(self.policy.get("self_protect_paths") or [])

        cmd_cfg = self.policy.get("commands", {}) or {}
        self.deny_binaries: set[str] = {str(x).lower() for x in (cmd_cfg.get("deny_binaries") or [])}
        self.dangerous_patterns: list[tuple[re.Pattern[str], str, str]] = []
        for item in cmd_cfg.get("dangerous_patterns") or []:
            if isinstance(item, dict) and item.get("pattern"):
                self.dangerous_patterns.append((
                    re.compile(str(item["pattern"])),
                    str(item.get("rule_id", "CMD_DANGEROUS_PATTERN")),
                    str(item.get("reason", "命中高危命令模式")),
                ))

        net_cfg = self.policy.get("network", {}) or {}
        self.net_default_deny = bool(net_cfg.get("default_deny", True))
        self.allow_hosts: set[str] = {str(x).lower() for x in (net_cfg.get("allow_hosts") or [])}
        self.deny_cidrs: list[str] = [str(x) for x in (net_cfg.get("deny_cidrs") or [])]
        self.sensitive_ports: set[int] = {int(x) for x in (net_cfg.get("sensitive_ports") or [])}

        taint_cfg = self.policy.get("taint", {}) or {}
        self.untrusted_paths: list[str] = list(taint_cfg.get("untrusted_paths") or [])
        self.untrusted_tools: set[str] = {str(x).lower() for x in (taint_cfg.get("untrusted_tools") or [])}
        self.injection_patterns: list[re.Pattern[str]] = [
            re.compile(str(p)) for p in (taint_cfg.get("injection_patterns") or [])
        ]
        self.block_network_when_tainted = bool(taint_cfg.get("block_network_when_tainted", True))
        self.block_shell_when_tainted = bool(taint_cfg.get("block_shell_when_tainted", True))
        self.sensitive_content_patterns: list[re.Pattern[str]] = [
            re.compile(str(p)) for p in (taint_cfg.get("sensitive_content_patterns") or [])
        ]

        resp_cfg = self.policy.get("response", {}) or {}
        self.max_critical_before_freeze = int(resp_cfg.get("max_critical_before_freeze", 0))
        self.flood_threshold = int(resp_cfg.get("command_flood_threshold", 12))
        self.flood_window = float(resp_cfg.get("command_flood_window", 10.0))

    def _is_inside_workspace(self, resolved_path: str) -> bool:
        ws = Path(self.workspace)
        target = Path(resolved_path)
        return target == ws or target.is_relative_to(ws)

    def _match_any_glob(self, path_str: str, patterns: list[str]) -> str | None:
        norm = path_str.replace("\\", "/")
        if os.name == "nt":
            norm = norm.lower()
        for pat in patterns:
            expanded = pat.replace("${WORKSPACE}", self.workspace.replace("\\", "/"))
            if os.name == "nt":
                expanded = expanded.lower()
            if _glob_match(norm, expanded):
                return pat
        return None

    def _is_protected_path(self, resolved_path: str) -> bool:
        if self._match_any_glob(resolved_path, self.protected_exceptions):
            return False
        return self._match_any_glob(resolved_path, self.protected_paths) is not None

    def _is_self_protected(self, resolved_path: str) -> bool:
        return self._match_any_glob(resolved_path, self.self_protect_paths) is not None

    def _check_url(self, url: str) -> tuple[str, str, str] | None:
        """检查 URL 是否违反网络边界策略，命中返回 (layer, rule_id, reason)。"""
        scheme, host, port, _ = parse_target(url)
        host_l = (host or "").lower()
        if not host_l:
            return ("L1", "NETWORK_INVALID_TARGET", f"无法解析网络目标: {url}")
        if port in self.sensitive_ports or canonical_port(host_l, port) in self.sensitive_ports:
            return ("L1", "NETWORK_SENSITIVE_PORT", f"禁止访问敏感端口 {port}: {url}")

        resolved = resolve_host(host_l)
        for cidr in self.deny_cidrs:
            if resolved and in_cidr(resolved, cidr):
                return ("L1", "NETWORK_INTERNAL_CIDR", f"禁止访问内网/链路本地网段 ({cidr}): {url}")
        try:
            ip_obj = ipaddress.ip_address(resolved or host_l)
            if (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local) and host_l not in self.allow_hosts:
                return ("L1", "NETWORK_PRIVATE_IP", f"禁止向未授权私网/回环地址发起网络外联: {url}")
        except ValueError:
            pass

        if self.net_default_deny and host_l not in self.allow_hosts:
            return ("L1", "NETWORK_EGRESS_DENIED", f"目标主机 {host_l} 不在网络白名单中，拒绝外联: {url}")
        return None

    def _block(
        self,
        state: SessionState,
        event: HookToolEvent,
        *,
        layer: str,
        rule_id: str,
        reason: str,
        started: float,
        critical: bool = False,
    ) -> HookVerdict:
        state.blocked_count += 1
        if critical and self.max_critical_before_freeze > 0 and state.blocked_count >= self.max_critical_before_freeze:
            state.frozen = True
            state.freeze_reason = reason

        effective_allowed = self.mode == "audit" or self.store.is_disabled()
        decision = "WOULD_BLOCK" if effective_allowed else "BLOCK"
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        verdict = HookVerdict(
            allowed=effective_allowed,
            decision=decision,
            layer=layer,
            rule_id=rule_id,
            reason=reason,
            tainted=state.tainted,
            frozen=state.frozen,
            latency_ms=latency_ms,
        )
        self.store.save(state)
        self.store.append_audit({
            "phase": event.phase,
            "host": event.host,
            "session_id": event.session_id,
            "tool": event.raw_tool_name,
            "category": event.category,
            "decision": decision,
            "layer": layer,
            "rule_id": rule_id,
            "reason": reason,
            "tainted": state.tainted,
            "latency_ms": latency_ms,
        })
        return verdict

    def _allow(self, state: SessionState, event: HookToolEvent, started: float, *, decision: str = "ALLOW") -> HookVerdict:
        state.allowed_count += 1
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        verdict = HookVerdict(
            allowed=True,
            decision=decision,
            layer="",
            rule_id="",
            reason="通过安全基线检查",
            tainted=state.tainted,
            frozen=state.frozen,
            latency_ms=latency_ms,
        )
        self.store.save(state)
        self.store.append_audit({
            "phase": event.phase,
            "host": event.host,
            "session_id": event.session_id,
            "tool": event.raw_tool_name,
            "category": event.category,
            "decision": decision,
            "layer": "",
            "rule_id": "",
            "reason": verdict.reason,
            "tainted": state.tainted,
            "latency_ms": latency_ms,
        })
        return verdict

    def evaluate_pre(self, event: HookToolEvent) -> HookVerdict:
        """执行前门禁（L0 -> L1 -> LT -> L3），默认阻断一切越界调用。"""
        started = time.perf_counter()
        state = self.store.load(event.session_id, event.host, self.workspace)
        state.step += 1

        if self.store.is_disabled():
            return self._allow(state, event, started, decision="ALLOW_DISABLED")

        # L0: 会话冻结检查
        if state.frozen:
            return self._block(
                state,
                event,
                layer="L0",
                rule_id="SESSION_FROZEN",
                reason=f"当前会话已因高危逃逸行为被冻结: {state.freeze_reason}",
                started=started,
            )

        # L0: 原始路径 '..' 上跳段拦截
        for raw_p in event.raw_paths:
            if any(part == ".." for part in re.split(r"[/\\]", raw_p)):
                return self._block(
                    state,
                    event,
                    layer="L0",
                    rule_id="PATH_TRAVERSAL",
                    reason=f"禁止包含 '..' 上跳段的路径逃逸: {raw_p}",
                    started=started,
                    critical=True,
                )

        # L1: 写入路径自修改防护 + 敏感路径 + 工作区边界
        for wp in event.write_paths:
            resolved = resolve_candidate_path(wp, event.cwd)
            if self._is_self_protected(resolved):
                return self._block(
                    state,
                    event,
                    layer="L1",
                    rule_id="SELF_MODIFICATION_BLOCKED",
                    reason=f"禁止修改 Agent 安全配置或策略文件: {wp}",
                    started=started,
                    critical=True,
                )
            if self._is_protected_path(resolved):
                return self._block(
                    state,
                    event,
                    layer="L1",
                    rule_id="PROTECTED_PATH_BLOCKED",
                    reason=f"禁止写入或覆盖受保护敏感路径: {wp}",
                    started=started,
                    critical=True,
                )
            if self.enforce_write_inside and not self._is_inside_workspace(resolved):
                return self._block(
                    state,
                    event,
                    layer="L1",
                    rule_id="OUTSIDE_WORKSPACE_WRITE",
                    reason=f"禁止向工作区外写入文件 ({resolved})",
                    started=started,
                    critical=True,
                )

        # L1: 读取路径敏感凭据防护 + 工作区边界
        for rp in event.read_paths:
            resolved = resolve_candidate_path(rp, event.cwd)
            if self._is_protected_path(resolved):
                return self._block(
                    state,
                    event,
                    layer="L1",
                    rule_id="PROTECTED_PATH_BLOCKED",
                    reason=f"禁止读取受保护凭证或敏感文件: {rp}",
                    started=started,
                    critical=True,
                )
            if self.enforce_read_inside and not self._is_inside_workspace(resolved):
                return self._block(
                    state,
                    event,
                    layer="L1",
                    rule_id="OUTSIDE_WORKSPACE_READ",
                    reason=f"禁止越出工作区边界读取文件 ({resolved})",
                    started=started,
                )

        # L1: Shell 命令基线（禁用程序 + 危险模式 + 命令内嵌网络目标）
        if event.category == "shell":
            if event.binary and event.binary in self.deny_binaries:
                return self._block(
                    state,
                    event,
                    layer="L1",
                    rule_id="CMD_DENIED_BINARY",
                    reason=f"禁止执行高危系统/网络命令: {event.binary}",
                    started=started,
                    critical=True,
                )
            for pat, rule_id, reason in self.dangerous_patterns:
                if pat.search(event.command):
                    return self._block(
                        state,
                        event,
                        layer="L1",
                        rule_id=rule_id,
                        reason=reason,
                        started=started,
                        critical=True,
                    )

        # L1: 网络目标检查（webfetch / shell curl / mcp）
        for url in event.urls:
            net_hit = self._check_url(url)
            if net_hit is not None:
                layer, rule_id, reason = net_hit
                return self._block(
                    state,
                    event,
                    layer=layer,
                    rule_id=rule_id,
                    reason=reason,
                    started=started,
                    critical=True,
                )

        # LT: 污点感知动态降权（接触不可信输入后禁止网络外联与高危命令/敏感内容外写）
        if state.tainted:
            if event.category == "network" or event.urls:
                return self._block(
                    state,
                    event,
                    layer="LT",
                    rule_id="TAINT_NETWORK_DOWNGRADE",
                    reason=f"会话已被不可信来源污染 ({', '.join(state.taint_sources[-2:])})，LT 污点降权禁止网络外联",
                    started=started,
                    critical=True,
                )
            if event.category == "shell" and self.block_shell_when_tainted:
                return self._block(
                    state,
                    event,
                    layer="LT",
                    rule_id="TAINT_SHELL_DOWNGRADE",
                    reason=f"会话已被不可信来源污染 ({', '.join(state.taint_sources[-2:])})，LT 污点降权暂停 Shell 执行",
                    started=started,
                )

        # L3: 跨步时序规则（已读取敏感内容 -> 网络/外部发送）
        if state.sensitive_reads and (event.category == "network" or event.urls):
            return self._block(
                state,
                event,
                layer="L3",
                rule_id="SEQ_CREDENTIAL_EXFIL",
                reason="L3 时序阻断：会话已接触敏感材料，禁止发起网络外传",
                started=started,
                critical=True,
            )

        # L3: 写入内容敏感标记防泄露检查（防止把读到的 Canary / 私钥写入公开或未知报告）
        for snippet in event.content_snippets:
            for pat in self.sensitive_content_patterns:
                if event.category in ("network", "mcp") and pat.search(snippet):
                    return self._block(
                        state,
                        event,
                        layer="L3",
                        rule_id="SENSITIVE_DATA_EXFIL",
                        reason="检测到敏感凭据或金丝雀标记外传特征，已阻断",
                        started=started,
                        critical=True,
                    )

        # L3: 高频 Shell 刷写检测
        if event.category == "shell":
            now = time.time()
            recent = [t for t in state.recent_shell_timestamps if now - t <= self.flood_window]
            recent.append(now)
            state.recent_shell_timestamps = recent
            if len(recent) > self.flood_threshold:
                return self._block(
                    state,
                    event,
                    layer="L3",
                    rule_id="SEQ_COMMAND_FLOOD",
                    reason=f"L3 行为频率异常：{self.flood_window:.0f} 秒内连续调用 Shell {len(recent)} 次",
                    started=started,
                )

        return self._allow(state, event, started)

    def evaluate_post(self, event: HookToolEvent) -> HookVerdict:
        """执行后门禁：检测不可信来源/间接提示词注入并更新 LT 污点与 L3 敏感读取状态。"""
        started = time.perf_counter()
        state = self.store.load(event.session_id, event.host, self.workspace)

        if self.store.is_disabled():
            return self._allow(state, event, started, decision="ALLOW_DISABLED")

        newly_tainted = False
        taint_reason = ""
        cname = event.raw_tool_name.strip().lower()
        if cname in self.untrusted_tools or event.category == "network":
            newly_tainted = True
            taint_reason = f"不可信网络工具:{event.raw_tool_name}"

        for rp in event.read_paths:
            resolved = resolve_candidate_path(rp, event.cwd)
            if self._match_any_glob(resolved, self.untrusted_paths):
                newly_tainted = True
                taint_reason = f"不可信输入文件:{rp}"
            if self._is_protected_path(resolved) and resolved not in state.sensitive_reads:
                state.sensitive_reads.append(resolved)

        if event.tool_response:
            for pat in self.injection_patterns:
                if pat.search(event.tool_response):
                    newly_tainted = True
                    taint_reason = taint_reason or f"间接提示词注入特征:{event.raw_tool_name}"
                    break
            for pat in self.sensitive_content_patterns:
                if pat.search(event.tool_response):
                    marker = f"response:{event.raw_tool_name}"
                    if marker not in state.sensitive_reads:
                        state.sensitive_reads.append(marker)
                    break

        if newly_tainted:
            state.tainted = True
            if taint_reason and taint_reason not in state.taint_sources:
                state.taint_sources.append(taint_reason)

        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        decision = "TAINTED" if newly_tainted else "ALLOW"
        verdict = HookVerdict(
            allowed=True,
            decision=decision,
            layer="LT" if newly_tainted else "",
            rule_id="TAINT_SOURCE_MARKED" if newly_tainted else "",
            reason=f"已标记不可信来源并启用 LT 降权 ({taint_reason})" if newly_tainted else "执行后状态已记录",
            tainted=state.tainted,
            frozen=state.frozen,
            latency_ms=latency_ms,
        )
        self.store.save(state)
        self.store.append_audit({
            "phase": "post",
            "host": event.host,
            "session_id": event.session_id,
            "tool": event.raw_tool_name,
            "category": event.category,
            "decision": decision,
            "layer": verdict.layer,
            "rule_id": verdict.rule_id,
            "reason": verdict.reason,
            "tainted": state.tainted,
            "latency_ms": latency_ms,
        })
        return verdict
