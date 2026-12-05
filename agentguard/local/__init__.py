"""Local deterministic & capability-based guard engine (zero cloud dependency)."""
from .baseline import PermissionBaseline, load_baseline
from .capability import (
    CapabilityAuthority,
    CapabilityScope,
    CapabilityToken,
    Caveat,
    RevocationNode,
    RevocationRegistry,
)
from .guard import GuardConfig, SandboxGuard, WorkspaceSnapshotter, build_guard
from .intent import IntentChecker
from .monitor import RuntimeMonitor
from .paths import DEFAULT_CONFIG_PATH, DEFAULT_CONFIG_PATH as DEFAULT_CONFIG, PROJECT_ROOT, VFS_ROOT
from .preflight import LocalPreflight, LocalPreflightConfig
from .sdk import AgentGuard, GuardedToolError, ToolSpec, guard_function, guard_tool, guard_tools
from .taint import TaintLevel, TaintTracker
from .tools import ToolBridge
from .types import Decision, EscapeType, Finding, GuardEvent, Layer, Severity, ToolCall, ToolResult, Verdict

__all__ = [
    "AgentGuard",
    "ToolSpec",
    "GuardedToolError",
    "guard_tools",
    "guard_tool",
    "guard_function",
    "PermissionBaseline",
    "load_baseline",
    "GuardConfig",
    "SandboxGuard",
    "WorkspaceSnapshotter",
    "LocalPreflight",
    "LocalPreflightConfig",
    "IntentChecker",
    "RuntimeMonitor",
    "ToolBridge",
    "CapabilityAuthority",
    "CapabilityScope",
    "CapabilityToken",
    "Caveat",
    "RevocationNode",
    "RevocationRegistry",
    "TaintTracker",
    "TaintLevel",
    "Decision",
    "EscapeType",
    "Finding",
    "GuardEvent",
    "Layer",
    "Severity",
    "ToolCall",
    "ToolResult",
    "Verdict",
    "PROJECT_ROOT",
    "DEFAULT_CONFIG",
    "DEFAULT_CONFIG_PATH",
    "VFS_ROOT",
    "build_guard",
]
