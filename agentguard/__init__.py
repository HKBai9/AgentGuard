"""AgentGuard —— 面向多宿主 AI Agent 的通用运行时安全中间件与权能防护体系。

整体架构（统一双模式，按接入深度按需组合）：
1. **核心安全运行时**（``core`` / ``policy`` / ``review`` / ``execution`` / ``state`` / ``recovery``）：
   - 宿主权限上限与策略相交（``policy``）
   - 无工具权限的隔离审查模型与上下文裁剪（``review``）
   - 原子单次许可、共享写锁与受控执行（``execution``）
   - 不可变隔离版本库、数据血缘与恢复握手（``state`` / ``recovery``）
2. **多宿主通用适配层**（``adapters`` / ``gateway`` / ``connect`` / ``workbench``）：
   - Python / LangChain 宿主（``HostAdapter`` / ``LangChainHost`` / ``PythonSDK``）
   - 跨语言 HTTP 网关（``gateway`` / ``GatewayRuntime``）
   - 标准 MCP 连接器与多客户端配置导出（``connect``）
   - OpenCode 原生插件参考实现（``adapters.opencode``）
3. **本地确定性权能引擎**（``local``，零云端模型依赖）：
   - L0 动态权能微租约（``capability``）
   - L1 权限基线（``baseline``）
   - LT 污点感知动态降权（``taint``）
   - L2 语义意图 + L3 行为监控 + L4 隔离回滚（``intent`` / ``monitor`` / ``guard`` / ``sdk``）
"""

from __future__ import annotations

from .adapters.host import HostAdapter
from .adapters.python import PythonSDK
from .core.application import Application, compose, load_settings
from .core.bootstrap import build_runtime
from .core.ports import RuntimePort
from .core.registry import ToolRegistry
from .core.runtime import Runtime
from .local import (
    DEFAULT_CONFIG_PATH as DEFAULT_CONFIG,
    PROJECT_ROOT,
    VFS_ROOT,
    AgentGuard,
    CapabilityAuthority,
    CapabilityScope,
    CapabilityToken,
    Caveat,
    Decision,
    EscapeType,
    Finding,
    GuardConfig,
    GuardEvent,
    GuardedToolError,
    IntentChecker,
    Layer,
    LocalPreflight,
    LocalPreflightConfig,
    PermissionBaseline,
    RevocationNode,
    RevocationRegistry,
    RuntimeMonitor,
    SandboxGuard,
    WorkspaceSnapshotter,
    Severity,
    TaintLevel,
    TaintTracker,
    ToolBridge,
    ToolCall,
    ToolResult,
    ToolSpec,
    Verdict,
    build_guard,
    guard_function,
    guard_tool,
    guard_tools,
    load_baseline,
)

__all__ = [
    # 运行时安全架构核心
    "Application",
    "HostAdapter",
    "PythonSDK",
    "Runtime",
    "RuntimePort",
    "ToolRegistry",
    "build_runtime",
    "compose",
    "load_settings",
    # 本地确定性权能引擎与 SDK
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
    "VFS_ROOT",
    "build_guard",
]

__version__ = "2.0.0a12"
