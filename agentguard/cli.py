"""AgentGuard 统一命令行入口。

将核心安全运行时、多宿主连接器、OpenCode 原生插件与本地确定性权能引擎
收敛为统一的 ``agentguard <subcommand>`` 入口；原有的 ``agentguard-*``
独立脚本入口继续作为向后兼容别名保留。
"""

from __future__ import annotations

import importlib
import sys
from typing import Callable

from . import __version__

_MODULE_ROUTES: dict[str, tuple[str, str]] = {
    "install": ("agentguard.integrations.cli", "core"),
    "uninstall": ("agentguard.integrations.cli", "core"),
    "status": ("agentguard.integrations.cli", "core"),
    "doctor": ("agentguard.integrations.cli", "core"),
    "hook": ("agentguard.hooks.cli", "core"),
    "demo": ("agentguard.demo.opencode_ab", "core"),
    "pack": ("agentguard.integrations.pack", "dev"),
    "pack-portable": ("agentguard.integrations.portable", "dev"),
    "serve": ("agentguard.gateway.cli", "gateway"),
    "gateway": ("agentguard.gateway.cli", "gateway"),
    "workbench": ("agentguard.workbench.launch", "gateway,workbench"),
    "console": ("agentguard.workbench.console", "workbench"),
    "run": ("agentguard.core.application", "core"),
    "agent": ("agentguard.core.application", "core"),
    "connect": ("agentguard.connect.cli", "connect"),
    "opencode": ("agentguard.adapters.opencode.cli", "opencode"),
    "opencode-pair": ("agentguard.adapters.opencode.pair", "opencode"),
}

_DIRECT_INTEGRATION_CMDS = frozenset({"install", "uninstall", "status", "doctor"})

_LOCAL_FORWARD = frozenset({"check", "test", "scan"})

_HELP_TEXT = """\
AgentGuard {version} —— 面向多宿主 AI Agent 的运行时安全与权能防护体系

用法:
  agentguard <command> [args...]

多宿主一键接入与实机对照（零云端依赖，开箱即用）:
  install <host>  一键接入 opencode / claude-code / pi / codex / all
  uninstall       无损卸载 AgentGuard 宿主插件与钩子配置
  status          查看各宿主接入状态与可用 CLI
  doctor          零云端依赖的实机冒烟自检
  hook            多宿主 Pre/Post 工具拦截与审计 (eval / audit / reset)
  demo            真实 OpenCode（未接入 vs 接入 AgentGuard）A/B 自动化对照测试
  pack            构建标准 wheel/sdist 与自包含发布压缩包
  pack-portable   构建零依赖双版本便携 OpenCode 套装 (linux-arm64/linux-x64/windows-x64/darwin-arm64)

核心运行时与工作台:
  workbench       一键拉起网关 (:8765) + 任务服务 (:8766) + 统一工作台 (:8502)
  serve / gateway 启动跨语言 HTTP 安全网关 (/api/sessions)
  console         单独启动只读审计与任务控制台 (:8502)
  run / agent     通过核心安全运行时执行单次缓冲原生 Agent 任务

高级接入:
  connect         标准 MCP 连接器 (init / profiles / check / bundle / export / doctor / serve)
  opencode        OpenCode 1.19.4 原生防护开关 (install / launch / serve / attach)
  opencode-pair   启动 OpenCode 原生 ON/OFF 同题双窗口实机对照

本地确定性前置引擎与 CI 门禁 (零云端依赖):
  check           校验本地基线策略 YAML 并打印权限边界
  test            运行策略回归测试 (CI 门禁，越权漏放返回非零退出码)
  scan            离线审计 Agent 动作日志 (JSONL)
  local           访问本地引擎完整子命令

通用:
  version         输出版本信息
  -h, --help      显示本帮助信息

提示: 原有 agentguard-gateway / agentguard-workbench / agentguard-connect /
      agentguard-opencode 等命令仍保留为向后兼容别名。
"""


def _dispatch_argv(module_path: str, extra: str, prog: str, rest: list[str]) -> int:
    try:
        mod = importlib.import_module(module_path)
    except ModuleNotFoundError as exc:
        print(
            f"错误: 命令 '{prog}' 缺少可选依赖 `{exc.name}`。"
            f"请安装对应扩展: pip install 'agentguard[{extra}]'",
            file=sys.stderr,
        )
        return 2

    entry: Callable[[], object] = getattr(mod, "main")
    saved = list(sys.argv)
    sys.argv = [prog, *rest]
    try:
        ret = entry()
        return int(ret) if isinstance(ret, int) else 0
    except SystemExit as exc:
        if exc.code is None:
            return 0
        return int(exc.code) if isinstance(exc.code, int) else 1
    finally:
        sys.argv = saved


def _dispatch_local(rest: list[str]) -> int:
    from .local.cli import main as local_main

    try:
        return int(local_main(rest))
    except SystemExit as exc:
        if exc.code is None:
            return 0
        return int(exc.code) if isinstance(exc.code, int) else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print(_HELP_TEXT.format(version=__version__), end="")
        return 0

    cmd, rest = args[0], args[1:]
    if cmd in ("version", "--version", "-V"):
        print(f"agentguard {__version__}")
        print(f"python {sys.version.split()[0]}")
        return 0

    if cmd in _LOCAL_FORWARD:
        return _dispatch_local([cmd, *rest])

    if cmd == "local":
        return _dispatch_local(rest if rest else ["--help"])

    if cmd in _DIRECT_INTEGRATION_CMDS:
        return _dispatch_argv("agentguard.integrations.cli", "core", "agentguard", [cmd, *rest])

    if cmd in _MODULE_ROUTES:
        module_path, extra = _MODULE_ROUTES[cmd]
        return _dispatch_argv(module_path, extra, f"agentguard {cmd}", rest)

    print(f"错误: 未知子命令 `{cmd}`。运行 `agentguard --help` 查看可用命令。", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
