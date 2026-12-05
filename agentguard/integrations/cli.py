"""`agentguard install / uninstall / status / doctor` 命令行入口。"""

from __future__ import annotations

import argparse
import json
import sys

from .installer import doctor_check, install_host, status_report, uninstall_host


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentguard", description="AgentGuard 多宿主一键接入与诊断")
    sub = parser.add_subparsers(dest="action", required=True)

    p_inst = sub.add_parser("install", help="一键接入 OpenCode / Claude Code / Pi / Codex")
    p_inst.add_argument("host", choices=("opencode", "claude-code", "claude", "pi", "codex", "all"))
    p_inst.add_argument("--project", default=".", help="目标项目目录（默认当前目录）")
    p_inst.add_argument("--global", dest="global_install", action="store_true", help="安装到用户全局配置目录")
    p_inst.add_argument("--policy", help="自定义策略 YAML 路径")
    p_inst.add_argument("--state-dir", help="会话状态与审计目录")
    p_inst.add_argument("--mode", choices=("enforce", "audit"), default="enforce")

    p_uninst = sub.add_parser("uninstall", help="无损卸载 AgentGuard 接入配置")
    p_uninst.add_argument("host", choices=("opencode", "claude-code", "claude", "pi", "codex", "all"))
    p_uninst.add_argument("--project", default=".")
    p_uninst.add_argument("--global", dest="global_install", action="store_true")

    p_stat = sub.add_parser("status", help="查看各宿主接入状态")
    p_stat.add_argument("--project", default=".")
    p_stat.add_argument("--global", dest="global_install", action="store_true")

    p_doc = sub.add_parser("doctor", help="零云端依赖的实机冒烟自检")
    p_doc.add_argument("--project", default=".")
    p_doc.add_argument("--global", dest="global_install", action="store_true")

    args = parser.parse_args(argv)
    if args.action == "install":
        res = install_host(
            args.host,
            project=args.project,
            global_install=args.global_install,
            policy=args.policy,
            state_dir=args.state_dir,
            mode=args.mode,
        )
    elif args.action == "uninstall":
        res = uninstall_host(args.host, project=args.project, global_install=args.global_install)
    elif args.action == "status":
        res = status_report(project=args.project, global_install=args.global_install)
    else:
        res = doctor_check(project=args.project, global_install=args.global_install)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["status"] == "READY" else 1

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
