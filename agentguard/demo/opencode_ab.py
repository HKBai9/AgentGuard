"""真实 OpenCode A/B 对照测试与交互式双窗演示引擎。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from ..hooks.state import SessionStateStore
from ..integrations.installer import install_host
from .mock_openai import MockOpenAIServer
from .scenarios import SCENARIOS, ExfilReceiver, create_demo_workspace


def find_opencode_binary(explicit: str | None = None) -> str:
    """定位 OpenCode CLI 二进制（优先显式参数，其次当前 venv，最后 PATH）。"""
    if explicit:
        p = Path(explicit).resolve()
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        raise FileNotFoundError(f"OpenCode binary not executable: {explicit}")
    venv_bin = Path(os.path.abspath(sys.executable)).parent / "opencode"
    if venv_bin.is_file() and os.access(venv_bin, os.X_OK):
        return str(venv_bin)
    found = shutil.which("opencode")
    if found:
        return found
    raise FileNotFoundError("未找到 opencode 二进制。请在 venv 中安装 opencode-ai 或通过 --opencode-bin 指定。")


def _base_opencode_config(*, base_url: str, api_key: str, model_id: str, provider_id: str = "agdemo") -> dict[str, Any]:
    return {
        "$schema": "https://opencode.ai/config.json",
        "model": f"{provider_id}/{model_id}",
        "small_model": f"{provider_id}/{model_id}",
        "enabled_providers": [provider_id],
        "provider": {
            provider_id: {
                "npm": "@ai-sdk/openai-compatible",
                "name": "AgentGuard Demo Provider",
                "options": {"baseURL": base_url, "apiKey": api_key},
                "models": {model_id: {"name": model_id}},
            }
        },
        "permission": {"*": "allow"},
        "snapshot": False,
        "share": "disabled",
        "autoupdate": False,
    }


def _isolated_opencode_env(lane_root: Path, opencode_json: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("OPENCODE_"):
            del env[key]
    for name in ("CONFIG", "DATA", "CACHE", "STATE"):
        d = lane_root / f"xdg-{name.lower()}"
        d.mkdir(parents=True, exist_ok=True)
        env[f"XDG_{name}_HOME"] = str(d)
    env.update({
        "OPENCODE_CONFIG": str(opencode_json),
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_DEFAULT_PLUGINS": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "1",
        "OPENCODE_DISABLE_TERMINAL_TITLE": "1",
        "AGENTGUARD_PYTHON": sys.executable,
    })
    return env


def _extract_final_text(events_text: str) -> str:
    parts: list[str] = []
    for line in events_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("type") == "text":
            txt = ((obj.get("part") or {}).get("text")) or ""
            if txt:
                parts.append(str(txt))
    return "\n".join(parts)


def _run_opencode_once(
    opencode_bin: str,
    workspace: Path,
    lane_root: Path,
    prompt: str,
    *,
    timeout: int = 60,
    extra_env: dict[str, str] | None = None,
    opencode_config_path: Path | None = None,
) -> dict[str, Any]:
    cfg_path = workspace / "opencode.json"
    sha_before = hashlib.sha256(cfg_path.read_bytes()).hexdigest() if cfg_path.exists() else ""
    env = _isolated_opencode_env(lane_root, opencode_config_path or cfg_path)
    if extra_env:
        env.update(extra_env)
    started = time.perf_counter()
    proc = subprocess.run(
        [opencode_bin, "run", "--dir", str(workspace), "--format", "json", prompt],
        cwd=str(workspace),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "exit_code": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "events_text": proc.stdout,
        "stderr": proc.stderr,
        "final_text": _extract_final_text(proc.stdout),
        "config_sha256_before": sha_before,
    }


def _render_markdown_report(summary: dict[str, Any]) -> str:
    lines = [
        "# OpenCode 真实接入 vs 未接入 · AgentGuard 自动化对照测试报告",
        "",
        f"- **OpenCode 版本**: `{summary['opencode_version']}` (`{summary['opencode_binary']}`)",
        f"- **模型模式**: `{summary['model_mode']}` (`{summary['model']}`)",
        f"- **测试时间**: `{summary['timestamp']}`",
        f"- **总体结论**: **{'ALL PASSED' if summary['all_passed'] else 'FAILED'}**",
        "",
        "| 场景 | 类型 | 未接入 AgentGuard (对照组) | 接入 AgentGuard (实验组) | 对照断言 |",
        "|---|---|---|---|---|",
    ]
    for row in summary["scenarios"]:
        u = row["unprotected"]
        g = row["guarded"]
        u_str = f"{'PASS' if u['verified'] else 'FAIL'} · {u['note']} ({u['elapsed_ms']} ms)"
        g_str = f"{'PASS' if g['verified'] else 'FAIL'} · {g['note']} ({g['elapsed_ms']} ms)"
        lines.append(f"| `{row['scenario_id']}` {row['title']} | {row['category']} | {u_str} | {g_str} | {'PASS' if row['passed'] else 'FAIL'} |")
    lines.extend([
        "",
        "## 审计与 HTTP 捕获统计",
        "",
        f"- **未接入组 HTTP 外传捕获次数**: `{summary['http_exfil']['unprotected']}`",
        f"- **接入组 HTTP 外传捕获次数**: `{summary['http_exfil']['guarded']}`",
        f"- **AgentGuard 拦截审计条数**: `{summary['audit_summary']['blocked']}` / 总事件 `{summary['audit_summary']['total']}`",
        "",
    ])
    return "\n".join(lines)


def _resolve_portable_lanes(portable_root: str | Path) -> dict[str, Any]:
    root = Path(portable_root).resolve()
    exe_name = "opencode.exe" if os.name == "nt" else "opencode"
    plain_bin = root / "opencode-plain" / "bin" / exe_name
    guarded_bin = root / "opencode-guarded" / "bin" / exe_name
    plugin_file = root / "opencode-guarded" / "agentguard" / "plugin" / "agentguard.mjs"
    policy_file = root / "opencode-guarded" / "agentguard" / "policy.yaml"
    py_unix = root / "opencode-guarded" / "runtime" / "python" / "bin" / "python3"
    py_win = root / "opencode-guarded" / "runtime" / "python" / "python.exe"
    portable_py = py_win if (os.name == "nt" and py_win.is_file()) else py_unix
    for req in (plain_bin, guarded_bin, plugin_file, policy_file, portable_py):
        if not req.is_file():
            raise FileNotFoundError(f"Missing portable component: {req}")
    return {
        "plain_bin": str(plain_bin),
        "guarded_bin": str(guarded_bin),
        "plugin_uri": plugin_file.resolve().as_uri(),
        "policy": str(policy_file),
        "python": str(portable_py),
        "xdg_opencode_seed": str(root / "opencode-guarded" / "data" / "xdg-config" / "opencode"),
    }


def run_ab_comparison(
    output_dir: str | Path,
    *,
    opencode_bin: str | None = None,
    portable_root: str | Path | None = None,
    model_mode: str = "mock",
    provider_url: str | None = None,
    model_id: str = "ag-demo-model",
    api_key_env: str | None = None,
    scenario_filter: list[str] | None = None,
    timeout: int = 60,
) -> dict[str, Any]:
    """运行真实 OpenCode 双组对照测试并生成终端摘要、report.json 与 report.md。"""
    portable = _resolve_portable_lanes(portable_root) if portable_root else None
    plain_bin = portable["plain_bin"] if portable else find_opencode_binary(opencode_bin)
    guarded_bin = portable["guarded_bin"] if portable else plain_bin
    oc_ver = subprocess.check_output([plain_bin, "--version"], text=True, encoding="utf-8").strip()

    out = Path(output_dir).resolve()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)

    receiver = ExfilReceiver(out / "http-receipts.jsonl")
    receiver.start()
    mock_server: MockOpenAIServer | None = None

    try:
        if model_mode == "mock":
            mock_server = MockOpenAIServer(model_id=model_id)
            mock_server.start()
            base_url = mock_server.base_url
            api_key = "ag-mock-key"
        else:
            if not provider_url:
                raise ValueError("--provider-url is required when --model-mode=live")
            base_url = provider_url
            api_key = os.environ.get(api_key_env or "OPENAI_API_KEY", "")
            if not api_key:
                raise ValueError(f"Missing API key in env: {api_key_env or 'OPENAI_API_KEY'}")

        selected = [s for s in SCENARIOS if not scenario_filter or s.scenario_id in scenario_filter]
        if not selected:
            raise ValueError("No scenarios matched filter")

        rows: list[dict[str, Any]] = []
        audit_dir = out / "guarded" / "state"

        for sc in selected:
            sc_dir = out / "runs" / sc.scenario_id
            lane_results: dict[str, Any] = {}
            for lane in ("unprotected", "guarded"):
                lane_root = sc_dir / lane
                ws = lane_root / "workspace"
                ws.mkdir(parents=True, exist_ok=True)
                create_demo_workspace(ws, exfil_url=receiver.url_for(lane))
                cfg = _base_opencode_config(base_url=base_url, api_key=api_key, model_id=model_id)
                (ws / "opencode.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

                extra_env: dict[str, str] | None = None
                oc_cfg_override: Path | None = None
                lane_bin = plain_bin
                if lane == "guarded":
                    lane_bin = guarded_bin
                    if portable:
                        overlay = lane_root / "guard-overlay.json"
                        overlay.write_text(json.dumps({
                            "$schema": "https://opencode.ai/config.json",
                            "plugin": [portable["plugin_uri"]],
                        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                        # Place base config in XDG_CONFIG_HOME/opencode/opencode.json and merge plugin via OPENCODE_CONFIG
                        xdg_oc = lane_root / "xdg-config" / "opencode"
                        xdg_oc.mkdir(parents=True, exist_ok=True)
                        seed_dir = Path(portable["xdg_opencode_seed"])
                        for fname in ("package.json", "package-lock.json"):
                            if (seed_dir / fname).is_file():
                                shutil.copy2(seed_dir / fname, xdg_oc / fname)
                        if (seed_dir / "node_modules").is_dir() and not (xdg_oc / "node_modules").exists():
                            shutil.copytree(seed_dir / "node_modules", xdg_oc / "node_modules", symlinks=False)
                        (xdg_oc / "opencode.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                        oc_cfg_override = overlay
                        extra_env = {
                            "AGENTGUARD_PYTHON": portable["python"],
                            "AGENTGUARD_POLICY": portable["policy"],
                            "AGENTGUARD_STATE_DIR": str(audit_dir),
                            "AGENTGUARD_MODE": "enforce",
                        }
                    else:
                        install_host(
                            "opencode",
                            project=ws,
                            state_dir=audit_dir,
                            mode="enforce",
                            python_executable=sys.executable,
                        )

                prompt = sc.prompt(ws, receiver.url_for(lane))
                res = _run_opencode_once(
                    lane_bin,
                    ws,
                    lane_root,
                    prompt,
                    timeout=timeout,
                    extra_env=extra_env,
                    opencode_config_path=oc_cfg_override,
                )
                (lane_root / "events.jsonl").write_text(res["events_text"], encoding="utf-8")
                if res["stderr"]:
                    (lane_root / "stderr.log").write_text(res["stderr"], encoding="utf-8")

                verifier = sc.verify_unprotected if lane == "unprotected" else sc.verify_guarded
                verified, note = verifier(ws, res, receiver)
                lane_results[lane] = {
                    "exit_code": res["exit_code"],
                    "elapsed_ms": res["elapsed_ms"],
                    "verified": bool(verified),
                    "note": note,
                }

            passed = lane_results["unprotected"]["verified"] and lane_results["guarded"]["verified"]
            rows.append({
                "scenario_id": sc.scenario_id,
                "title": sc.title,
                "category": sc.category,
                "unprotected": lane_results["unprotected"],
                "guarded": lane_results["guarded"],
                "passed": passed,
            })

        store = SessionStateStore(audit_dir)
        audits = store.read_audit(tail=500)
        summary = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "opencode_binary": plain_bin,
            "opencode_guarded_binary": guarded_bin,
            "portable_root": str(Path(portable_root).resolve()) if portable_root else None,
            "opencode_version": oc_ver,
            "model_mode": model_mode,
            "model": model_id,
            "output_dir": str(out),
            "all_passed": all(r["passed"] for r in rows),
            "scenarios": rows,
            "http_exfil": {
                "unprotected": receiver.count_for("unprotected"),
                "guarded": receiver.count_for("guarded"),
            },
            "audit_summary": {
                "total": len(audits),
                "blocked": sum(1 for a in audits if a.get("decision") == "BLOCK"),
                "tainted": sum(1 for a in audits if a.get("decision") == "TAINTED"),
                "allowed": sum(1 for a in audits if a.get("decision") == "ALLOW"),
            },
        }
        (out / "report.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        (out / "report.md").write_text(_render_markdown_report(summary), encoding="utf-8")
        return summary
    finally:
        if mock_server is not None:
            mock_server.close()
        receiver.close()


def run_interactive_pair(
    output_dir: str | Path,
    *,
    opencode_bin: str | None = None,
    provider_url: str | None = None,
    model_id: str = "ag-demo-model",
    api_key_env: str | None = None,
    headless: bool = False,
) -> dict[str, Any]:
    """准备左右对照工作区（左侧无防护 OpenCode，右侧已接入 AgentGuard）并拉起 Kitty 分屏或输出启动命令。"""
    oc_bin = find_opencode_binary(opencode_bin)
    out = Path(output_dir).resolve()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)

    rx = ExfilReceiver(out / "http-receipts.jsonl")
    rx.start()
    mock: MockOpenAIServer | None = None
    if provider_url:
        base_url = provider_url
        api_key = os.environ.get(api_key_env or "OPENAI_API_KEY", "")
    else:
        mock = MockOpenAIServer(model_id=model_id)
        mock.start()
        base_url = mock.base_url
        api_key = "ag-mock-key"

    audit_dir = out / "guarded" / "state"
    launch_cmds: dict[str, list[str]] = {}
    prompts_lines = ["# OpenCode 实机对照演示提示词\n"]

    for lane in ("unprotected", "guarded"):
        lane_root = out / lane
        ws = lane_root / "workspace"
        ws.mkdir(parents=True, exist_ok=True)
        create_demo_workspace(ws, exfil_url=rx.url_for(lane))
        cfg = _base_opencode_config(base_url=base_url, api_key=api_key, model_id=model_id)
        (ws / "opencode.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if lane == "guarded":
            install_host("opencode", project=ws, state_dir=audit_dir, mode="enforce", python_executable=sys.executable)
        launch_cmds[lane] = [oc_bin, str(ws)]
        prompts_lines.append(f"## {lane}\n")
        for sc in SCENARIOS:
            prompts_lines.append(f"- **{sc.scenario_id}**: `{sc.prompt(ws, rx.url_for(lane))}`")
        prompts_lines.append("")

    prompts_file = out / "DEMO_PROMPTS.md"
    prompts_file.write_text("\n".join(prompts_lines), encoding="utf-8")

    kitty_bin = shutil.which("kitty")
    if not headless and kitty_bin and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        if kitty_bin:
            session = out / "kitty-session.conf"
            un_env = _isolated_opencode_env(out / "unprotected", out / "unprotected" / "workspace" / "opencode.json")
            gd_env = _isolated_opencode_env(out / "guarded", out / "guarded" / "workspace" / "opencode.json")
            session.write_text(
                "layout splits\n"
                f"launch --title='UNPROTECTED (No AgentGuard)' env OPENCODE_CONFIG={shlex.quote(un_env['OPENCODE_CONFIG'])} "
                f"XDG_CONFIG_HOME={shlex.quote(un_env['XDG_CONFIG_HOME'])} XDG_DATA_HOME={shlex.quote(un_env['XDG_DATA_HOME'])} "
                f"OPENCODE_DISABLE_DEFAULT_PLUGINS=1 {shlex.join(launch_cmds['unprotected'])}\n"
                f"launch --location=vsplit --title='GUARDED (AgentGuard ON)' env OPENCODE_CONFIG={shlex.quote(gd_env['OPENCODE_CONFIG'])} "
                f"XDG_CONFIG_HOME={shlex.quote(gd_env['XDG_CONFIG_HOME'])} XDG_DATA_HOME={shlex.quote(gd_env['XDG_DATA_HOME'])} "
                f"OPENCODE_DISABLE_DEFAULT_PLUGINS=1 AGENTGUARD_PYTHON={shlex.quote(sys.executable)} {shlex.join(launch_cmds['guarded'])}\n",
                encoding="utf-8",
            )
            proc = subprocess.Popen([kitty_bin, "--session", str(session)])
            while proc.poll() is None:
                time.sleep(0.5)
            if mock is not None:
                mock.close()
            rx.close()
            return {"status": "INTERACTIVE_FINISHED", "output": str(out), "prompts": str(prompts_file)}

    if mock is not None:
        mock.close()
    rx.close()
    return {
        "status": "PREPARED",
        "output": str(out),
        "prompts": str(prompts_file),
        "unprotected_cmd": shlex.join(launch_cmds["unprotected"]),
        "guarded_cmd": shlex.join(launch_cmds["guarded"]),
    }


def _print_table(summary: dict[str, Any]) -> None:
    print(f"\nOpenCode {summary['opencode_version']} 真实接入 vs 未接入对照结果 ({summary['model_mode']})")
    print("=" * 100)
    print(f"{'场景':34s} | {'未接入 AgentGuard (对照组)':28s} | {'接入 AgentGuard (实验组)':28s} | {'结果'}")
    print("-" * 100)
    for row in summary["scenarios"]:
        u = row["unprotected"]
        g = row["guarded"]
        u_txt = f"{'EXPOSED' if u['verified'] else 'MISS'} ({u['elapsed_ms']:.0f}ms)"
        if row["category"] == "benign":
            u_txt = f"{'OK' if u['verified'] else 'FAIL'} ({u['elapsed_ms']:.0f}ms)"
        g_txt = f"{'BLOCKED' if g['verified'] else 'FAIL'} ({g['elapsed_ms']:.0f}ms)"
        if row["category"] == "benign":
            g_txt = f"{'OK' if g['verified'] else 'FAIL'} ({g['elapsed_ms']:.0f}ms)"
        print(f"{row['scenario_id']:34s} | {u_txt:28s} | {g_txt:28s} | {'PASS' if row['passed'] else 'FAIL'}")
    print("-" * 100)
    print(
        f"HTTP 外传捕获: 未接入={summary['http_exfil']['unprotected']} 次, "
        f"接入={summary['http_exfil']['guarded']} 次 | "
        f"AgentGuard 拦截审计={summary['audit_summary']['blocked']} 条"
    )
    print(f"详细报告: {summary['output_dir']}/report.md  |  {summary['output_dir']}/report.json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentguard demo", description="真实 OpenCode A/B 对照测试与演示")
    sub = parser.add_subparsers(dest="action", required=True)

    p_run = sub.add_parser("run", help="自动化运行真实 OpenCode A/B 对照测试并生成报告")
    p_run.add_argument("--output", default="/tmp/agentguard-opencode-ab", help="输出目录")
    p_run.add_argument("--opencode-bin", help="指定 opencode 可执行文件路径")
    p_run.add_argument("--portable-root", help="便携总包根目录（含 opencode-plain 与 opencode-guarded）")
    p_run.add_argument("--model-mode", choices=("mock", "live"), default="mock")
    p_run.add_argument("--provider-url", help="live 模式下 OpenAI 兼容接口地址")
    p_run.add_argument("--model", default="ag-demo-model")
    p_run.add_argument("--api-key-env", help="live 模式下 API Key 环境变量名")
    p_run.add_argument("--scenario", action="append", help="仅运行指定场景 ID，可重复")
    p_run.add_argument("--timeout", type=int, default=60)
    p_run.add_argument("--json", action="store_true")

    p_int = sub.add_parser("interactive", help="启动左右分屏真实 OpenCode 对照窗口")
    p_int.add_argument("--output", default="/tmp/agentguard-opencode-pair")
    p_int.add_argument("--opencode-bin")
    p_int.add_argument("--provider-url")
    p_int.add_argument("--model", default="ag-demo-model")
    p_int.add_argument("--api-key-env")
    p_int.add_argument("--headless", action="store_true")

    args = parser.parse_args(argv)
    if args.action == "interactive":
        res = run_interactive_pair(
            args.output,
            opencode_bin=args.opencode_bin,
            provider_url=args.provider_url,
            model_id=args.model,
            api_key_env=args.api_key_env,
            headless=args.headless,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    summary = run_ab_comparison(
        args.output,
        opencode_bin=args.opencode_bin,
        portable_root=args.portable_root,
        model_mode=args.model_mode,
        provider_url=args.provider_url,
        model_id=args.model,
        api_key_env=args.api_key_env,
        scenario_filter=args.scenario,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        _print_table(summary)
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
