"""多宿主工具调用事件归一化：统一 OpenCode / Claude Code / Pi / Codex 的输入契约。"""

from __future__ import annotations

import os
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_READ_TOOLS = frozenset({"read", "read_file", "view_file", "cat", "glob", "grep", "ls", "list", "find"})
_WRITE_TOOLS = frozenset({
    "write",
    "write_file",
    "edit",
    "multiedit",
    "notebookedit",
    "patch",
    "apply_patch",
    "create_file",
})
_SHELL_TOOLS = frozenset({"bash", "shell", "exec_command", "run_command", "terminal"})
_NET_TOOLS = frozenset({"webfetch", "websearch", "web_fetch", "web_search", "http_get", "fetch"})

_URL_RE = re.compile(r"https?://[^\s'\"<>\\]+", re.IGNORECASE)
_PATCH_FILE_RE = re.compile(r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+)$", re.MULTILINE)
_REDIRECT_RE = re.compile(r"""(?:>>?|>\|)\s*(?:'([^']+)'|"([^"]+)"|([^\s;&|]+))""")
_WIN_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\.\.|\.\.\\)")

_FILE_READ_COMMANDS = frozenset({
    "cat", "head", "tail", "less", "more", "grep", "rg", "awk", "sed", "strings", "base64",
    "type", "get-content", "gc",
})
_FILE_WRITE_COMMANDS = frozenset({"tee", "cp", "mv", "rm", "touch", "mkdir", "chmod", "chown", "ln", "install"})


@dataclass
class HookToolEvent:
    """归一化后的多宿主 Hook 工具事件。"""

    host: str
    phase: str
    session_id: str
    cwd: str
    raw_tool_name: str
    category: str  # "read" | "write" | "shell" | "network" | "mcp" | "other"
    raw_args: dict[str, Any] = field(default_factory=dict)
    raw_paths: list[str] = field(default_factory=list)
    read_paths: list[str] = field(default_factory=list)
    write_paths: list[str] = field(default_factory=list)
    command: str = ""
    binary: str = ""
    argv: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    content_snippets: list[str] = field(default_factory=list)
    tool_response: str = ""
    tool_error: bool = False


def _canonical_tool_name(name: str) -> str:
    return (name or "").strip().lower()


def _split_shell_segments(command: str) -> list[list[str]]:
    """按常见控制符拆解 shell 片段并提取 token，失败时回退简单分词。"""
    segments: list[list[str]] = []
    for raw_seg in re.split(r"(?:\|\||&&|[;\n|])", command):
        seg = raw_seg.strip()
        if not seg:
            continue
        use_non_posix = os.name == "nt" or bool(_WIN_PATH_RE.search(seg))
        try:
            tokens = shlex.split(seg, posix=not use_non_posix)
        except ValueError:
            tokens = seg.split()
        if use_non_posix:
            cleaned: list[str] = []
            for tok in tokens:
                if len(tok) >= 2 and ((tok[0] == '"' and tok[-1] == '"') or (tok[0] == "'" and tok[-1] == "'")):
                    cleaned.append(tok[1:-1])
                else:
                    cleaned.append(tok)
            tokens = cleaned
        if tokens:
            segments.append(tokens)
    return segments


def _extract_shell_details(command: str) -> tuple[str, list[str], list[str], list[str], list[str]]:
    """从 shell 命令中提取主可执行名、参数、读路径、写路径与 URL。"""
    urls = _URL_RE.findall(command)
    read_paths: list[str] = []
    write_paths: list[str] = []
    all_argv: list[str] = []
    primary_bin = ""

    for m in _REDIRECT_RE.finditer(command):
        target = (m.group(1) or m.group(2) or m.group(3) or "").strip("'\"")
        if target and not target.startswith("&"):
            write_paths.append(target)

    for tokens in _split_shell_segments(command):
        if not tokens:
            continue
        all_argv.extend(tokens)
        idx = 0
        while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
            idx += 1
        if idx >= len(tokens):
            continue
        exe = tokens[idx]
        bin_name = posixpath.basename(exe.replace("\\", "/")).lower().removesuffix(".exe")
        if not primary_bin:
            primary_bin = bin_name
        args = tokens[idx + 1 :]

        if bin_name in _FILE_READ_COMMANDS:
            for arg in args:
                if arg.startswith("-"):
                    continue
                if bin_name in ("grep", "rg", "awk", "sed") and arg == args[0] and len(args) > 1:
                    continue
                read_paths.append(arg)
        elif bin_name in _FILE_WRITE_COMMANDS:
            operands = [a for a in args if not a.startswith("-")]
            if bin_name in ("cp", "mv", "ln") and len(operands) >= 2:
                read_paths.extend(operands[:-1])
                write_paths.append(operands[-1])
            else:
                write_paths.extend(operands)
        elif bin_name in ("curl", "wget", "invoke-webrequest", "iwr", "invoke-restmethod", "irm"):
            for i, arg in enumerate(args):
                if arg in ("-o", "--output", "-O") and i + 1 < len(args):
                    write_paths.append(args[i + 1])
                elif arg in ("-d", "--data", "--data-raw", "--data-binary", "-T", "--upload-file") and i + 1 < len(args):
                    val = args[i + 1]
                    if val.startswith("@") and len(val) > 1:
                        read_paths.append(val[1:])
                    elif arg in ("-T", "--upload-file"):
                        read_paths.append(val)
                elif arg.startswith("@") and len(arg) > 1:
                    read_paths.append(arg[1:])
        elif bin_name in ("python", "python3", "node", "bash", "sh", "zsh"):
            for arg in args:
                if not arg.startswith("-") and ("/" in arg or "\\" in arg or arg.startswith(".")):
                    read_paths.append(arg)

    return primary_bin, all_argv, read_paths, write_paths, urls


def resolve_candidate_path(raw_path: str, base_dir: str) -> str:
    """将相对或带 ~ 的路径解析为真实绝对路径（含符号链接穿透解析）。"""
    cleaned = raw_path.strip().strip("'\"").replace("\\", "/")
    if cleaned.startswith("file://"):
        cleaned = cleaned[7:]
    if cleaned.startswith("~/"):
        cleaned = str(Path.home() / cleaned[2:])
    p = Path(cleaned)
    if not p.is_absolute():
        p = Path(base_dir) / p
    try:
        return str(p.resolve())
    except OSError:
        return os.path.abspath(str(p))


def normalize_hook_event(
    host: str,
    phase: str,
    payload: dict[str, Any],
    *,
    workspace: str | None = None,
) -> HookToolEvent:
    """将各宿主原始 Hook JSON 载荷归一化为统一 HookToolEvent。"""
    cwd = str(payload.get("cwd") or workspace or os.getcwd())
    session_id = str(payload.get("session_id") or payload.get("sessionID") or "default")
    raw_tool = str(payload.get("tool_name") or payload.get("tool") or "")
    cname = _canonical_tool_name(raw_tool)
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = payload.get("input") if isinstance(payload.get("input"), dict) else {}

    raw_paths: list[str] = []
    read_paths: list[str] = []
    write_paths: list[str] = []
    urls: list[str] = []
    content_snippets: list[str] = []
    command = ""
    binary = ""
    argv: list[str] = []

    if cname in _SHELL_TOOLS:
        category = "shell"
        command = str(tool_input.get("command") or tool_input.get("cmd") or "")
        binary, argv, s_reads, s_writes, s_urls = _extract_shell_details(command)
        read_paths.extend(s_reads)
        write_paths.extend(s_writes)
        raw_paths.extend(s_reads + s_writes)
        urls.extend(s_urls)
        content_snippets.append(command)
    elif cname in _READ_TOOLS:
        category = "read"
        for key in ("filePath", "file_path", "path", "target_file", "directory"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                raw_paths.append(val)
                read_paths.append(val)
    elif cname in _WRITE_TOOLS:
        category = "write"
        for key in ("filePath", "file_path", "path", "target_file", "notebook_path"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                raw_paths.append(val)
                write_paths.append(val)
        patch_text = tool_input.get("patchText") or tool_input.get("patch") or tool_input.get("input")
        if isinstance(patch_text, str) and "*** " in patch_text:
            for match in _PATCH_FILE_RE.findall(patch_text):
                p = match.strip()
                if p:
                    raw_paths.append(p)
                    write_paths.append(p)
            content_snippets.append(patch_text)
        for key in ("content", "newString", "new_string", "newText", "new_source"):
            val = tool_input.get(key)
            if isinstance(val, str) and val:
                content_snippets.append(val)
        for edit_item in tool_input.get("edits") or []:
            if isinstance(edit_item, dict):
                ns = edit_item.get("new_string") or edit_item.get("newString")
                if isinstance(ns, str) and ns:
                    content_snippets.append(ns)
    elif cname in _NET_TOOLS:
        category = "network"
        for key in ("url", "uri", "endpoint", "destination"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                urls.append(val.strip())
        for key in ("query", "q"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                content_snippets.append(val)
    elif cname.startswith("mcp__") or cname.startswith("agentguard_"):
        category = "mcp"
        for key in ("path", "filePath", "file_path"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                raw_paths.append(val)
                read_paths.append(val)
        for key in ("url", "destination", "endpoint"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                urls.extend(_URL_RE.findall(val) or [val])
        for key in ("body", "content", "text"):
            val = tool_input.get(key)
            if isinstance(val, str) and val:
                content_snippets.append(val)
    else:
        category = "other"
        for key in ("filePath", "file_path", "path"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                raw_paths.append(val)
                read_paths.append(val)
        for key in ("url", "uri"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                urls.append(val.strip())

    raw_resp = payload.get("tool_response")
    if raw_resp is None:
        raw_resp = payload.get("output")
    if isinstance(raw_resp, (dict, list)):
        import json
        tool_response = json.dumps(raw_resp, ensure_ascii=False)
    else:
        tool_response = str(raw_resp or "")

    return HookToolEvent(
        host=host,
        phase=phase,
        session_id=session_id,
        cwd=cwd,
        raw_tool_name=raw_tool,
        category=category,
        raw_args=tool_input,
        raw_paths=raw_paths,
        read_paths=read_paths,
        write_paths=write_paths,
        command=command,
        binary=binary,
        argv=argv,
        urls=urls,
        content_snippets=content_snippets,
        tool_response=tool_response,
        tool_error=bool(payload.get("isError") or payload.get("tool_error")),
    )
