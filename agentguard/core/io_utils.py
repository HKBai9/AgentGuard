"""Shared secure file I/O, environment loading, path boundary, and process helpers."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import tempfile


def private_write(path: str | Path, value: str, *, fsync: bool = True) -> None:
    """Atomically write a private UTF-8 file with 0600 permissions and optional fsync."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(dir=target.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            if hasattr(os, 'fchmod'):
                os.fchmod(handle.fileno(), 0o600)
            handle.write(value)
            if fsync:
                handle.flush()
                os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_environment(path: str | Path | None, allowed: set[str] | frozenset[str]) -> None:
    """Read literal assignments only; never source a shell script or execute it."""
    if path is None:
        return
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('export '):
            line = line[7:]
        key, separator, value = line.partition('=')
        if key not in allowed:
            continue
        if not separator or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', key):
            raise ValueError('Invalid environment assignment')
        parts = shlex.split(value, comments=True)
        if len(parts) != 1 or '$' in value or '`' in value:
            raise ValueError('Environment file must use literal values')
        os.environ.setdefault(key, parts[0])


def outside_tools(settings: dict, *paths: str | Path | None) -> None:
    """Ensure configuration, task, and credential paths lie outside all tool roots."""
    roots = [Path(settings['workspace']).resolve()]
    roots.extend(Path(r['root']).resolve() for r in settings.get('resources', []) if r.get('kind') == 'path')
    for path in paths:
        if path and any(Path(path).resolve().is_relative_to(root) for root in roots):
            raise ValueError('Keep configuration, credentials and trusted task outside tool roots')


def default_use_for_effects(effects) -> str:
    """Map tool manifest effects to the standard Runtime action use."""
    if 'SEND' in effects:
        return 'send'
    if set(effects) & {'WRITE', 'DELETE'}:
        return 'write'
    return 'analyze'


def terminate_process_group(process: subprocess.Popen, *, term_timeout: float = 10) -> None:
    """Terminate a child process (or POSIX process group) and fall back to kill."""
    if process.poll() is not None:
        return
    if os.name != 'nt':
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
    else:
        process.terminate()
    try:
        process.wait(timeout=term_timeout)
    except subprocess.TimeoutExpired:
        if os.name != 'nt':
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                return
        else:
            process.kill()
        process.wait()
