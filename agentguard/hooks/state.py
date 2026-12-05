"""多宿主 Hook 会话状态持久化与审计日志。"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]


@dataclass
class SessionState:
    """单个宿主会话的确定性安全状态（LT 污点、L3 凭据读取、L4 冻结与计数）。"""

    session_id: str
    host: str
    workspace: str
    step: int = 0
    tainted: bool = False
    taint_sources: list[str] = field(default_factory=list)
    sensitive_reads: list[str] = field(default_factory=list)
    frozen: bool = False
    freeze_reason: str = ""
    allowed_count: int = 0
    blocked_count: int = 0
    recent_shell_timestamps: list[float] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionState:
        return cls(
            session_id=str(data.get("session_id", "default")),
            host=str(data.get("host", "generic")),
            workspace=str(data.get("workspace", "")),
            step=int(data.get("step", 0)),
            tainted=bool(data.get("tainted", False)),
            taint_sources=list(data.get("taint_sources", [])),
            sensitive_reads=list(data.get("sensitive_reads", [])),
            frozen=bool(data.get("frozen", False)),
            freeze_reason=str(data.get("freeze_reason", "")),
            allowed_count=int(data.get("allowed_count", 0)),
            blocked_count=int(data.get("blocked_count", 0)),
            recent_shell_timestamps=[float(x) for x in data.get("recent_shell_timestamps", [])],
        )


class SessionStateStore:
    """基于原子写入与文件锁的跨进程会话状态与 JSONL 审计存储。"""

    def __init__(self, state_dir: str | Path) -> None:
        self.root = Path(state_dir).resolve()
        self.sessions_dir = self.root / "sessions"
        self.audit_path = self.root / "audit.jsonl"
        self.disabled_marker = self.root / "disabled"
        self.sessions_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    def is_disabled(self) -> bool:
        return os.environ.get("AGENTGUARD_DISABLED") == "1" or self.disabled_marker.exists()

    def _session_file(self, session_id: str) -> Path:
        digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:32]
        return self.sessions_dir / f"{digest}.json"

    def load(self, session_id: str, host: str, workspace: str) -> SessionState:
        path = self._session_file(session_id)
        if not path.exists():
            return SessionState(session_id=session_id, host=host, workspace=workspace)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return SessionState.from_dict(data)
        except (OSError, json.JSONDecodeError):
            return SessionState(session_id=session_id, host=host, workspace=workspace)

    def save(self, state: SessionState) -> None:
        path = self._session_file(state.session_id)
        lock_path = path.with_suffix(".lock")
        payload = json.dumps(asdict(state), ensure_ascii=False, indent=2) + "\n"
        with lock_path.open("a+", encoding="utf-8") as lock_fh:
            if fcntl is not None:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                tmp = path.with_suffix(f".tmp.{os.getpid()}")
                tmp.write_text(payload, encoding="utf-8")
                os.replace(tmp, path)
            finally:
                if fcntl is not None:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def reset(self, session_id: str | None = None) -> int:
        if session_id:
            target = self._session_file(session_id)
            if target.exists():
                target.unlink()
                return 1
            return 0
        count = 0
        for item in self.sessions_dir.glob("*.json"):
            item.unlink()
            count += 1
        return count

    def append_audit(self, record: dict[str, Any]) -> None:
        line = json.dumps({"timestamp": time.time(), **record}, ensure_ascii=False) + "\n"
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_path.open("a", encoding="utf-8") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.write(line)
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def read_audit(self, tail: int = 50) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        lines = self.audit_path.read_text(encoding="utf-8", errors="replace").splitlines()
        out: list[dict[str, Any]] = []
        for raw in lines[-tail:]:
            raw = raw.strip()
            if not raw:
                continue
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return out
