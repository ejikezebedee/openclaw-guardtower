"""Command interception policy for guarded repository operations."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
import subprocess
import time


MODIFICATION_COMMANDS = {
    ("git", "add"),
    ("git", "apply"),
    ("git", "checkout"),
    ("git", "cherry-pick"),
    ("git", "commit"),
    ("git", "merge"),
    ("git", "mv"),
    ("git", "rebase"),
    ("git", "reset"),
    ("git", "restore"),
    ("git", "rm"),
    ("git", "stage"),
    ("git", "stash"),
    ("git", "switch"),
}


@dataclass(frozen=True)
class CommandDecision:
    """Decision returned by the command policy interceptor."""

    allowed: bool
    reason: str


class CommandPolicy:
    """Block modification commands unless the guard has produced a live lock."""

    def __init__(self, repo_root: Path, lock_name: str = ".repo_ops_guard.lock") -> None:
        self.repo_root = repo_root
        self.lock_name = lock_name

    def decide(self, argv: tuple[str, ...]) -> CommandDecision:
        if not argv:
            return CommandDecision(allowed=False, reason="empty command")

        normalized = self._normalize(argv)
        if normalized in MODIFICATION_COMMANDS:
            lock_decision = self._validate_lock()
            if not lock_decision.allowed:
                return lock_decision

        return CommandDecision(allowed=True, reason="allowed")

    def require_allowed(self, argv: tuple[str, ...]) -> None:
        decision = self.decide(argv)
        if not decision.allowed:
            raise PermissionError(decision.reason)

    def _lock_exists(self) -> bool:
        return (self.repo_root / self.lock_name).exists()

    def _validate_lock(self) -> CommandDecision:
        lock_path = self.repo_root / self.lock_name
        if not lock_path.exists():
            return CommandDecision(
                allowed=False,
                reason="workspace modification blocked until guard gates pass",
            )

        try:
            payload = json.loads(lock_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return CommandDecision(allowed=False, reason="guard lock is unreadable or invalid")

        if payload.get("schema") != "openclaw.repo-ops.guard-lock.v1":
            return CommandDecision(allowed=False, reason="guard lock schema is invalid")

        expires_at = int(payload.get("expires_at_epoch") or 0)
        if expires_at <= int(time.time()):
            return CommandDecision(allowed=False, reason="guard lock has expired; rerun quality gates")

        head = self._git_output("rev-parse", "HEAD")
        if payload.get("head") != head:
            return CommandDecision(allowed=False, reason="guard lock HEAD mismatch; rerun quality gates")

        branch = self._git_output("branch", "--show-current")
        if payload.get("branch") != branch:
            return CommandDecision(allowed=False, reason="guard lock branch mismatch; rerun quality gates")

        if payload.get("status_digest") != self._status_digest():
            return CommandDecision(allowed=False, reason="guard lock worktree state mismatch; rerun quality gates")

        return CommandDecision(allowed=True, reason="guard lock verified")

    def _git_output(self, *args: str) -> str:
        result = subprocess.run(
            ("git", *args),
            cwd=self.repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            return ""
        return result.stdout.strip()

    def _status_digest(self) -> str:
        status = self._git_output("status", "--porcelain")
        return hashlib.sha256(status.encode("utf-8")).hexdigest()

    @staticmethod
    def _normalize(argv: tuple[str, ...]) -> tuple[str, str] | tuple[str, ...]:
        if len(argv) < 2:
            return argv
        executable = Path(argv[0]).name
        return (executable, argv[1])
