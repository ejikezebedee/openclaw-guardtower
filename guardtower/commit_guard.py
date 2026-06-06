"""Pre-flight guardrails for automated repository modification workflows.

The guard is intentionally small and platform-agnostic. It does not know about
any single agent runtime; callers pass the lint/test commands that define the
repository's local quality gates, and the guard refuses modification when any
gate fails or the repository is already dirty.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
from typing import Iterable, Sequence


class GuardError(RuntimeError):
    """Raised when a guarded repository operation is not allowed to proceed."""


@dataclass(frozen=True)
class GateCommand:
    """A single quality gate command executed before allowing code changes."""

    name: str
    argv: tuple[str, ...]
    timeout_seconds: int = 300

    @classmethod
    def parse(cls, value: str, timeout_seconds: int = 300) -> "GateCommand":
        parts = tuple(shlex.split(value))
        if not parts:
            raise ValueError("gate command cannot be empty")
        return cls(name=parts[0], argv=parts, timeout_seconds=timeout_seconds)


@dataclass(frozen=True)
class GateResult:
    """Execution result for one quality gate."""

    name: str
    argv: tuple[str, ...]
    returncode: int
    elapsed_microseconds: int
    stdout_tail: str = ""
    stderr_tail: str = ""

    @property
    def passed(self) -> bool:
        return self.returncode == 0


@dataclass(frozen=True)
class GuardConfig:
    """Configuration for the commit guard pre-flight."""

    repo_root: Path
    gates: tuple[GateCommand, ...]
    lock_name: str = ".repo_ops_guard.lock"
    require_clean_worktree: bool = True
    output_tail_chars: int = 4000
    lock_ttl_seconds: int = 900

    def lock_path(self) -> Path:
        return self.repo_root / self.lock_name


@dataclass(frozen=True)
class GuardReport:
    """Serializable outcome for a guard pre-flight."""

    allowed: bool
    clean_worktree: bool
    lock_path: str
    elapsed_microseconds: int
    gates: tuple[GateResult, ...] = field(default_factory=tuple)
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "clean_worktree": self.clean_worktree,
            "elapsed_microseconds": self.elapsed_microseconds,
            "gates": [
                {
                    "name": gate.name,
                    "argv": list(gate.argv),
                    "returncode": gate.returncode,
                    "elapsed_microseconds": gate.elapsed_microseconds,
                    "passed": gate.passed,
                    "stdout_tail": gate.stdout_tail,
                    "stderr_tail": gate.stderr_tail,
                }
                for gate in self.gates
            ],
            "lock_path": self.lock_path,
            "reason": self.reason,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class CommitGuard:
    """Strict pre-flight interceptor for automated code modification."""

    def __init__(self, config: GuardConfig) -> None:
        self.config = config

    def preflight(self) -> GuardReport:
        start = time.perf_counter_ns()
        self._validate_repo_root()

        if not self.config.gates:
            return GuardReport(
                allowed=False,
                clean_worktree=False,
                elapsed_microseconds=self._elapsed_us(start),
                gates=(),
                lock_path=str(self.config.lock_path()),
                reason="no quality gates configured",
            )

        clean = self._is_clean_worktree()
        if self.config.require_clean_worktree and not clean:
            return GuardReport(
                allowed=False,
                clean_worktree=False,
                elapsed_microseconds=self._elapsed_us(start),
                gates=(),
                lock_path=str(self.config.lock_path()),
                reason="worktree is not clean",
            )

        gate_results = tuple(self._run_gate(gate) for gate in self.config.gates)
        failed = [gate for gate in gate_results if not gate.passed]
        allowed = not failed
        if allowed:
            self._write_lock(gate_results)

        return GuardReport(
            allowed=allowed,
            clean_worktree=clean,
            elapsed_microseconds=self._elapsed_us(start),
            gates=gate_results,
            lock_path=str(self.config.lock_path()),
            reason="" if allowed else "one or more quality gates failed",
        )

    def require_allowed(self) -> GuardReport:
        report = self.preflight()
        if not report.allowed:
            raise GuardError(report.to_json())
        return report

    def clear_lock(self) -> None:
        try:
            self.config.lock_path().unlink()
        except FileNotFoundError:
            return

    def _validate_repo_root(self) -> None:
        root = self.config.repo_root
        if not root.exists() or not root.is_dir():
            raise GuardError(f"repository root does not exist: {root}")
        if not (root / ".git").exists():
            raise GuardError(f"repository root is not a git checkout: {root}")

    def _is_clean_worktree(self) -> bool:
        return self._git_status_porcelain() == ""

    def _run_gate(self, gate: GateCommand) -> GateResult:
        start = time.perf_counter_ns()
        result = subprocess.run(
            gate.argv,
            cwd=self.config.repo_root,
            capture_output=True,
            text=True,
            timeout=gate.timeout_seconds,
            check=False,
        )
        return GateResult(
            name=gate.name,
            argv=gate.argv,
            returncode=result.returncode,
            elapsed_microseconds=self._elapsed_us(start),
            stdout_tail=result.stdout[-self.config.output_tail_chars :],
            stderr_tail=result.stderr[-self.config.output_tail_chars :],
        )

    def _write_lock(self, gate_results: Sequence[GateResult]) -> None:
        created_at = int(time.time())
        payload = {
            "schema": "openclaw.repo-ops.guard-lock.v1",
            "created_at_epoch": created_at,
            "expires_at_epoch": created_at + self.config.lock_ttl_seconds,
            "branch": self._git_output("branch", "--show-current"),
            "head": self._git_output("rev-parse", "HEAD"),
            "status_digest": self._status_digest(),
            "gate_fingerprint": self._gate_fingerprint(),
            "pid": os.getpid(),
            "python": sys.version.split()[0],
            "gates": [
                {
                    "name": gate.name,
                    "argv": list(gate.argv),
                    "elapsed_microseconds": gate.elapsed_microseconds,
                }
                for gate in gate_results
            ],
        }
        self.config.lock_path().write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def _git_output(self, *args: str) -> str:
        result = subprocess.run(
            ("git", *args),
            cwd=self.config.repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise GuardError(result.stderr.strip() or f"git {' '.join(args)} failed")
        return result.stdout.strip()

    def _git_status_porcelain(self) -> str:
        result = subprocess.run(
            ("git", "status", "--porcelain"),
            cwd=self.config.repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise GuardError(result.stderr.strip() or "git status failed")
        return result.stdout.strip()

    def _status_digest(self) -> str:
        status = self._git_status_porcelain()
        return hashlib.sha256(status.encode("utf-8")).hexdigest()

    def _gate_fingerprint(self) -> str:
        payload = [
            {"name": gate.name, "argv": list(gate.argv), "timeout_seconds": gate.timeout_seconds}
            for gate in self.config.gates
        ]
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _elapsed_us(start_ns: int) -> int:
        return (time.perf_counter_ns() - start_ns) // 1000


def build_gates(values: Iterable[str], timeout_seconds: int = 300) -> tuple[GateCommand, ...]:
    return tuple(GateCommand.parse(value, timeout_seconds=timeout_seconds) for value in values)
