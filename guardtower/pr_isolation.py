"""Ephemeral branch isolation for draft refactor candidates."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import time
from typing import Sequence

from .commit_guard import CommitGuard, GuardReport


class IsolationError(RuntimeError):
    """Raised when draft isolation cannot safely proceed."""


@dataclass(frozen=True)
class DraftIsolationConfig:
    """Configuration for isolated draft branch staging."""

    repo_root: Path
    branch_prefix: str = "draft/repo-ops"
    base_ref: str = "HEAD"
    allowed_base_branches: tuple[str, ...] = ("main", "master", "develop")
    auto_stage: bool = False
    commit_message: str = "Draft guarded repo-ops candidate"


@dataclass(frozen=True)
class DraftIsolationResult:
    """Result of creating an isolated draft branch."""

    branch: str
    base_ref: str
    current_branch_before: str
    staged: bool
    committed: bool
    elapsed_microseconds: int
    guard: GuardReport


class PRDraftIsolation:
    """Create short-lived draft branches only after guard gates pass."""

    def __init__(self, guard: CommitGuard, config: DraftIsolationConfig) -> None:
        self.guard = guard
        self.config = config

    def prepare(self, changed_paths: Sequence[str] = ()) -> DraftIsolationResult:
        start = time.perf_counter_ns()
        guard_report = self.guard.require_allowed()
        previous_branch = self._current_branch()
        self._assert_allowed_base(previous_branch)

        branch_name = self._draft_branch_name()
        self._git("switch", "-c", branch_name, self.config.base_ref)

        staged = False
        committed = False
        if self.config.auto_stage and changed_paths:
            self._git("add", "--", *changed_paths)
            staged = True
            if self._has_staged_changes():
                self._git("commit", "-m", self.config.commit_message)
                committed = True

        return DraftIsolationResult(
            branch=branch_name,
            base_ref=self.config.base_ref,
            current_branch_before=previous_branch,
            staged=staged,
            committed=committed,
            elapsed_microseconds=(time.perf_counter_ns() - start) // 1000,
            guard=guard_report,
        )

    def _current_branch(self) -> str:
        return self._git("branch", "--show-current").stdout.strip()

    def _assert_allowed_base(self, branch: str) -> None:
        if not self.config.allowed_base_branches:
            return
        if branch not in self.config.allowed_base_branches:
            allowed = ", ".join(self.config.allowed_base_branches)
            raise IsolationError(f"refusing draft isolation from '{branch}'; allowed bases: {allowed}")

    def _draft_branch_name(self) -> str:
        stamp = time.strftime("%Y%m%d%H%M%S", time.gmtime())
        prefix = re.sub(r"[^A-Za-z0-9._/-]+", "-", self.config.branch_prefix).strip("-/")
        return f"{prefix}/{stamp}"

    def _has_staged_changes(self) -> bool:
        result = self._git("diff", "--cached", "--quiet", check=False)
        return result.returncode == 1

    def _git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            ("git", *args),
            cwd=self.config.repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if check and result.returncode != 0:
            raise IsolationError(result.stderr.strip() or f"git {' '.join(args)} failed")
        return result
