"""Policy-as-code decisions for guarded repository operations."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Mapping, Sequence


MODIFYING_ACTIONS = frozenset(
    {
        "add",
        "apply",
        "checkout",
        "cherry-pick",
        "commit",
        "merge",
        "mv",
        "rebase",
        "reset",
        "restore",
        "rm",
        "stage",
        "stash",
        "switch",
    }
)


@dataclass(frozen=True)
class RepoActionContext:
    """Facts used to decide whether a repository action is allowed."""

    actor: str
    action: str
    branch: str
    head: str
    command: tuple[str, ...] = ()
    guard_lock_verified: bool = False
    gates_passed: bool = False
    isolated_branch: bool = False
    primary_branches: tuple[str, ...] = ("main", "master", "develop")
    secret_findings: int = 0
    dependency_risk: str = "unknown"
    extra: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyDecision:
    """Structured allow/deny result for audit logs and callers."""

    allowed: bool
    risk: str
    reason: str
    action: str
    branch: str
    head: str
    evidence: Mapping[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "risk": self.risk,
            "reason": self.reason,
            "action": self.action,
            "branch": self.branch,
            "head": self.head,
            "evidence": dict(self.evidence),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class GuardTowerPolicyEngine:
    """Default-deny repository policy engine for agentic code operations."""

    def decide(self, context: RepoActionContext) -> PolicyDecision:
        evidence = {
            "actor": context.actor,
            "command": list(context.command),
            "guard_lock_verified": context.guard_lock_verified,
            "gates_passed": context.gates_passed,
            "isolated_branch": context.isolated_branch,
            "secret_findings": context.secret_findings,
            "dependency_risk": context.dependency_risk,
            **dict(context.extra),
        }

        if context.secret_findings > 0:
            return self._deny(context, "critical", "secret findings block repository modification", evidence)

        if context.dependency_risk == "critical":
            return self._deny(context, "critical", "critical dependency risk blocks repository modification", evidence)

        if context.action in MODIFYING_ACTIONS:
            if not context.guard_lock_verified:
                return self._deny(context, "high", "verified guard lock is required", evidence)
            if not context.gates_passed:
                return self._deny(context, "high", "quality gates must pass before modification", evidence)
            if context.branch in context.primary_branches and not context.isolated_branch:
                return self._deny(context, "high", "direct modification on primary baseline is blocked", evidence)

        return PolicyDecision(
            allowed=True,
            risk="low",
            reason="policy passed",
            action=context.action,
            branch=context.branch,
            head=context.head,
            evidence=evidence,
        )

    @staticmethod
    def _deny(
        context: RepoActionContext,
        risk: str,
        reason: str,
        evidence: Mapping[str, object],
    ) -> PolicyDecision:
        return PolicyDecision(
            allowed=False,
            risk=risk,
            reason=reason,
            action=context.action,
            branch=context.branch,
            head=context.head,
            evidence=evidence,
        )


def build_context_from_command(
    *,
    actor: str,
    command: Sequence[str],
    branch: str,
    head: str,
    guard_lock_verified: bool,
    gates_passed: bool,
    isolated_branch: bool,
    secret_findings: int = 0,
    dependency_risk: str = "unknown",
) -> RepoActionContext:
    action = command[1] if len(command) > 1 and command[0] == "git" else (command[0] if command else "")
    return RepoActionContext(
        actor=actor,
        action=action,
        branch=branch,
        head=head,
        command=tuple(command),
        guard_lock_verified=guard_lock_verified,
        gates_passed=gates_passed,
        isolated_branch=isolated_branch,
        secret_findings=secret_findings,
        dependency_risk=dependency_risk,
    )
