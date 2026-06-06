"""Local mirror of repository rulesets for pre-GitHub enforcement."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import json
from pathlib import Path
from typing import Mapping, Sequence


@dataclass(frozen=True)
class Ruleset:
    """Portable repository ruleset understood by GuardTower."""

    protected_branches: tuple[str, ...] = ("main", "master")
    required_gates: tuple[str, ...] = ()
    blocked_path_globs: tuple[str, ...] = ()
    require_isolated_branch: bool = True
    require_secret_scan: bool = True
    require_provenance: bool = True

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> "Ruleset":
        return cls(
            protected_branches=tuple(str(item) for item in value.get("protected_branches", ("main", "master"))),
            required_gates=tuple(str(item) for item in value.get("required_gates", ())),
            blocked_path_globs=tuple(str(item) for item in value.get("blocked_path_globs", ())),
            require_isolated_branch=bool(value.get("require_isolated_branch", True)),
            require_secret_scan=bool(value.get("require_secret_scan", True)),
            require_provenance=bool(value.get("require_provenance", True)),
        )

    @classmethod
    def from_file(cls, path: Path) -> "Ruleset":
        return cls.from_mapping(json.loads(path.read_text(encoding="utf-8")))


@dataclass(frozen=True)
class RulesetFinding:
    """Ruleset validation finding."""

    severity: str
    reason: str
    evidence: Mapping[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {"severity": self.severity, "reason": self.reason, "evidence": dict(self.evidence)}


@dataclass(frozen=True)
class RulesetReport:
    """Validation report for local repository rules."""

    passed: bool
    findings: tuple[RulesetFinding, ...]

    def to_dict(self) -> dict[str, object]:
        return {"passed": self.passed, "findings": [finding.to_dict() for finding in self.findings]}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class RulesetMirror:
    """Validate candidate operations against a local GitHub-like ruleset."""

    def __init__(self, ruleset: Ruleset) -> None:
        self.ruleset = ruleset

    def validate(
        self,
        *,
        branch: str,
        changed_paths: Sequence[str],
        passed_gates: Sequence[str],
        isolated_branch: bool,
        secret_scan_passed: bool,
        provenance_ready: bool,
    ) -> RulesetReport:
        findings: list[RulesetFinding] = []

        if self.ruleset.require_isolated_branch and branch in self.ruleset.protected_branches and not isolated_branch:
            findings.append(
                RulesetFinding(
                    severity="high",
                    reason="protected branch requires isolated draft branch",
                    evidence={"branch": branch},
                )
            )

        missing_gates = sorted(set(self.ruleset.required_gates) - set(passed_gates))
        if missing_gates:
            findings.append(
                RulesetFinding(
                    severity="high",
                    reason="required quality gates are missing",
                    evidence={"missing_gates": missing_gates},
                )
            )

        blocked_paths = [
            path
            for path in changed_paths
            for pattern in self.ruleset.blocked_path_globs
            if fnmatch.fnmatch(path, pattern)
        ]
        if blocked_paths:
            findings.append(
                RulesetFinding(
                    severity="critical",
                    reason="candidate touches blocked paths",
                    evidence={"paths": sorted(set(blocked_paths))},
                )
            )

        if self.ruleset.require_secret_scan and not secret_scan_passed:
            findings.append(RulesetFinding(severity="critical", reason="secret scan must pass"))

        if self.ruleset.require_provenance and not provenance_ready:
            findings.append(RulesetFinding(severity="medium", reason="provenance bundle is required"))

        return RulesetReport(passed=not findings, findings=tuple(findings))
