"""GitHub repository metadata checks for GuardTower."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json


@dataclass(frozen=True)
class GitHubRepoReport:
    """Local GitHub-readiness report for repository trust controls."""

    passed: bool
    findings: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {"passed": self.passed, "findings": list(self.findings)}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class GitHubMetadataAdapter:
    """Check local GitHub metadata before draft PR or ruleset work."""

    def inspect(self, repo_root: Path) -> GitHubRepoReport:
        findings: list[str] = []
        github_dir = repo_root / ".github"

        if not (repo_root / "CODEOWNERS").exists() and not (github_dir / "CODEOWNERS").exists():
            findings.append("CODEOWNERS file is missing")

        workflows = github_dir / "workflows"
        if not workflows.exists():
            findings.append("GitHub Actions workflow directory is missing")

        if not (repo_root / "SECURITY.md").exists() and not (github_dir / "SECURITY.md").exists():
            findings.append("SECURITY.md is missing")

        if not (repo_root / "CONTRIBUTING.md").exists() and not (github_dir / "CONTRIBUTING.md").exists():
            findings.append("CONTRIBUTING.md is missing")

        return GitHubRepoReport(passed=not findings, findings=tuple(findings))


def draft_pr_body(
    *,
    title: str,
    summary: str,
    compliance_passed: bool,
    provenance_digest: str,
    tests: tuple[str, ...],
) -> str:
    """Prepare a local draft PR body without publishing externally."""

    checks = "\n".join(f"- {item}" for item in tests) if tests else "- Not provided"
    return "\n".join(
        (
            f"# {title}",
            "",
            "## Summary",
            summary,
            "",
            "## GuardTower Evidence",
            f"- Compliance passed: {str(compliance_passed).lower()}",
            f"- Provenance digest: `{provenance_digest}`",
            "",
            "## Validation",
            checks,
            "",
            "Draft only. External PR creation remains approval-gated.",
        )
    )
