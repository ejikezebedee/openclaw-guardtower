"""Buyer-facing Markdown reports for GuardTower."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence


@dataclass(frozen=True)
class MarkdownReport:
    """Rendered Markdown report."""

    title: str
    body: str


class GuardTowerReportRenderer:
    """Render enterprise-readable reports from GuardTower evidence."""

    def render_compliance(self, report: Mapping[str, object], security_findings: Sequence[Mapping[str, object]] = ()) -> MarkdownReport:
        passed = report.get("passed", False)
        title = "GuardTower Compliance Report"
        lines = [
            f"# {title}",
            "",
            "## Executive Summary",
            f"- Overall status: {'PASS' if passed else 'BLOCKED'}",
            f"- Repository: `{report.get('repository', '')}`",
            f"- Branch: `{report.get('branch', '')}`",
            f"- Head: `{report.get('head', '')}`",
            "",
            "## Evidence",
            f"- Policy allowed: `{self._nested(report, 'policy_decision', 'allowed')}`",
            f"- Ruleset passed: `{self._nested(report, 'ruleset_report', 'passed')}`",
            f"- Secret scan passed: `{self._nested(report, 'secret_report', 'passed')}`",
            f"- Firewall allowed: `{self._nested(report, 'firewall_report', 'allowed')}`",
            f"- Risk verdict: `{self._nested(report, 'risk_report', 'release_verdict')}`",
            f"- Risk score: `{self._nested(report, 'risk_report', 'risk_score')}`",
            f"- Provenance digest: `{report.get('provenance_digest', '')}`",
            "",
            "## Security Findings",
        ]
        if security_findings:
            lines.extend(
                f"- {finding.get('source', 'unknown')}: {finding.get('severity', 'unknown')} - {finding.get('title', '')}"
                for finding in security_findings
            )
        else:
            lines.append("- No normalized security findings attached.")

        lines.extend(
            [
                "",
                "## Remediation Checklist",
                "- Resolve blocked policy decisions.",
                "- Pass required quality gates.",
                "- Remove or rotate any exposed credentials.",
                "- Keep candidate changes in isolated draft branches.",
                "- Regenerate provenance after changes.",
                "- Clear or formally accept all risk intelligence findings.",
            ]
        )
        return MarkdownReport(title=title, body="\n".join(lines) + "\n")

    @staticmethod
    def _nested(report: Mapping[str, object], section: str, key: str) -> object:
        value = report.get(section, {})
        if isinstance(value, dict):
            return value.get(key, "")
        return ""
