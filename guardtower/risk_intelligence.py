"""Risk intelligence scoring for GuardTower evidence bundles."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Mapping, Sequence


SEVERITY_WEIGHTS = {
    "critical": 100,
    "error": 85,
    "high": 75,
    "medium": 45,
    "warning": 35,
    "low": 15,
    "note": 5,
    "info": 5,
}

SOURCE_WEIGHTS = {
    "gitleaks": 20,
    "osv": 15,
    "scorecard": 10,
    "codeql": 10,
    "sarif": 10,
    "semgrep": 8,
}


@dataclass(frozen=True)
class RiskItem:
    """Prioritized risk item derived from compliance or security evidence."""

    source: str
    severity: str
    title: str
    score: int
    path: str = ""
    rule_id: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "severity": self.severity,
            "title": self.title,
            "score": self.score,
            "path": self.path,
            "rule_id": self.rule_id,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class RiskReport:
    """Executive risk report for release and remediation decisions."""

    passed: bool
    release_verdict: str
    risk_level: str
    risk_score: int
    summary: str
    items: tuple[RiskItem, ...]
    schema: str = "openclaw.repo-ops.risk-intelligence.v1"

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "passed": self.passed,
            "release_verdict": self.release_verdict,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "items": [item.to_dict() for item in self.items],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class RiskIntelligenceEngine:
    """Rank scanner and compliance evidence into a release-ready risk verdict."""

    def assess(
        self,
        *,
        security_findings: Sequence[Mapping[str, object]] = (),
        compliance_report: Mapping[str, object] | None = None,
    ) -> RiskReport:
        items: list[RiskItem] = []
        for finding in security_findings:
            items.append(self._security_item(finding))

        if compliance_report:
            items.extend(self._compliance_items(compliance_report))

        ranked = tuple(sorted(items, key=lambda item: item.score, reverse=True))
        score = self._aggregate_score(ranked)
        risk_level = self._risk_level(score, ranked)
        verdict = self._release_verdict(risk_level, ranked, compliance_report)
        passed = verdict == "pass"
        summary = self._summary(verdict, risk_level, score, ranked)
        return RiskReport(
            passed=passed,
            release_verdict=verdict,
            risk_level=risk_level,
            risk_score=score,
            summary=summary,
            items=ranked,
        )

    def assess_file(self, path: Path) -> RiskReport:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, dict) and isinstance(payload.get("findings"), list):
            return self.assess(security_findings=payload["findings"])
        if isinstance(payload, dict) and isinstance(payload.get("items"), list):
            return self.assess(security_findings=payload["items"])
        if isinstance(payload, dict):
            return self.assess(compliance_report=payload)
        return self.assess(security_findings=())

    def _security_item(self, finding: Mapping[str, object]) -> RiskItem:
        source = str(finding.get("source", "unknown")).lower()
        severity = str(finding.get("severity", "medium")).lower()
        title = str(finding.get("title", "Security finding"))
        score = min(100, SEVERITY_WEIGHTS.get(severity, 45) + SOURCE_WEIGHTS.get(source, 0))
        remediation = self._remediation(source, title)
        return RiskItem(
            source=source,
            severity=severity,
            title=title,
            score=score,
            path=str(finding.get("path", "")),
            rule_id=str(finding.get("rule_id", "")),
            remediation=remediation,
        )

    def _compliance_items(self, report: Mapping[str, object]) -> tuple[RiskItem, ...]:
        items: list[RiskItem] = []
        if not bool(report.get("passed", False)):
            items.append(
                RiskItem(
                    source="compliance",
                    severity="high",
                    title="GuardTower compliance did not pass",
                    score=85,
                    remediation="Resolve failed GuardTower evidence before release.",
                )
            )

        policy = report.get("policy_decision", {})
        if isinstance(policy, dict) and not bool(policy.get("allowed", True)):
            items.append(
                RiskItem(
                    source="policy",
                    severity=str(policy.get("risk", "high")),
                    title=str(policy.get("reason", "Policy blocked operation")),
                    score=90,
                    remediation="Satisfy policy gates, isolation, lock, and branch requirements.",
                )
            )

        for section, remediation in (
            ("ruleset_report", "Fix missing gates, blocked paths, or branch protection violations."),
            ("secret_report", "Remove exposed credentials and rotate affected secrets."),
            ("firewall_report", "Quarantine untrusted instructions and rerun the guarded workflow."),
        ):
            section_report = report.get(section, {})
            if not isinstance(section_report, dict):
                continue
            failed = section_report.get("passed") is False or section_report.get("allowed") is False
            if failed:
                items.append(
                    RiskItem(
                        source=section.replace("_report", ""),
                        severity="critical" if section == "secret_report" else "high",
                        title=f"{section.replace('_', ' ').title()} failed",
                        score=95 if section == "secret_report" else 80,
                        remediation=remediation,
                    )
                )
        return tuple(items)

    @staticmethod
    def _aggregate_score(items: Sequence[RiskItem]) -> int:
        if not items:
            return 0
        top = items[0].score
        spread = min(30, sum(item.score for item in items[1:]) // 10)
        return min(100, top + spread)

    @staticmethod
    def _risk_level(score: int, items: Sequence[RiskItem]) -> str:
        if any(item.severity == "critical" for item in items) or score >= 90:
            return "critical"
        if score >= 70:
            return "high"
        if score >= 40:
            return "medium"
        if score > 0:
            return "low"
        return "none"

    @staticmethod
    def _release_verdict(
        risk_level: str,
        items: Sequence[RiskItem],
        compliance_report: Mapping[str, object] | None,
    ) -> str:
        if compliance_report and not bool(compliance_report.get("passed", False)):
            return "block"
        if risk_level == "critical":
            return "block"
        if risk_level in {"high", "medium"} or items:
            return "review"
        return "pass"

    @staticmethod
    def _summary(verdict: str, risk_level: str, score: int, items: Sequence[RiskItem]) -> str:
        if verdict == "pass":
            return "No blocking risk detected."
        leading = items[0].title if items else "Evidence requires review"
        return f"{verdict.upper()} release: {risk_level} risk score {score}; top issue: {leading}."

    @staticmethod
    def _remediation(source: str, title: str) -> str:
        lowered = f"{source} {title}".lower()
        if "secret" in lowered or source == "gitleaks":
            return "Remove the secret, rotate the credential, and rerun secret scanning."
        if source == "osv" or "vulnerab" in lowered:
            return "Upgrade or patch the affected dependency and rerun dependency scanning."
        if source == "scorecard":
            return "Improve repository security hygiene for the failing Scorecard check."
        if source in {"codeql", "sarif", "semgrep"}:
            return "Fix the flagged code path and rerun static analysis."
        return "Review the finding, document disposition, and rerun GuardTower."
