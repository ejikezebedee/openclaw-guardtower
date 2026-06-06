"""Enterprise compliance report bundling for GuardTower Repo-Ops."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import time
from typing import Mapping, Sequence


@dataclass(frozen=True)
class ComplianceReport:
    """One portable report for policy, gate, secret, provenance, and adapter state."""

    repository: str
    branch: str
    head: str
    policy_decision: Mapping[str, object]
    ruleset_report: Mapping[str, object]
    secret_report: Mapping[str, object]
    provenance_digest: str
    adapter_report: Mapping[str, object] = field(default_factory=dict)
    firewall_report: Mapping[str, object] = field(default_factory=dict)
    risk_report: Mapping[str, object] = field(default_factory=dict)
    created_at_epoch: int = field(default_factory=lambda: int(time.time()))
    schema: str = "openclaw.repo-ops.compliance-report.v1"

    def passed(self) -> bool:
        return all(
            (
                bool(self.policy_decision.get("allowed")),
                bool(self.ruleset_report.get("passed")),
                bool(self.secret_report.get("passed")),
                bool(self.provenance_digest),
                bool(self.adapter_report.get("passed", True)),
                bool(self.firewall_report.get("allowed", True)),
                bool(self.risk_report.get("passed", True)),
            )
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "repository": self.repository,
            "branch": self.branch,
            "head": self.head,
            "created_at_epoch": self.created_at_epoch,
            "passed": self.passed(),
            "policy_decision": dict(self.policy_decision),
            "ruleset_report": dict(self.ruleset_report),
            "secret_report": dict(self.secret_report),
            "provenance_digest": self.provenance_digest,
            "adapter_report": dict(self.adapter_report),
            "firewall_report": dict(self.firewall_report),
            "risk_report": dict(self.risk_report),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


def summarize_reports(reports: Sequence[ComplianceReport]) -> dict[str, object]:
    """Summarize multiple repository compliance reports for dashboards."""

    total = len(reports)
    passed = sum(1 for report in reports if report.passed())
    return {
        "schema": "openclaw.repo-ops.compliance-summary.v1",
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "pass_rate": 1.0 if total == 0 else passed / total,
    }
