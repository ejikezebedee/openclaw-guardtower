"""End-to-end GuardTower control flow."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import json
from typing import Mapping, Sequence

from .agent_firewall import AgentWorkflowFirewall
from .compliance_report import ComplianceReport
from .enterprise_adapters import HeavyweightIntegrationCatalog
from .policy_engine import GuardTowerPolicyEngine, RepoActionContext
from .provenance import ProvenanceRecord
from .risk_intelligence import RiskIntelligenceEngine
from .ruleset_mirror import Ruleset, RulesetMirror
from .secret_scan import SecretScanner


@dataclass(frozen=True)
class ControlConfig:
    """Configuration for one GuardTower control pass."""

    repository: str
    actor: str
    action: str
    branch: str
    head: str
    changed_paths: tuple[str, ...] = ()
    scan_paths: tuple[Path, ...] = ()
    untrusted_texts: tuple[str, ...] = ()
    passed_gates: tuple[str, ...] = ()
    isolated_branch: bool = False
    guard_lock_verified: bool = False
    dependency_risk: str = "unknown"
    ruleset: Ruleset = field(default_factory=Ruleset)


@dataclass(frozen=True)
class ControlResult:
    """Serializable result for a complete GuardTower control pass."""

    compliance: ComplianceReport
    provenance: ProvenanceRecord

    def to_dict(self) -> dict[str, object]:
        return {
            "compliance": self.compliance.to_dict(),
            "provenance": self.provenance.to_dict(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class GuardTowerControl:
    """Coordinate policy, scan, ruleset, provenance, firewall, and adapters."""

    def run(self, config: ControlConfig) -> ControlResult:
        secret_report = SecretScanner().scan_files(config.scan_paths)
        firewall_report = AgentWorkflowFirewall().inspect_many(config.untrusted_texts)
        ruleset_report = RulesetMirror(config.ruleset).validate(
            branch=config.branch,
            changed_paths=config.changed_paths,
            passed_gates=config.passed_gates,
            isolated_branch=config.isolated_branch,
            secret_scan_passed=secret_report.passed,
            provenance_ready=True,
        )
        adapter_report = HeavyweightIntegrationCatalog().validate()
        policy_decision = GuardTowerPolicyEngine().decide(
            RepoActionContext(
                actor=config.actor,
                action=config.action,
                branch=config.branch,
                head=config.head,
                guard_lock_verified=config.guard_lock_verified,
                gates_passed=bool(config.passed_gates),
                isolated_branch=config.isolated_branch,
                secret_findings=len(secret_report.findings),
                dependency_risk=config.dependency_risk,
                extra={
                    "ruleset_passed": ruleset_report.passed,
                    "firewall_allowed": firewall_report.allowed,
                    "adapter_catalog_passed": adapter_report.passed,
                },
            )
        )
        provenance = ProvenanceRecord(
            project="PROJ-038",
            actor=config.actor,
            action=config.action,
            branch=config.branch,
            base_head=config.head,
            final_head=config.head,
            decision=policy_decision.to_dict(),
            gates=tuple({"name": gate, "passed": True} for gate in config.passed_gates),
        )
        compliance_without_risk = ComplianceReport(
            repository=config.repository,
            branch=config.branch,
            head=config.head,
            policy_decision=policy_decision.to_dict(),
            ruleset_report=ruleset_report.to_dict(),
            secret_report=secret_report.to_dict(),
            provenance_digest=provenance.digest(),
            adapter_report=adapter_report.to_dict(),
            firewall_report=firewall_report.to_dict(),
        )
        risk_report = RiskIntelligenceEngine().assess(
            compliance_report=compliance_without_risk.to_dict(),
        )
        compliance = ComplianceReport(
            repository=config.repository,
            branch=config.branch,
            head=config.head,
            policy_decision=policy_decision.to_dict(),
            ruleset_report=ruleset_report.to_dict(),
            secret_report=secret_report.to_dict(),
            provenance_digest=provenance.digest(),
            adapter_report=adapter_report.to_dict(),
            firewall_report=firewall_report.to_dict(),
            risk_report=risk_report.to_dict(),
        )
        return ControlResult(compliance=compliance, provenance=provenance)


def result_summary(result: ControlResult) -> Mapping[str, object]:
    compliance = result.compliance.to_dict()
    return {
        "passed": compliance["passed"],
        "policy_allowed": compliance["policy_decision"]["allowed"],
        "ruleset_passed": compliance["ruleset_report"]["passed"],
        "secret_scan_passed": compliance["secret_report"]["passed"],
        "risk_verdict": compliance["risk_report"].get("release_verdict", "pass"),
        "provenance_digest": compliance["provenance_digest"],
    }
