"""Heavyweight integration catalog for GuardTower Repo-Ops."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Mapping, Sequence


INLINE_SECRET_PATTERN = re.compile(
    r"(?i)(token|secret|password|api[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{12,}"
)


@dataclass(frozen=True)
class AdapterSpec:
    """Declarative adapter contract for an external enterprise integration."""

    name: str
    category: str
    purpose: str
    required_inputs: tuple[str, ...] = ()
    commands: tuple[tuple[str, ...], ...] = ()
    produces: tuple[str, ...] = ()
    approval_required: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "category": self.category,
            "purpose": self.purpose,
            "required_inputs": list(self.required_inputs),
            "commands": [list(command) for command in self.commands],
            "produces": list(self.produces),
            "approval_required": self.approval_required,
        }


@dataclass(frozen=True)
class AdapterCatalogReport:
    """Validation report for heavyweight adapter definitions."""

    passed: bool
    adapters: tuple[AdapterSpec, ...]
    findings: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "adapters": [adapter.to_dict() for adapter in self.adapters],
            "findings": list(self.findings),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class HeavyweightIntegrationCatalog:
    """Registry for powerful optional integrations around the trusted kernel."""

    def __init__(self, adapters: Sequence[AdapterSpec] | None = None) -> None:
        self.adapters = tuple(adapters or default_adapters())

    def validate(self) -> AdapterCatalogReport:
        findings: list[str] = []
        names: set[str] = set()

        for adapter in self.adapters:
            if adapter.name in names:
                findings.append(f"duplicate adapter name: {adapter.name}")
            names.add(adapter.name)

            if not adapter.name or not adapter.category or not adapter.purpose:
                findings.append(f"adapter is missing identity fields: {adapter.name or '<unnamed>'}")

            for command in adapter.commands:
                rendered = " ".join(command)
                if INLINE_SECRET_PATTERN.search(rendered):
                    findings.append(f"adapter command contains inline secret-like value: {adapter.name}")

        return AdapterCatalogReport(passed=not findings, adapters=self.adapters, findings=tuple(findings))

    def by_category(self) -> Mapping[str, tuple[AdapterSpec, ...]]:
        grouped: dict[str, list[AdapterSpec]] = {}
        for adapter in self.adapters:
            grouped.setdefault(adapter.category, []).append(adapter)
        return {category: tuple(items) for category, items in grouped.items()}


def default_adapters() -> tuple[AdapterSpec, ...]:
    """Enterprise adapters GuardTower can support without bloating the kernel."""

    return (
        AdapterSpec(
            name="github_rulesets",
            category="source_control",
            purpose="Mirror GitHub protected branch, required check, CODEOWNER, and merge-queue expectations.",
            required_inputs=("repository", "ruleset_json"),
            produces=("ruleset_report",),
        ),
        AdapterSpec(
            name="github_draft_pr",
            category="source_control",
            purpose="Create draft PRs only after policy, gate, secret, and provenance checks pass.",
            required_inputs=("repository", "draft_branch", "approval_id"),
            commands=(("gh", "pr", "create", "--draft"),),
            produces=("draft_pr_url",),
            approval_required=True,
        ),
        AdapterSpec(
            name="codeql",
            category="sast",
            purpose="Import CodeQL/SARIF findings into GuardTower policy decisions.",
            required_inputs=("sarif_path",),
            produces=("sast_report",),
        ),
        AdapterSpec(
            name="semgrep",
            category="sast",
            purpose="Run or import Semgrep JSON/SARIF findings for application-security gates.",
            commands=(("semgrep", "scan", "--json"),),
            produces=("sast_report",),
        ),
        AdapterSpec(
            name="gitleaks",
            category="secret_scanning",
            purpose="Run full repository or staged diff credential exposure checks.",
            commands=(("gitleaks", "detect", "--no-banner"),),
            produces=("secret_scan_report",),
        ),
        AdapterSpec(
            name="openssf_scorecard",
            category="supply_chain",
            purpose="Import OpenSSF Scorecard checks for open-source trust posture.",
            commands=(("scorecard", "--format", "json"),),
            produces=("scorecard_report",),
        ),
        AdapterSpec(
            name="slsa_provenance",
            category="supply_chain",
            purpose="Export SLSA-style provenance facts for guarded repo operations.",
            produces=("provenance_bundle",),
        ),
        AdapterSpec(
            name="sigstore_cosign",
            category="attestation",
            purpose="Optionally sign provenance bundles after approval.",
            commands=(("cosign", "attest"),),
            produces=("signed_attestation",),
            approval_required=True,
        ),
    )
