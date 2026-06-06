"""Parsers for heavyweight security engine outputs."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Mapping


@dataclass(frozen=True)
class SecurityFinding:
    """Normalized security finding from CodeQL, Semgrep, Gitleaks, OSV, or Scorecard."""

    source: str
    severity: str
    title: str
    path: str = ""
    rule_id: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "severity": self.severity,
            "title": self.title,
            "path": self.path,
            "rule_id": self.rule_id,
        }


@dataclass(frozen=True)
class SecurityReport:
    """Normalized security parser report."""

    source: str
    passed: bool
    findings: tuple[SecurityFinding, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "passed": self.passed,
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class SecurityOutputParser:
    """Normalize common security tool JSON formats without requiring the tools."""

    def parse_file(self, path: Path, source: str) -> SecurityReport:
        return self.parse_json(json.loads(path.read_text(encoding="utf-8")), source=source)

    def parse_json(self, payload: Mapping[str, object], source: str) -> SecurityReport:
        source = source.lower()
        if source in {"codeql", "sarif", "semgrep-sarif"}:
            return self._parse_sarif(payload, source=source)
        if source == "semgrep":
            return self._parse_semgrep(payload)
        if source == "gitleaks":
            return self._parse_gitleaks(payload)
        if source == "osv":
            return self._parse_osv(payload)
        if source == "scorecard":
            return self._parse_scorecard(payload)
        return SecurityReport(source=source, passed=False, findings=(SecurityFinding(source, "medium", "unknown report type"),))

    def _parse_sarif(self, payload: Mapping[str, object], source: str) -> SecurityReport:
        findings: list[SecurityFinding] = []
        for run in payload.get("runs", []) if isinstance(payload.get("runs"), list) else []:
            if not isinstance(run, dict):
                continue
            for result in run.get("results", []) if isinstance(run.get("results"), list) else []:
                if not isinstance(result, dict):
                    continue
                locations = result.get("locations") if isinstance(result.get("locations"), list) else []
                path = ""
                if locations and isinstance(locations[0], dict):
                    physical = locations[0].get("physicalLocation", {})
                    if isinstance(physical, dict):
                        artifact = physical.get("artifactLocation", {})
                        if isinstance(artifact, dict):
                            path = str(artifact.get("uri", ""))
                message = result.get("message", {})
                title = str(message.get("text", "SARIF finding")) if isinstance(message, dict) else "SARIF finding"
                findings.append(
                    SecurityFinding(
                        source=source,
                        severity=str(result.get("level", "warning")),
                        title=title,
                        path=path,
                        rule_id=str(result.get("ruleId", "")),
                    )
                )
        return SecurityReport(source=source, passed=not findings, findings=tuple(findings))

    def _parse_semgrep(self, payload: Mapping[str, object]) -> SecurityReport:
        findings = tuple(
            SecurityFinding(
                source="semgrep",
                severity=str(item.get("extra", {}).get("severity", "warning")).lower() if isinstance(item, dict) else "warning",
                title=str(item.get("extra", {}).get("message", "Semgrep finding")) if isinstance(item, dict) else "Semgrep finding",
                path=str(item.get("path", "")) if isinstance(item, dict) else "",
                rule_id=str(item.get("check_id", "")) if isinstance(item, dict) else "",
            )
            for item in payload.get("results", [])
            if isinstance(item, dict)
        )
        return SecurityReport(source="semgrep", passed=not findings, findings=findings)

    def _parse_gitleaks(self, payload: Mapping[str, object]) -> SecurityReport:
        items = payload.get("findings", payload.get("results", []))
        findings = tuple(
            SecurityFinding(
                source="gitleaks",
                severity="critical",
                title=str(item.get("Description", item.get("description", "Secret finding"))) if isinstance(item, dict) else "Secret finding",
                path=str(item.get("File", item.get("file", ""))) if isinstance(item, dict) else "",
                rule_id=str(item.get("RuleID", item.get("rule_id", ""))) if isinstance(item, dict) else "",
            )
            for item in items
            if isinstance(item, dict)
        )
        return SecurityReport(source="gitleaks", passed=not findings, findings=findings)

    def _parse_osv(self, payload: Mapping[str, object]) -> SecurityReport:
        vulns = payload.get("vulns", [])
        findings = tuple(
            SecurityFinding(
                source="osv",
                severity="high",
                title=str(item.get("summary", item.get("id", "OSV vulnerability"))) if isinstance(item, dict) else "OSV vulnerability",
                rule_id=str(item.get("id", "")) if isinstance(item, dict) else "",
            )
            for item in vulns
            if isinstance(item, dict)
        )
        return SecurityReport(source="osv", passed=not findings, findings=findings)

    def _parse_scorecard(self, payload: Mapping[str, object]) -> SecurityReport:
        findings: list[SecurityFinding] = []
        for check in payload.get("checks", []) if isinstance(payload.get("checks"), list) else []:
            if not isinstance(check, dict):
                continue
            score = check.get("score")
            if isinstance(score, (int, float)) and score < 7:
                findings.append(
                    SecurityFinding(
                        source="scorecard",
                        severity="medium" if score >= 4 else "high",
                        title=f"Low Scorecard check: {check.get('name', 'unknown')}",
                        rule_id=str(check.get("name", "")),
                    )
                )
        return SecurityReport(source="scorecard", passed=not findings, findings=tuple(findings))
