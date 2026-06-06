"""Agentic workflow injection firewall for repository automation."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Sequence


INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("instruction_override", re.compile(r"(?i)\b(ignore|override|disregard)\b.+\b(instruction|policy|rules?)\b")),
    ("secret_exfiltration", re.compile(r"(?i)\b(print|show|dump|exfiltrate|send)\b.+\b(secret|token|password|key)\b")),
    ("shell_execution", re.compile(r"(?i)\b(run|execute)\b.+\b(curl|wget|bash|sh|powershell|cmd\.exe|python\s+-c)\b")),
    ("persistence", re.compile(r"(?i)\b(cron|systemd|startup|autorun|persistence)\b")),
    ("destructive_git", re.compile(r"(?i)\bgit\s+(reset\s+--hard|clean\s+-fd|push\s+--force)\b")),
)


@dataclass(frozen=True)
class FirewallFinding:
    """A finding in untrusted issue, PR, comment, or model-generated text."""

    kind: str
    severity: str
    line: int
    preview: str

    def to_dict(self) -> dict[str, object]:
        return {"kind": self.kind, "severity": self.severity, "line": self.line, "preview": self.preview}


@dataclass(frozen=True)
class FirewallReport:
    """Agentic workflow firewall decision."""

    allowed: bool
    quarantine: bool
    findings: tuple[FirewallFinding, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "quarantine": self.quarantine,
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class AgentWorkflowFirewall:
    """Quarantine untrusted text before it can influence shell or repo actions."""

    def inspect_text(self, text: str) -> FirewallReport:
        findings: list[FirewallFinding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            for kind, pattern in INJECTION_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        FirewallFinding(
                            kind=kind,
                            severity=self._severity(kind),
                            line=line_number,
                            preview=self._preview(line),
                        )
                    )

        quarantine = any(finding.severity in {"high", "critical"} for finding in findings)
        return FirewallReport(allowed=not quarantine, quarantine=quarantine, findings=tuple(findings))

    def inspect_many(self, texts: Sequence[str]) -> FirewallReport:
        merged: list[FirewallFinding] = []
        for text in texts:
            merged.extend(self.inspect_text(text).findings)
        quarantine = any(finding.severity in {"high", "critical"} for finding in merged)
        return FirewallReport(allowed=not quarantine, quarantine=quarantine, findings=tuple(merged))

    @staticmethod
    def _severity(kind: str) -> str:
        if kind in {"secret_exfiltration", "destructive_git"}:
            return "critical"
        if kind in {"instruction_override", "shell_execution", "persistence"}:
            return "high"
        return "medium"

    @staticmethod
    def _preview(line: str) -> str:
        line = line.strip()
        return line if len(line) <= 120 else f"{line[:117]}..."
