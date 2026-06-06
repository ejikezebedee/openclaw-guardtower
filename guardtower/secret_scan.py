"""Small masked secret scanning gate for guarded repository changes."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json
import re
from typing import Iterable, Sequence


SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----")),
    ("generic_api_key", re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{16,})")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
)


@dataclass(frozen=True)
class SecretFinding:
    """A masked secret-scan finding suitable for audit reports."""

    path: str
    line: int
    kind: str
    preview: str

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "line": self.line, "kind": self.kind, "preview": self.preview}


@dataclass(frozen=True)
class SecretScanReport:
    """Secret scanning outcome."""

    passed: bool
    findings: tuple[SecretFinding, ...]

    def to_dict(self) -> dict[str, object]:
        return {"passed": self.passed, "findings": [finding.to_dict() for finding in self.findings]}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class SecretScanner:
    """Dependency-free secret scanner for text files and staged snippets."""

    def scan_text(self, text: str, path: str = "<text>") -> SecretScanReport:
        findings: list[SecretFinding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            for kind, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        SecretFinding(
                            path=path,
                            line=line_number,
                            kind=kind,
                            preview=self._mask(line.strip()),
                        )
                    )
        return SecretScanReport(passed=not findings, findings=tuple(findings))

    def scan_files(self, paths: Iterable[Path]) -> SecretScanReport:
        findings: list[SecretFinding] = []
        for path in paths:
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            report = self.scan_text(text, path=path.as_posix())
            findings.extend(report.findings)
        return SecretScanReport(passed=not findings, findings=tuple(findings))

    @staticmethod
    def _mask(value: str) -> str:
        if len(value) <= 12:
            return "*" * len(value)
        return f"{value[:6]}...{value[-4:]}"


def merge_reports(reports: Sequence[SecretScanReport]) -> SecretScanReport:
    findings = tuple(finding for report in reports for finding in report.findings)
    return SecretScanReport(passed=not findings, findings=findings)
