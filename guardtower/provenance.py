"""Provenance records for GuardTower repository decisions."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import json
import time
from typing import Mapping, Sequence


@dataclass(frozen=True)
class ProvenanceRecord:
    """Portable evidence bundle for one guarded repository operation."""

    project: str
    actor: str
    action: str
    branch: str
    base_head: str
    final_head: str
    decision: Mapping[str, object]
    gates: Sequence[Mapping[str, object]] = ()
    artifacts: Sequence[Mapping[str, object]] = ()
    created_at_epoch: int = field(default_factory=lambda: int(time.time()))
    schema: str = "openclaw.repo-ops.provenance.v1"

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "project": self.project,
            "actor": self.actor,
            "action": self.action,
            "branch": self.branch,
            "base_head": self.base_head,
            "final_head": self.final_head,
            "created_at_epoch": self.created_at_epoch,
            "decision": dict(self.decision),
            "gates": [dict(gate) for gate in self.gates],
            "artifacts": [dict(artifact) for artifact in self.artifacts],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    def digest(self) -> str:
        encoded = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def write_bundle(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = self.to_dict()
        payload["bundle_sha256"] = self.digest()
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return path


def file_artifact(path: Path, label: str = "") -> dict[str, object]:
    """Create a non-secret artifact digest for provenance records."""

    data = path.read_bytes()
    return {
        "label": label or path.name,
        "path": path.as_posix(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }
