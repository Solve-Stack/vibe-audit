"""Core data models for vibe-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity levels ordered by criticality."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }[self]


@dataclass(frozen=True)
class Finding:
    """A single production-blocking or hygiene issue discovered during a scan."""

    rule_id: str
    category: str
    severity: Severity
    file: str
    line: int
    message: str
    remediation: str
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
            "snippet": self.snippet,
        }


@dataclass
class ScanResult:
    """Aggregated result of scanning a target repository."""

    target: str
    files_scanned: int
    duration_ms: float
    findings: list[Finding] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        high = sum(1 for f in self.findings if f.severity == Severity.HIGH)
        medium = sum(1 for f in self.findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in self.findings if f.severity == Severity.LOW)
        return {
            "total": len(self.findings),
            "high": high,
            "medium": medium,
            "low": low,
        }

    def should_fail(self, fail_on: str) -> bool:
        """Return True if findings meet or exceed the fail_on threshold."""
        threshold = fail_on.lower()
        if threshold == "none":
            return False
        threshold_rank = {
            "high": Severity.HIGH.rank,
            "medium": Severity.MEDIUM.rank,
            "low": Severity.LOW.rank,
        }[threshold]
        return any(f.severity.rank >= threshold_rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "duration_ms": round(self.duration_ms, 2),
            "summary": self.counts,
            "findings": [f.to_dict() for f in self.findings],
        }
