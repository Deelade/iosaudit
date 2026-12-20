"""Data models shared by the iosaudit modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class ConfigError(Exception):
    """Raised when a configuration file cannot be read or parsed."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class ConfigLine:
    """One indented command inside a configuration block."""

    line_no: int
    indent: int
    text: str


@dataclass(frozen=True)
class ConfigBlock:
    """One top-level command, with child lines for interface and line blocks."""

    kind: str
    header: str
    line_no: int
    lines: tuple[ConfigLine, ...] = ()


@dataclass(frozen=True)
class Config:
    """A parsed configuration file."""

    hostname: str | None = None
    blocks: tuple[ConfigBlock, ...] = ()
    label: str = "config"


@dataclass(frozen=True)
class Finding:
    """One rule hit inside one configuration file."""

    rule_id: str
    severity: str
    file: str
    line: int
    context: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "context": self.context,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ScanResult:
    """Result of scanning one file or a directory of configurations."""

    files_scanned: int
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
