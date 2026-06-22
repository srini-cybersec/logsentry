"""Core data models for LogSentry.

These dataclasses form the contract between the ingestion layer, the detection
and correlation engines, the scoring module, and the reporters. Everything is
plain ``dataclasses`` so the objects serialize cleanly to JSON and stay easy to
test.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


class Severity(enum.IntEnum):
    """Ordered severity levels.

    The integer ordering lets callers compare severities directly (e.g.
    ``finding.severity >= Severity.HIGH``) and drives the risk-score weights.
    """

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_name(cls, name: str) -> Severity:
        """Parse a severity from a case-insensitive name.

        Accepts the common Sigma synonyms (``informational``) as well as the
        canonical names. Unknown values fall back to :attr:`MEDIUM` so a typo in
        a rule never crashes the engine.
        """

        key = (name or "").strip().upper()
        synonyms = {
            "INFORMATIONAL": "INFO",
            "WARNING": "MEDIUM",
            "MED": "MEDIUM",
            "CRIT": "CRITICAL",
        }
        key = synonyms.get(key, key)
        try:
            return cls[key]
        except KeyError:
            return cls.MEDIUM

    @property
    def label(self) -> str:
        """Human-friendly label used in reports."""

        return self.name.capitalize()


@dataclass
class Event:
    """A single normalized log event.

    All ingested log lines are mapped onto this taxonomy so detection rules can
    reference vendor-neutral field names (``event.fields``) regardless of the
    original source format.
    """

    timestamp: datetime
    source: str
    raw: str
    fields: dict[str, Any] = field(default_factory=dict)
    line_no: int = 0
    origin: str = ""

    def get(self, key: str, default: Any = None) -> Any:
        """Case-insensitive field accessor.

        Sigma rules and real-world logs are inconsistent about casing
        (``EventID`` vs ``event_id``), so lookups tolerate either.
        """

        if key in self.fields:
            return self.fields[key]
        lowered = key.lower()
        for k, v in self.fields.items():
            if k.lower() == lowered:
                return v
        return default

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.astimezone(UTC).isoformat(),
            "source": self.source,
            "origin": self.origin,
            "line_no": self.line_no,
            "fields": self.fields,
            "raw": self.raw,
        }


@dataclass
class DetectionRule:
    """A Sigma-style event-level detection rule."""

    id: str
    title: str
    severity: Severity
    detection: dict[str, Any]
    condition: str
    description: str = ""
    logsource: dict[str, str] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    remediation: str = ""
    fields_of_interest: list[str] = field(default_factory=list)
    enabled: bool = True

    @property
    def kind(self) -> str:
        return "detection"


@dataclass
class CorrelationRule:
    """A stateful correlation rule that fires on aggregated behaviour.

    Examples: "5 failed logons for the same user within 60s" or "a successful
    logon for a user that previously brute-forced within the window".
    """

    id: str
    title: str
    severity: Severity
    correlation_type: str  # event_count | value_count | temporal_sequence
    group_by: list[str]
    timespan_seconds: int
    threshold: int = 0
    base_rules: list[str] = field(default_factory=list)
    count_field: str = ""
    ordered: bool = True
    description: str = ""
    tags: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    remediation: str = ""
    enabled: bool = True

    @property
    def kind(self) -> str:
        return "correlation"


@dataclass
class Alert:
    """An alert raised by either the detection or correlation engine."""

    rule_id: str
    title: str
    severity: Severity
    timestamp: datetime
    source: str
    message: str
    kind: str = "detection"
    mitre: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    entity: str = ""
    event_count: int = 1
    evidence: list[dict[str, Any]] = field(default_factory=list)
    # Populated by the aggregation pass.
    count: int = 1
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def dedup_key(self) -> tuple[str, str]:
        """Key used to collapse repeated alerts of the same rule + entity."""

        return (self.rule_id, self.entity)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "severity_level": int(self.severity),
            "kind": self.kind,
            "timestamp": self.timestamp.astimezone(UTC).isoformat(),
            "first_seen": (
                self.first_seen.astimezone(UTC).isoformat() if self.first_seen else None
            ),
            "last_seen": (
                self.last_seen.astimezone(UTC).isoformat() if self.last_seen else None
            ),
            "source": self.source,
            "entity": self.entity,
            "message": self.message,
            "count": self.count,
            "event_count": self.event_count,
            "mitre": self.mitre,
            "tags": self.tags,
            "remediation": self.remediation,
            "references": self.references,
            "evidence": self.evidence,
        }


@dataclass
class ScanResult:
    """The full result of analysing a set of inputs."""

    alerts: list[Alert] = field(default_factory=list)
    events_total: int = 0
    sources: dict[str, int] = field(default_factory=dict)
    rules_loaded: int = 0
    risk_score: int = 0
    verdict: str = "CLEAN"
    started_at: datetime | None = None
    finished_at: datetime | None = None
    errors: list[str] = field(default_factory=list)

    def severity_counts(self) -> dict[str, int]:
        counts = {s.label: 0 for s in Severity}
        for alert in self.alerts:
            counts[alert.severity.label] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "events_total": self.events_total,
                "sources": self.sources,
                "rules_loaded": self.rules_loaded,
                "alerts_total": len(self.alerts),
                "risk_score": self.risk_score,
                "verdict": self.verdict,
                "severity_counts": self.severity_counts(),
                "started_at": self.started_at.isoformat() if self.started_at else None,
                "finished_at": (
                    self.finished_at.isoformat() if self.finished_at else None
                ),
            },
            "alerts": [a.to_dict() for a in self.alerts],
            "errors": self.errors,
        }
