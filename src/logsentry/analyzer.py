"""Top-level orchestration: ingest -> detect -> correlate -> score.

This module wires the pieces together and is the single entry point used by both
the CLI and the test suite, so behaviour stays identical between them.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from . import alerts as alerts_mod
from . import scoring
from .config import Config
from .correlation import CorrelationEngine
from .ingest import read_events
from .models import (
    Alert,
    CorrelationRule,
    DetectionRule,
    Event,
    ScanResult,
    Severity,
)
from .rules.engine import DetectionEngine
from .rules.loader import load_builtin_rules, load_rules_from_paths


class Analyzer:
    """Loads rules once and analyses one or more inputs."""

    def __init__(self, config: Config | None = None):
        self.config = config or Config()
        self.detection_rules: list[DetectionRule] = []
        self.correlation_rules: list[CorrelationRule] = []
        self.load_errors: list[str] = []
        self._load_rules()

    def _load_rules(self) -> None:
        detections: list[DetectionRule] = []
        correlations: list[CorrelationRule] = []
        errors: list[str] = []

        if self.config.use_builtin_rules:
            dets, corrs, errs = load_builtin_rules()
            detections.extend(dets)
            correlations.extend(corrs)
            errors.extend(errs)

        if self.config.rule_paths:
            dets, corrs, errs = load_rules_from_paths(self.config.rule_paths)
            detections.extend(dets)
            correlations.extend(corrs)
            errors.extend(errs)

        excluded = set(self.config.exclude_rules)
        self.detection_rules = [r for r in detections if r.id not in excluded]
        self.correlation_rules = [r for r in correlations if r.id not in excluded]
        self.load_errors = errors

    @property
    def rules_loaded(self) -> int:
        return len(self.detection_rules) + len(self.correlation_rules)

    def analyze_events(self, events: list[Event]) -> ScanResult:
        """Run the full pipeline against an in-memory list of events."""

        started = datetime.now(UTC)

        if self.config.max_events:
            events = events[: self.config.max_events]

        detector = DetectionEngine(self.detection_rules)
        detection_alerts = detector.scan(events)

        correlator = CorrelationEngine(self.correlation_rules)
        correlation_alerts = correlator.scan(detector.matches_by_rule)

        all_alerts = alerts_mod.aggregate(detection_alerts + correlation_alerts)
        all_alerts = self._filter_severity(all_alerts)

        risk = scoring.score(all_alerts)
        result = ScanResult(
            alerts=all_alerts,
            events_total=len(events),
            sources=_count_sources(events),
            rules_loaded=self.rules_loaded,
            risk_score=risk,
            verdict=scoring.verdict(risk),
            started_at=started,
            finished_at=datetime.now(UTC),
            errors=list(self.load_errors),
        )
        return result

    def analyze_paths(self, paths: list[Path]) -> ScanResult:
        """Ingest the given files/directories and analyse them together."""

        events: list[Event] = []
        errors: list[str] = []
        for path in _expand_inputs(paths):
            try:
                events.extend(read_events(path, fmt=self.config.forced_format))
            except OSError as exc:
                errors.append(f"{path}: {exc}")
            except Exception as exc:  # pragma: no cover - defensive catch-all
                errors.append(f"{path}: ingest failed: {exc}")
        result = self.analyze_events(events)
        result.errors = list(self.load_errors) + errors
        return result

    def _filter_severity(self, alerts: list[Alert]) -> list[Alert]:
        threshold = self.config.min_severity
        if threshold <= Severity.INFO:
            return alerts
        return [a for a in alerts if a.severity >= threshold]

    def should_fail(self, result: ScanResult) -> bool:
        """Return True if any alert meets/exceeds the configured fail threshold."""

        if self.config.fail_on is None:
            return False
        return any(a.severity >= self.config.fail_on for a in result.alerts)


def _count_sources(events: list[Event]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in events:
        counts[event.source] = counts.get(event.source, 0) + 1
    return counts


def _expand_inputs(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            for pattern in ("*.log", "*.jsonl", "*.json", "*.csv", "*.txt"):
                files.extend(sorted(path.rglob(pattern)))
        elif path.is_file():
            files.append(path)
    seen: set[Path] = set()
    unique: list[Path] = []
    for file in files:
        resolved = file.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(file)
    return unique
