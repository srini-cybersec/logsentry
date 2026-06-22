"""The event-level detection engine.

Given a set of :class:`DetectionRule` objects, evaluate each rule against each
event and emit an :class:`Alert` per match. The engine also records, per rule
id, the events that matched - this index is what the correlation engine consumes
to build aggregate alerts.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from ..models import Alert, DetectionRule, Event
from .matcher import ConditionError, ConditionEvaluator, match_selection

# Cap how many raw events we attach to a single alert as evidence so a noisy
# rule can never blow up memory or report size.
_MAX_EVIDENCE = 5


class CompiledRule:
    """A detection rule with its condition pre-compiled for repeated use."""

    __slots__ = ("rule", "_evaluator", "_selection_names")

    def __init__(self, rule: DetectionRule):
        self.rule = rule
        self._evaluator = ConditionEvaluator(rule.condition)
        self._selection_names = list(rule.detection.keys())

    def matches(self, event: Event) -> bool:
        results = {
            name: match_selection(event, definition)
            for name, definition in self.rule.detection.items()
        }
        try:
            return self._evaluator.evaluate(results)
        except ConditionError:
            return False


class DetectionEngine:
    """Compile rules once, then scan many events."""

    def __init__(self, rules: Iterable[DetectionRule]):
        self.compiled: list[CompiledRule] = [
            CompiledRule(rule) for rule in rules if rule.enabled
        ]
        # rule_id -> events that matched (used by the correlation engine).
        self.matches_by_rule: dict[str, list[Event]] = defaultdict(list)

    def scan(self, events: Iterable[Event]) -> list[Alert]:
        """Evaluate every compiled rule against every event.

        Returns one alert per (rule, matching event). Repeated alerts are
        collapsed later by :func:`logsentry.alerts.aggregate`.
        """

        alerts: list[Alert] = []
        materialized = list(events)
        for compiled in self.compiled:
            rule = compiled.rule
            for event in materialized:
                if not compiled.matches(event):
                    continue
                self.matches_by_rule[rule.id].append(event)
                alerts.append(self._build_alert(rule, event))
        return alerts

    @staticmethod
    def _build_alert(rule: DetectionRule, event: Event) -> Alert:
        entity = _derive_entity(rule, event)
        evidence = [_evidence(event, rule)]
        message = rule.title
        if entity:
            message = f"{rule.title} (entity: {entity})"
        return Alert(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            timestamp=event.timestamp,
            source=event.source,
            message=message,
            kind="detection",
            mitre=rule.mitre,
            tags=rule.tags,
            remediation=rule.remediation,
            references=rule.references,
            entity=entity,
            evidence=evidence,
            first_seen=event.timestamp,
            last_seen=event.timestamp,
        )


def _derive_entity(rule: DetectionRule, event: Event) -> str:
    """Pick a representative entity for grouping/dedup.

    Prefers the rule's declared ``fields`` of interest, then common identity
    fields. The entity drives alert aggregation so repeated hits for the same
    actor collapse into a single alert with a count.
    """

    for field in rule.fields_of_interest:
        value = event.get(field)
        if value not in (None, ""):
            return f"{field}={value}"
    for field in ("user", "src_ip", "host", "process"):
        value = event.get(field)
        if value not in (None, ""):
            return f"{field}={value}"
    return ""


def _evidence(event: Event, rule: DetectionRule) -> dict[str, object]:
    interesting = rule.fields_of_interest or [
        "user",
        "src_ip",
        "dst_ip",
        "event_id",
        "command_line",
        "process",
    ]
    snapshot = {f: event.get(f) for f in interesting if event.get(f) not in (None, "")}
    return {
        "timestamp": event.timestamp.isoformat(),
        "source": event.source,
        "line_no": event.line_no,
        "fields": snapshot,
        "raw": event.raw[:500],
    }


def truncate_evidence(alert: Alert) -> None:
    """Keep at most ``_MAX_EVIDENCE`` evidence rows on an alert."""

    if len(alert.evidence) > _MAX_EVIDENCE:
        alert.evidence = alert.evidence[:_MAX_EVIDENCE]
