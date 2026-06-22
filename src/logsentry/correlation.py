"""Stateful correlation engine.

Where the detection engine answers "does this single event look bad?", the
correlation engine answers "does this *pattern* of events look bad?". It
consumes the per-rule match index produced by the detection engine and applies
sliding-window aggregation in three flavours:

* ``event_count``      - N matching events for the same entity within a window
                         (e.g. 5 failed logons in 60s -> brute force).
* ``value_count``      - N *distinct* values of a field for the same entity
                         within a window (e.g. one src_ip touching 20 distinct
                         ports -> port scan).
* ``temporal_sequence``- base rules observed in order within a window
                         (e.g. brute force *then* a successful logon).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .models import Alert, CorrelationRule, Event


class CorrelationEngine:
    """Evaluate correlation rules against the detection match index."""

    def __init__(self, rules: list[CorrelationRule]):
        self.rules = [rule for rule in rules if rule.enabled]

    def scan(self, matches_by_rule: dict[str, list[Event]]) -> list[Alert]:
        alerts: list[Alert] = []
        for rule in self.rules:
            handler = {
                "event_count": self._event_count,
                "value_count": self._value_count,
                "temporal_sequence": self._temporal_sequence,
            }.get(rule.correlation_type, self._event_count)
            alerts.extend(handler(rule, matches_by_rule))
        return alerts

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _gather(rule: CorrelationRule, idx: dict[str, list[Event]]) -> list[Event]:
        events: list[Event] = []
        for rule_id in rule.base_rules:
            events.extend(idx.get(rule_id, []))
        events.sort(key=lambda e: e.timestamp)
        return events

    @staticmethod
    def _group_key(rule: CorrelationRule, event: Event) -> tuple[str, ...]:
        return tuple(str(event.get(field, "")) for field in rule.group_by)

    @staticmethod
    def _entity(rule: CorrelationRule, key: tuple[str, ...]) -> str:
        return ", ".join(
            f"{field}={value}" for field, value in zip(rule.group_by, key, strict=False)
        )

    # -- correlation types -------------------------------------------------

    def _event_count(
        self, rule: CorrelationRule, idx: dict[str, list[Event]]
    ) -> list[Alert]:
        events = self._gather(rule, idx)
        grouped: dict[tuple[str, ...], list[Event]] = defaultdict(list)
        for event in events:
            grouped[self._group_key(rule, event)].append(event)

        threshold = max(rule.threshold, 1)
        window = timedelta(seconds=rule.timespan_seconds or 1)
        alerts: list[Alert] = []
        for key, bucket in grouped.items():
            burst = _sliding_window(bucket, window, threshold)
            if burst:
                alerts.append(
                    self._make_alert(
                        rule,
                        key,
                        burst,
                        f"{len(burst)} events in "
                        f"{rule.timespan_seconds}s (threshold {threshold})",
                    )
                )
        return alerts

    def _value_count(
        self, rule: CorrelationRule, idx: dict[str, list[Event]]
    ) -> list[Alert]:
        events = self._gather(rule, idx)
        grouped: dict[tuple[str, ...], list[Event]] = defaultdict(list)
        for event in events:
            grouped[self._group_key(rule, event)].append(event)

        threshold = max(rule.threshold, 1)
        window = timedelta(seconds=rule.timespan_seconds or 1)
        alerts: list[Alert] = []
        for key, bucket in grouped.items():
            burst = _sliding_window_distinct(
                bucket, window, threshold, rule.count_field
            )
            if burst:
                distinct = {e.get(rule.count_field) for e in burst}
                alerts.append(
                    self._make_alert(
                        rule,
                        key,
                        burst,
                        f"{len(distinct)} distinct {rule.count_field} values in "
                        f"{rule.timespan_seconds}s (threshold {threshold})",
                    )
                )
        return alerts

    def _temporal_sequence(
        self, rule: CorrelationRule, idx: dict[str, list[Event]]
    ) -> list[Alert]:
        if len(rule.base_rules) < 2:
            return []
        window = timedelta(seconds=rule.timespan_seconds or 1)
        # Per group key, collect the sorted timestamps of each stage.
        per_key_stage: dict[tuple[str, ...], list[list[Event]]] = defaultdict(
            lambda: [[] for _ in rule.base_rules]
        )
        for stage, rule_id in enumerate(rule.base_rules):
            for event in idx.get(rule_id, []):
                per_key_stage[self._group_key(rule, event)][stage].append(event)

        alerts: list[Alert] = []
        for key, stages in per_key_stage.items():
            chain = _find_sequence(stages, window, rule.ordered)
            if chain:
                alerts.append(
                    self._make_alert(
                        rule,
                        key,
                        chain,
                        "ordered sequence "
                        + " -> ".join(rule.base_rules)
                        + f" within {rule.timespan_seconds}s",
                    )
                )
        return alerts

    def _make_alert(
        self,
        rule: CorrelationRule,
        key: tuple[str, ...],
        events: list[Event],
        detail: str,
    ) -> Alert:
        events_sorted = sorted(events, key=lambda e: e.timestamp)
        entity = self._entity(rule, key)
        evidence = [
            {
                "timestamp": e.timestamp.isoformat(),
                "source": e.source,
                "line_no": e.line_no,
                "raw": e.raw[:300],
            }
            for e in events_sorted[:5]
        ]
        return Alert(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            timestamp=events_sorted[-1].timestamp,
            source=events_sorted[0].source,
            message=f"{rule.title}: {detail}",
            kind="correlation",
            mitre=rule.mitre,
            tags=rule.tags,
            remediation=rule.remediation,
            references=rule.references,
            entity=entity,
            event_count=len(events_sorted),
            evidence=evidence,
            count=1,
            first_seen=events_sorted[0].timestamp,
            last_seen=events_sorted[-1].timestamp,
        )


def _sliding_window(
    events: list[Event], window: timedelta, threshold: int
) -> list[Event]:
    """Return the first window (as an event list) reaching ``threshold`` hits."""

    left = 0
    for right in range(len(events)):
        while events[right].timestamp - events[left].timestamp > window:
            left += 1
        if right - left + 1 >= threshold:
            return events[left : right + 1]
    return []


def _sliding_window_distinct(
    events: list[Event], window: timedelta, threshold: int, field: str
) -> list[Event]:
    """Return the first window containing ``threshold`` distinct field values."""

    left = 0
    for right in range(len(events)):
        while events[right].timestamp - events[left].timestamp > window:
            left += 1
        window_events = events[left : right + 1]
        distinct = {e.get(field) for e in window_events if e.get(field) is not None}
        if len(distinct) >= threshold:
            return window_events
    return []


def _find_sequence(
    stages: list[list[Event]], window: timedelta, ordered: bool
) -> list[Event] | None:
    """Find one event per stage forming a sequence within ``window``.

    When ``ordered`` is true the timestamps must be non-decreasing across
    stages. The whole chain must span no more than ``window``.
    """

    if any(not stage for stage in stages):
        return None
    for stage in stages:
        stage.sort(key=lambda e: e.timestamp)

    chain: list[Event] = []
    last_ts = None
    for stage in stages:
        picked = None
        for event in stage:
            if ordered and last_ts is not None and event.timestamp < last_ts:
                continue
            picked = event
            break
        if picked is None:
            return None
        chain.append(picked)
        last_ts = picked.timestamp

    span = chain[-1].timestamp - chain[0].timestamp
    return chain if span <= window else None
