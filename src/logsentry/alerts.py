"""Alert post-processing: aggregation, deduplication and ordering.

Raw detection produces one alert per matching event, which is far too noisy for
an analyst. This module collapses alerts that share a ``(rule_id, entity)`` key
into a single alert carrying a hit ``count`` and a ``first_seen``/``last_seen``
window - exactly how a real SIEM presents repeated activity.
"""

from __future__ import annotations

from .models import Alert

_MAX_EVIDENCE = 5


def aggregate(alerts: list[Alert]) -> list[Alert]:
    """Collapse duplicate alerts and sort by severity then recency.

    Correlation alerts are already aggregates, but they still pass through dedup
    so an identical correlation hit is never listed twice.
    """

    merged: dict[tuple[str, str], Alert] = {}
    order: list[tuple[str, str]] = []

    for alert in alerts:
        key = alert.dedup_key()
        existing = merged.get(key)
        if existing is None:
            # Take a shallow copy so the input list is not mutated.
            merged[key] = _clone(alert)
            order.append(key)
            continue
        existing.count += 1
        existing.event_count += alert.event_count
        if alert.first_seen and (
            existing.first_seen is None or alert.first_seen < existing.first_seen
        ):
            existing.first_seen = alert.first_seen
        if alert.last_seen and (
            existing.last_seen is None or alert.last_seen > existing.last_seen
        ):
            existing.last_seen = alert.last_seen
            existing.timestamp = alert.last_seen
        if len(existing.evidence) < _MAX_EVIDENCE:
            existing.evidence.extend(alert.evidence)
            existing.evidence = existing.evidence[:_MAX_EVIDENCE]

    result = [merged[key] for key in order]
    result.sort(key=lambda a: (-int(a.severity), -(a.count), a.rule_id))
    return result


def _clone(alert: Alert) -> Alert:
    return Alert(
        rule_id=alert.rule_id,
        title=alert.title,
        severity=alert.severity,
        timestamp=alert.timestamp,
        source=alert.source,
        message=alert.message,
        kind=alert.kind,
        mitre=list(alert.mitre),
        tags=list(alert.tags),
        remediation=alert.remediation,
        references=list(alert.references),
        entity=alert.entity,
        event_count=alert.event_count,
        evidence=list(alert.evidence),
        count=alert.count,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
    )
