"""Tests for alert aggregation and risk scoring."""

from __future__ import annotations

from datetime import UTC, datetime

from logsentry import alerts as alerts_mod
from logsentry import scoring
from logsentry.models import Alert, Severity


def _alert(rule_id, entity, sev=Severity.HIGH, ts=None, count=1):
    ts = ts or datetime(2026, 6, 22, 10, 0, 0, tzinfo=UTC)
    return Alert(
        rule_id=rule_id,
        title=rule_id,
        severity=sev,
        timestamp=ts,
        source="s",
        message="m",
        entity=entity,
        count=count,
        first_seen=ts,
        last_seen=ts,
    )


def test_aggregate_collapses_same_rule_entity():
    t1 = datetime(2026, 6, 22, 10, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 6, 22, 10, 5, 0, tzinfo=UTC)
    merged = alerts_mod.aggregate(
        [
            _alert("r", "user=bob", ts=t1),
            _alert("r", "user=bob", ts=t2),
        ]
    )
    assert len(merged) == 1
    assert merged[0].count == 2
    assert merged[0].first_seen == t1
    assert merged[0].last_seen == t2


def test_aggregate_keeps_distinct_entities():
    merged = alerts_mod.aggregate(
        [
            _alert("r", "user=bob"),
            _alert("r", "user=alice"),
        ]
    )
    assert len(merged) == 2


def test_aggregate_sorts_by_severity():
    merged = alerts_mod.aggregate(
        [
            _alert("low", "e1", sev=Severity.LOW),
            _alert("crit", "e2", sev=Severity.CRITICAL),
        ]
    )
    assert merged[0].rule_id == "crit"


def test_aggregate_does_not_mutate_input():
    original = _alert("r", "e")
    alerts_mod.aggregate([original, _alert("r", "e")])
    assert original.count == 1


def test_evidence_capped_during_aggregation():
    alerts = []
    for _ in range(10):
        a = _alert("r", "e")
        a.evidence = [{"x": 1}]
        alerts.append(a)
    merged = alerts_mod.aggregate(alerts)
    assert len(merged[0].evidence) <= 5


def test_score_clean_when_no_alerts():
    assert scoring.score([]) == 0
    assert scoring.verdict(0) == "CLEAN"


def test_score_critical_high():
    s = scoring.score([_alert("r", "e", sev=Severity.CRITICAL)])
    assert s >= 40
    assert scoring.verdict(s) in ("MODERATE", "HIGH_RISK", "CRITICAL")


def test_score_is_capped_at_100():
    many = [_alert(f"r{i}", f"e{i}", sev=Severity.CRITICAL) for i in range(20)]
    assert scoring.score(many) == 100


def test_low_severity_flood_is_capped():
    many = [_alert(f"r{i}", f"e{i}", sev=Severity.LOW) for i in range(100)]
    # Low cap is 20, so verdict stays at most LOW_RISK.
    assert scoring.score(many) <= 20


def test_verdict_thresholds():
    assert scoring.verdict(80) == "CRITICAL"
    assert scoring.verdict(55) == "HIGH_RISK"
    assert scoring.verdict(25) == "MODERATE"
    assert scoring.verdict(5) == "LOW_RISK"


def test_info_alerts_score_zero():
    assert scoring.score([_alert("r", "e", sev=Severity.INFO)]) == 0
