"""Tests for the detection engine."""

from __future__ import annotations

from logsentry.models import DetectionRule, Severity
from logsentry.rules.engine import DetectionEngine, truncate_evidence
from tests.conftest import make_event


def _rule(**kw):
    defaults = {
        "id": "r",
        "title": "Rule",
        "severity": Severity.HIGH,
        "detection": {"selection": {"event_id": 4625}},
        "condition": "selection",
        "fields_of_interest": ["user", "src_ip"],
    }
    defaults.update(kw)
    return DetectionRule(**defaults)


def test_engine_matches_and_builds_alert():
    engine = DetectionEngine([_rule()])
    events = [make_event("2026-06-22T10:00:00Z", event_id=4625, user="bob")]
    alerts = engine.scan(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "r"
    assert alerts[0].entity == "user=bob"
    assert engine.matches_by_rule["r"]


def test_engine_no_match():
    engine = DetectionEngine([_rule()])
    alerts = engine.scan([make_event("2026-06-22T10:00:00Z", event_id=4624)])
    assert alerts == []


def test_disabled_rule_skipped():
    engine = DetectionEngine([_rule(enabled=False)])
    assert engine.compiled == []


def test_entity_falls_back_to_common_fields():
    rule = _rule(fields_of_interest=[])
    engine = DetectionEngine([rule])
    events = [make_event("2026-06-22T10:00:00Z", event_id=4625, src_ip="1.2.3.4")]
    alerts = engine.scan(events)
    assert alerts[0].entity == "src_ip=1.2.3.4"


def test_evidence_snapshot_contains_fields():
    engine = DetectionEngine([_rule()])
    events = [make_event("2026-06-22T10:00:00Z", event_id=4625, user="bob")]
    alerts = engine.scan(events)
    assert alerts[0].evidence[0]["fields"]["user"] == "bob"


def test_bad_condition_yields_no_match():
    rule = _rule(condition="selection and (")
    engine = DetectionEngine([rule])
    alerts = engine.scan([make_event("2026-06-22T10:00:00Z", event_id=4625)])
    assert alerts == []


def test_truncate_evidence():
    rule = _rule()
    engine = DetectionEngine([rule])
    alert = engine.scan([make_event("2026-06-22T10:00:00Z", event_id=4625)])[0]
    alert.evidence = [{"i": i} for i in range(20)]
    truncate_evidence(alert)
    assert len(alert.evidence) == 5
