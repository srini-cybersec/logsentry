"""Tests for the correlation engine."""

from __future__ import annotations

from logsentry.correlation import CorrelationEngine
from logsentry.models import CorrelationRule, Severity
from tests.conftest import make_event


def _events_seconds(rule_id_events):
    return rule_id_events


def test_event_count_fires_at_threshold():
    rule = CorrelationRule(
        id="bf",
        title="brute force",
        severity=Severity.HIGH,
        correlation_type="event_count",
        group_by=["src_ip"],
        timespan_seconds=60,
        threshold=3,
        base_rules=["failed"],
    )
    idx = {
        "failed": [
            make_event("2026-06-22T10:00:00Z", src_ip="1.1.1.1"),
            make_event("2026-06-22T10:00:10Z", src_ip="1.1.1.1"),
            make_event("2026-06-22T10:00:20Z", src_ip="1.1.1.1"),
        ]
    }
    alerts = CorrelationEngine([rule]).scan(idx)
    assert len(alerts) == 1
    assert alerts[0].entity == "src_ip=1.1.1.1"
    assert alerts[0].event_count == 3


def test_event_count_below_threshold_silent():
    rule = CorrelationRule(
        id="bf",
        title="bf",
        severity=Severity.HIGH,
        correlation_type="event_count",
        group_by=["src_ip"],
        timespan_seconds=60,
        threshold=5,
        base_rules=["failed"],
    )
    idx = {"failed": [make_event("2026-06-22T10:00:00Z", src_ip="1.1.1.1")]}
    assert CorrelationEngine([rule]).scan(idx) == []


def test_event_count_window_respected():
    # 3 events but spread over 200s with a 60s window -> never 3 in window.
    rule = CorrelationRule(
        id="bf",
        title="bf",
        severity=Severity.HIGH,
        correlation_type="event_count",
        group_by=["src_ip"],
        timespan_seconds=60,
        threshold=3,
        base_rules=["failed"],
    )
    idx = {
        "failed": [
            make_event("2026-06-22T10:00:00Z", src_ip="1.1.1.1"),
            make_event("2026-06-22T10:01:30Z", src_ip="1.1.1.1"),
            make_event("2026-06-22T10:03:00Z", src_ip="1.1.1.1"),
        ]
    }
    assert CorrelationEngine([rule]).scan(idx) == []


def test_value_count_distinct():
    rule = CorrelationRule(
        id="scan",
        title="port scan",
        severity=Severity.MEDIUM,
        correlation_type="value_count",
        group_by=["src_ip"],
        timespan_seconds=60,
        threshold=3,
        base_rules=["hit"],
        count_field="port",
    )
    idx = {
        "hit": [
            make_event("2026-06-22T10:00:00Z", src_ip="9.9.9.9", port=22),
            make_event("2026-06-22T10:00:05Z", src_ip="9.9.9.9", port=80),
            make_event("2026-06-22T10:00:10Z", src_ip="9.9.9.9", port=443),
        ]
    }
    alerts = CorrelationEngine([rule]).scan(idx)
    assert len(alerts) == 1
    assert "distinct" in alerts[0].message


def test_value_count_same_value_not_counted():
    rule = CorrelationRule(
        id="scan",
        title="scan",
        severity=Severity.MEDIUM,
        correlation_type="value_count",
        group_by=["src_ip"],
        timespan_seconds=60,
        threshold=3,
        base_rules=["hit"],
        count_field="port",
    )
    idx = {
        "hit": [
            make_event("2026-06-22T10:00:00Z", src_ip="9.9.9.9", port=22),
            make_event("2026-06-22T10:00:05Z", src_ip="9.9.9.9", port=22),
        ]
    }
    assert CorrelationEngine([rule]).scan(idx) == []


def test_temporal_sequence_in_order():
    rule = CorrelationRule(
        id="seq",
        title="bf then success",
        severity=Severity.CRITICAL,
        correlation_type="temporal_sequence",
        group_by=["src_ip"],
        timespan_seconds=300,
        base_rules=["failed", "success"],
        ordered=True,
    )
    idx = {
        "failed": [make_event("2026-06-22T10:00:00Z", src_ip="2.2.2.2")],
        "success": [make_event("2026-06-22T10:01:00Z", src_ip="2.2.2.2")],
    }
    alerts = CorrelationEngine([rule]).scan(idx)
    assert len(alerts) == 1
    assert alerts[0].severity is Severity.CRITICAL


def test_temporal_sequence_out_of_window():
    rule = CorrelationRule(
        id="seq",
        title="seq",
        severity=Severity.CRITICAL,
        correlation_type="temporal_sequence",
        group_by=["src_ip"],
        timespan_seconds=60,
        base_rules=["failed", "success"],
        ordered=True,
    )
    idx = {
        "failed": [make_event("2026-06-22T10:00:00Z", src_ip="2.2.2.2")],
        "success": [make_event("2026-06-22T10:10:00Z", src_ip="2.2.2.2")],
    }
    assert CorrelationEngine([rule]).scan(idx) == []


def test_temporal_sequence_missing_stage():
    rule = CorrelationRule(
        id="seq",
        title="seq",
        severity=Severity.CRITICAL,
        correlation_type="temporal_sequence",
        group_by=["src_ip"],
        timespan_seconds=300,
        base_rules=["failed", "success"],
    )
    idx = {"failed": [make_event("2026-06-22T10:00:00Z", src_ip="2.2.2.2")]}
    assert CorrelationEngine([rule]).scan(idx) == []


def test_temporal_requires_two_base_rules():
    rule = CorrelationRule(
        id="seq",
        title="seq",
        severity=Severity.HIGH,
        correlation_type="temporal_sequence",
        group_by=["src_ip"],
        timespan_seconds=60,
        base_rules=["only"],
    )
    assert CorrelationEngine([rule]).scan({"only": []}) == []


def test_disabled_correlation_skipped():
    rule = CorrelationRule(
        id="x",
        title="x",
        severity=Severity.HIGH,
        correlation_type="event_count",
        group_by=["src_ip"],
        timespan_seconds=60,
        threshold=1,
        base_rules=["a"],
        enabled=False,
    )
    assert CorrelationEngine([rule]).rules == []
