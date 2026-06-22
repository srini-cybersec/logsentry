"""Tests for the data models."""

from __future__ import annotations

from datetime import UTC, datetime

from logsentry.models import Alert, Event, ScanResult, Severity


def test_severity_ordering_and_labels():
    assert Severity.CRITICAL > Severity.HIGH > Severity.LOW
    assert Severity.HIGH.label == "High"


def test_severity_from_name_synonyms_and_fallback():
    assert Severity.from_name("informational") is Severity.INFO
    assert Severity.from_name("CRIT") is Severity.CRITICAL
    assert Severity.from_name("warning") is Severity.MEDIUM
    assert Severity.from_name("nonsense") is Severity.MEDIUM


def test_event_case_insensitive_get():
    ev = Event(
        timestamp=datetime.now(UTC),
        source="s",
        raw="",
        fields={"EventID": 4625, "User": "bob"},
    )
    assert ev.get("eventid") == 4625
    assert ev.get("USER") == "bob"
    assert ev.get("missing", "x") == "x"


def test_event_to_dict_is_utc_iso():
    ev = Event(timestamp=datetime(2026, 1, 1, tzinfo=UTC), source="s", raw="r")
    assert ev.to_dict()["timestamp"].startswith("2026-01-01T00:00:00")


def test_alert_dedup_key_and_serialization():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    alert = Alert(
        rule_id="r1",
        title="t",
        severity=Severity.HIGH,
        timestamp=now,
        source="s",
        message="m",
        entity="user=bob",
        first_seen=now,
        last_seen=now,
    )
    assert alert.dedup_key() == ("r1", "user=bob")
    data = alert.to_dict()
    assert data["severity"] == "High"
    assert data["severity_level"] == int(Severity.HIGH)
    assert data["first_seen"].startswith("2026-01-01")


def test_scan_result_severity_counts():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    result = ScanResult(
        alerts=[
            Alert("a", "a", Severity.HIGH, now, "s", "m"),
            Alert("b", "b", Severity.HIGH, now, "s", "m"),
            Alert("c", "c", Severity.LOW, now, "s", "m"),
        ]
    )
    counts = result.severity_counts()
    assert counts["High"] == 2
    assert counts["Low"] == 1
    assert result.to_dict()["summary"]["alerts_total"] == 3
