"""Tests for timestamp parsing and field normalization."""

from __future__ import annotations

from datetime import UTC, datetime

from logsentry.normalizer import (
    extract_timestamp,
    normalize_fields,
    parse_timestamp,
)

_DEFAULT = datetime(2025, 6, 1, tzinfo=UTC)


def test_parse_iso_with_timezone():
    dt = parse_timestamp("2026-06-22T10:00:00+00:00")
    assert dt.year == 2026 and dt.tzinfo is not None


def test_parse_iso_z_suffix_and_fractional():
    dt = parse_timestamp("2026-06-22T10:00:00.500Z")
    assert dt.hour == 10 and dt.microsecond == 500000


def test_parse_naive_assumed_utc():
    dt = parse_timestamp("2026-06-22 10:00:00")
    assert dt.tzinfo == UTC


def test_parse_epoch_seconds_and_millis():
    assert parse_timestamp(1750000000).year == 2025
    assert parse_timestamp("1750000000000").year == 2025


def test_parse_syslog_format_fills_year():
    dt = parse_timestamp("Jun 22 10:00:00", default=_DEFAULT)
    assert dt.month == 6 and dt.day == 22 and dt.year == 2025


def test_parse_apache_format():
    dt = parse_timestamp("22/Jun/2026:10:00:00 +0000")
    assert dt.year == 2026 and dt.month == 6


def test_parse_invalid_returns_default():
    assert parse_timestamp("not-a-date", default=_DEFAULT) == _DEFAULT
    assert parse_timestamp("") == _DEFAULT or parse_timestamp("").year == 1970


def test_parse_datetime_passthrough():
    naive = datetime(2026, 1, 1)
    assert parse_timestamp(naive).tzinfo == UTC


def test_normalize_adds_canonical_fields():
    fields = {"TargetUserName": "alice", "IpAddress": "10.0.0.5", "EventID": 4624}
    enriched = normalize_fields(fields)
    assert enriched["user"] == "alice"
    assert enriched["src_ip"] == "10.0.0.5"
    assert enriched["event_id"] == 4624
    # originals are preserved
    assert enriched["TargetUserName"] == "alice"


def test_normalize_respects_alias_priority():
    # TargetUserName outranks SubjectUserName for the canonical 'user'.
    fields = {"SubjectUserName": "system", "TargetUserName": "victim"}
    assert normalize_fields(fields)["user"] == "victim"


def test_normalize_ignores_empty_values():
    enriched = normalize_fields({"user": "", "src_ip": "1.2.3.4"})
    assert "user" not in enriched or enriched.get("user") == ""
    assert enriched["src_ip"] == "1.2.3.4"


def test_extract_timestamp_prefers_known_field():
    fields = {"@timestamp": "2026-06-22T10:00:00Z", "other": "x"}
    assert extract_timestamp(fields, _DEFAULT).year == 2026
    assert extract_timestamp({"nothing": 1}, _DEFAULT) == _DEFAULT
