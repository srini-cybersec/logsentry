"""Tests for report renderers."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from logsentry.models import Alert, ScanResult, Severity
from logsentry.reporting import FORMATS, render_to_string, write_report


def _result():
    ts = datetime(2026, 6, 22, 10, 0, 0, tzinfo=UTC)
    alert = Alert(
        rule_id="r1",
        title="Test Alert",
        severity=Severity.CRITICAL,
        timestamp=ts,
        source="src",
        message="something bad",
        kind="detection",
        mitre=["T1110"],
        entity="user=bob",
        evidence=[{"raw": "raw line", "line_no": 3, "source": "src"}],
        first_seen=ts,
        last_seen=ts,
    )
    return ScanResult(
        alerts=[alert],
        events_total=10,
        sources={"src": 10},
        rules_loaded=5,
        risk_score=90,
        verdict="CRITICAL",
        started_at=ts,
        finished_at=ts,
    )


def test_formats_constant():
    assert set(FORMATS) == {"console", "json", "csv", "sarif", "html"}


def test_json_report_roundtrip():
    data = json.loads(render_to_string(_result(), "json"))
    assert data["summary"]["verdict"] == "CRITICAL"
    assert data["alerts"][0]["rule_id"] == "r1"


def test_csv_report_has_header_and_row():
    out = render_to_string(_result(), "csv")
    lines = out.strip().splitlines()
    assert lines[0].startswith("rule_id,")
    assert "r1" in lines[1]


def test_sarif_is_valid_210():
    data = json.loads(render_to_string(_result(), "sarif"))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "LogSentry"
    assert run["results"][0]["ruleId"] == "r1"
    assert run["results"][0]["level"] == "error"
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "9.5"


def test_html_report_contains_alert():
    out = render_to_string(_result(), "html")
    assert "<html" in out
    assert "Test Alert" in out
    assert "CRITICAL" in out


def test_html_report_empty():
    out = render_to_string(ScanResult(verdict="CLEAN"), "html")
    assert "No alerts raised" in out


def test_unsupported_format_raises():
    with pytest.raises(ValueError):
        render_to_string(_result(), "xml")


def test_write_report_to_disk(tmp_path):
    out = tmp_path / "r.json"
    write_report(_result(), "json", out)
    assert json.loads(out.read_text())["summary"]["risk_score"] == 90
