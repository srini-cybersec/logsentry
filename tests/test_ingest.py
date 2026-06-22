"""Tests for log ingestion and format detection."""

from __future__ import annotations

from pathlib import Path

import pytest

from logsentry.ingest import (
    IngestError,
    detect_format,
    parse_text,
    read_events,
    read_many,
)


def _events(text, fmt):
    return list(parse_text(text, source="s", fmt=fmt))


def test_detect_jsonl():
    assert detect_format('{"a":1}\n{"a":2}') == "jsonl"


def test_detect_json_array():
    assert detect_format('[{"a":1}]') == "json"


def test_detect_syslog():
    assert detect_format("Jun 22 10:00:00 host sshd: hi") == "syslog"


def test_detect_csv():
    assert detect_format("a,b,c\n1,2,3") == "csv"


def test_detect_kv():
    assert detect_format("user=bob action=login result=ok") == "kv"


def test_parse_jsonl_normalizes():
    events = _events('{"EventID":4625,"IpAddress":"1.2.3.4"}', "jsonl")
    assert len(events) == 1
    assert events[0].get("event_id") == 4625
    assert events[0].get("src_ip") == "1.2.3.4"


def test_parse_jsonl_skips_bad_lines():
    events = _events('{"a":1}\nNOT JSON\n{"a":2}', "jsonl")
    assert len(events) == 2


def test_parse_json_array_with_records_wrapper():
    events = _events('{"records":[{"EventID":1},{"EventID":2}]}', "json")
    assert [e.get("event_id") for e in events] == [1, 2]


def test_parse_json_invalid_raises():
    with pytest.raises(IngestError):
        _events("{not valid", "json")


def test_parse_csv():
    events = _events("user,src_ip\nbob,10.0.0.1", "csv")
    assert events[0].get("user") == "bob"


def test_parse_syslog_extracts_ip_and_user():
    line = (
        "Jun 22 10:00:00 web01 sshd[1]: "
        "Failed password for root from 5.6.7.8 port 22 ssh2"
    )
    events = _events(line, "syslog")
    assert events[0].get("src_ip") == "5.6.7.8"
    assert events[0].get("user") == "root"
    assert events[0].get("service") == "sshd"


def test_parse_syslog_unparseable_line_kept():
    events = _events("this is not syslog", "syslog")
    assert len(events) == 1
    assert "not syslog" in events[0].get("message")


def test_parse_kv():
    events = _events('user=bob msg="hello world" code=42', "kv")
    assert events[0].get("user") == "bob"
    assert events[0].get("msg") == "hello world"


def test_unknown_format_raises():
    with pytest.raises(IngestError):
        _events("x", "bogus")


def test_nested_json_flattened():
    events = _events('{"EventData":{"CommandLine":"whoami"}}', "jsonl")
    assert events[0].get("command_line") == "whoami"


def test_read_events_autodetect(tmp_path: Path):
    f = tmp_path / "x.jsonl"
    f.write_text('{"EventID":4624}\n')
    events = list(read_events(f))
    assert events[0].get("event_id") == 4624


def test_read_many_collects_errors(tmp_path: Path):
    good = tmp_path / "g.jsonl"
    good.write_text('{"a":1}\n')
    missing = tmp_path / "nope.jsonl"
    events, errors = read_many([good, missing])
    assert len(events) == 1
    assert any("nope" in e for e in errors)


def test_detect_empty_uses_extension():
    assert detect_format("", "data.csv") == "csv"
    assert detect_format("", "data.json") == "json"
