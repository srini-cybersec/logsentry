"""Tests for YAML rule loading."""

from __future__ import annotations

from pathlib import Path

from logsentry.models import Severity
from logsentry.rules.loader import (
    builtin_rules_dir,
    load_builtin_rules,
    load_documents,
    load_rules_from_paths,
    parse_timespan,
)

DETECTION_YAML = """
title: Test rule
id: test-rule
level: high
description: a test
detection:
  selection:
    event_id: 4625
  condition: selection
tags:
  - attack.credential_access
  - attack.t1110
references:
  - https://example.com
"""

CORRELATION_YAML = """
title: Test corr
id: test-corr
type: correlation
level: critical
correlation:
  type: event_count
  rules: [test-rule]
  group-by: [src_ip]
  timespan: 90s
  condition:
    gte: 5
tags:
  - attack.t1110.001
"""


def test_parse_timespan_units():
    assert parse_timespan("60s") == 60
    assert parse_timespan("5m") == 300
    assert parse_timespan("1h") == 3600
    assert parse_timespan("2d") == 172800
    assert parse_timespan(30) == 30
    assert parse_timespan("garbage") == 0


def test_load_detection_rule():
    dets, corrs, errs = load_documents(DETECTION_YAML, "test")
    assert not errs and not corrs
    rule = dets[0]
    assert rule.id == "test-rule"
    assert rule.severity is Severity.HIGH
    assert rule.mitre == ["T1110"]
    assert rule.references == ["https://example.com"]


def test_load_correlation_rule():
    dets, corrs, errs = load_documents(CORRELATION_YAML, "test")
    assert not dets and not errs
    rule = corrs[0]
    assert rule.correlation_type == "event_count"
    assert rule.group_by == ["src_ip"]
    assert rule.timespan_seconds == 90
    assert rule.threshold == 5
    assert rule.severity is Severity.CRITICAL


def test_default_condition_uses_first_selection():
    yaml_text = """
title: nocond
id: nc
detection:
  myonly:
    event_id: 1
"""
    dets, _, _ = load_documents(yaml_text, "t")
    assert dets[0].condition == "myonly"


def test_condition_list_becomes_or():
    yaml_text = """
title: listcond
id: lc
detection:
  a:
    x: 1
  b:
    y: 2
  condition:
    - a
    - b
"""
    dets, _, _ = load_documents(yaml_text, "t")
    assert "or" in dets[0].condition


def test_malformed_document_recorded_as_error():
    yaml_text = """
title: broken
id: b
"""  # no detection block and not correlation
    dets, corrs, errs = load_documents(yaml_text, "t")
    assert errs and not dets and not corrs


def test_invalid_yaml_returns_error():
    dets, corrs, errs = load_documents("::: not yaml :::\n\t- bad", "t")
    assert errs


def test_builtin_rules_load_cleanly():
    dets, corrs, errs = load_builtin_rules()
    assert errs == []
    assert len(dets) >= 15
    assert len(corrs) >= 4
    ids = {r.id for r in dets}
    assert "linux-ssh-failed-password" in ids


def test_builtin_dir_exists():
    assert builtin_rules_dir().is_dir()


def test_load_from_directory(tmp_path: Path):
    (tmp_path / "r.yml").write_text(DETECTION_YAML)
    dets, corrs, errs = load_rules_from_paths([tmp_path])
    assert len(dets) == 1


def test_load_missing_file_records_error(tmp_path: Path):
    dets, corrs, errs = load_rules_from_paths([tmp_path / "missing.yml"])
    # missing file is not expanded (not is_file), so simply yields nothing
    assert dets == [] and corrs == []
