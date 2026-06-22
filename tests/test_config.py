"""Tests for configuration loading."""

from __future__ import annotations

from pathlib import Path

from logsentry.config import Config
from logsentry.models import Severity


def test_defaults():
    cfg = Config()
    assert cfg.use_builtin_rules is True
    assert cfg.min_severity is Severity.INFO


def test_load_from_file(tmp_path: Path):
    cfg_file = tmp_path / ".logsentry.yml"
    cfg_file.write_text(
        "min_severity: high\nfail_on: critical\nexclude_rules: [r1, r2]\n"
    )
    cfg = Config.load(config_file=cfg_file)
    assert cfg.min_severity is Severity.HIGH
    assert cfg.fail_on is Severity.CRITICAL
    assert cfg.exclude_rules == ["r1", "r2"]


def test_env_overrides(monkeypatch):
    monkeypatch.setenv("LOGSENTRY_MIN_SEVERITY", "medium")
    monkeypatch.setenv("LOGSENTRY_USE_BUILTIN_RULES", "false")
    monkeypatch.setenv("LOGSENTRY_EXCLUDE_RULES", "a,b")
    cfg = Config.load()
    assert cfg.min_severity is Severity.MEDIUM
    assert cfg.use_builtin_rules is False
    assert cfg.exclude_rules == ["a", "b"]


def test_cli_overrides_win(tmp_path: Path):
    cfg_file = tmp_path / ".logsentry.yml"
    cfg_file.write_text("min_severity: low\n")
    cfg = Config.load(config_file=cfg_file, overrides={"min_severity": "critical"})
    assert cfg.min_severity is Severity.CRITICAL


def test_overrides_ignore_none():
    cfg = Config.load(overrides={"min_severity": None})
    assert cfg.min_severity is Severity.INFO
