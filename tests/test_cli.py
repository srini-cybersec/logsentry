"""Tests for the Click CLI."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from logsentry import __version__
from logsentry.cli import cli


def _write_bruteforce(tmp_path: Path) -> Path:
    log = tmp_path / "auth.log"
    lines = [
        f"Jun 22 10:00:{i:02d} web01 sshd[{i}]: "
        f"Failed password for root from 203.0.113.5 port 5{i:02d} ssh2"
        for i in range(6)
    ]
    log.write_text("\n".join(lines))
    return log


def test_version_command():
    result = CliRunner().invoke(cli, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_version_flag():
    result = CliRunner().invoke(cli, ["--version"])
    assert result.exit_code == 0


def test_rules_command_lists_builtins():
    result = CliRunner().invoke(cli, ["rules"])
    assert result.exit_code == 0
    assert "detection" in result.output
    assert "correlation" in result.output


def test_scan_console(tmp_path: Path):
    log = _write_bruteforce(tmp_path)
    result = CliRunner().invoke(cli, ["scan", str(log)])
    assert result.exit_code == 0
    assert "LogSentry" in result.output


def test_scan_json_stdout(tmp_path: Path):
    log = _write_bruteforce(tmp_path)
    result = CliRunner().invoke(cli, ["scan", str(log), "--format", "json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["summary"]["alerts_total"] >= 1


def test_scan_writes_file(tmp_path: Path):
    log = _write_bruteforce(tmp_path)
    out = tmp_path / "report.sarif"
    result = CliRunner().invoke(
        cli, ["scan", str(log), "--format", "sarif", "-o", str(out)]
    )
    assert result.exit_code == 0
    assert out.exists()
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_scan_fail_on_triggers_exit_code(tmp_path: Path):
    log = _write_bruteforce(tmp_path)
    result = CliRunner().invoke(cli, ["scan", str(log), "--fail-on", "high"])
    assert result.exit_code == 1


def test_scan_no_builtin_no_rules(tmp_path: Path):
    log = _write_bruteforce(tmp_path)
    result = CliRunner().invoke(cli, ["scan", str(log), "--no-builtin"])
    assert result.exit_code == 2


def test_scan_custom_rule(tmp_path: Path):
    rule = tmp_path / "rule.yml"
    rule.write_text(
        "title: custom\nid: custom-1\nlevel: high\n"
        "detection:\n  sel:\n    event_id: 4625\n  condition: sel\n"
    )
    log = tmp_path / "win.jsonl"
    log.write_text('{"EventID":4625,"TargetUserName":"bob"}\n')
    result = CliRunner().invoke(
        cli, ["scan", str(log), "--no-builtin", "-r", str(rule), "--format", "json"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert any(a["rule_id"] == "custom-1" for a in data["alerts"])


def test_scan_min_severity(tmp_path: Path):
    log = tmp_path / "win.jsonl"
    log.write_text('{"EventID":4624,"TargetUserName":"bob"}\n')
    result = CliRunner().invoke(
        cli, ["scan", str(log), "--min-severity", "high", "--format", "json"]
    )
    data = json.loads(result.output)
    assert data["summary"]["alerts_total"] == 0


def test_scan_exclude_rule(tmp_path: Path):
    log = tmp_path / "win.jsonl"
    log.write_text('{"EventID":1102,"SubjectUserName":"a"}\n')
    result = CliRunner().invoke(
        cli,
        [
            "scan",
            str(log),
            "--exclude-rule",
            "win-eventlog-cleared",
            "--format",
            "json",
        ],
    )
    data = json.loads(result.output)
    assert all(a["rule_id"] != "win-eventlog-cleared" for a in data["alerts"])


def test_scan_forced_input_format(tmp_path: Path):
    log = tmp_path / "data.txt"
    log.write_text('{"EventID":1102,"SubjectUserName":"a"}')
    result = CliRunner().invoke(
        cli, ["scan", str(log), "--input-format", "jsonl", "--format", "json"]
    )
    assert result.exit_code == 0
