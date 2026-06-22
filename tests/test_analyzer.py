"""End-to-end tests for the Analyzer orchestration."""

from __future__ import annotations

from pathlib import Path

from logsentry.analyzer import Analyzer
from logsentry.config import Config


def _analyzer(**overrides):
    return Analyzer(Config.load(overrides=overrides or None))


def test_builtin_rules_loaded():
    analyzer = _analyzer()
    assert analyzer.rules_loaded >= 20
    assert analyzer.load_errors == []


def test_ssh_bruteforce_end_to_end(tmp_path: Path):
    log = tmp_path / "auth.log"
    lines = [
        f"Jun 22 10:00:{i:02d} web01 sshd[{i}]: "
        f"Failed password for root from 203.0.113.5 port 5{i:02d} ssh2"
        for i in range(6)
    ]
    lines.append(
        "Jun 22 10:00:30 web01 sshd[99]: "
        "Accepted password for root from 203.0.113.5 port 5099 ssh2"
    )
    log.write_text("\n".join(lines))

    result = _analyzer().analyze_paths([log])
    rule_ids = {a.rule_id for a in result.alerts}
    assert "corr-ssh-bruteforce" in rule_ids
    assert "corr-ssh-bruteforce-success" in rule_ids
    assert result.verdict in ("HIGH_RISK", "CRITICAL")


def test_windows_events_detected(tmp_path: Path):
    log = tmp_path / "win.jsonl"
    log.write_text(
        '{"TimeCreated":"2026-06-22T11:05:00Z","EventID":1102,'
        '"SubjectUserName":"admin","Computer":"DC01"}\n'
    )
    result = _analyzer().analyze_paths([log])
    assert any(a.rule_id == "win-eventlog-cleared" for a in result.alerts)


def test_min_severity_filter(tmp_path: Path):
    log = tmp_path / "win.jsonl"
    log.write_text('{"EventID":4624,"TargetUserName":"bob"}\n')  # info-level
    high_only = _analyzer(min_severity="high").analyze_paths([log])
    assert high_only.alerts == []


def test_exclude_rule(tmp_path: Path):
    log = tmp_path / "win.jsonl"
    log.write_text('{"EventID":1102,"SubjectUserName":"admin"}\n')
    result = _analyzer(exclude_rules=["win-eventlog-cleared"]).analyze_paths([log])
    assert all(a.rule_id != "win-eventlog-cleared" for a in result.alerts)


def test_should_fail_threshold(tmp_path: Path):
    log = tmp_path / "win.jsonl"
    log.write_text('{"EventID":1102,"SubjectUserName":"admin"}\n')
    analyzer = _analyzer(fail_on="high")
    result = analyzer.analyze_paths([log])
    assert analyzer.should_fail(result) is True


def test_no_fail_when_threshold_unset(tmp_path: Path):
    log = tmp_path / "win.jsonl"
    log.write_text('{"EventID":1102}\n')
    analyzer = _analyzer()
    result = analyzer.analyze_paths([log])
    assert analyzer.should_fail(result) is False


def test_clean_when_no_matches(tmp_path: Path):
    log = tmp_path / "benign.jsonl"
    log.write_text('{"EventID":9999,"msg":"all good"}\n')
    result = _analyzer().analyze_paths([log])
    assert result.verdict == "CLEAN"
    assert result.alerts == []


def test_analyze_directory(tmp_path: Path):
    (tmp_path / "a.jsonl").write_text('{"EventID":1102}\n')
    (tmp_path / "b.jsonl").write_text('{"EventID":4732,"TargetUserName":"x"}\n')
    result = _analyzer().analyze_paths([tmp_path])
    assert result.events_total == 2


def test_max_events_limit(tmp_path: Path):
    log = tmp_path / "many.jsonl"
    log.write_text("\n".join('{"EventID":4624}' for _ in range(50)))
    result = _analyzer(max_events=5).analyze_paths([log])
    assert result.events_total == 5


def test_missing_input_recorded(tmp_path: Path):
    result = _analyzer().analyze_paths([tmp_path / "ghost.jsonl"])
    assert result.events_total == 0
