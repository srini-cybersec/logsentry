#!/usr/bin/env python3
"""Demonstrate the LogSentry API end-to-end on the bundled sample logs.

Run with::

    python examples/demo.py

It loads the built-in rule packs, scans the sample logs in
``examples/sample_logs`` and prints a Rich console report plus a short
machine-readable summary - no network access required.
"""

from __future__ import annotations

from pathlib import Path

from logsentry import Analyzer, Config
from logsentry.reporting import console as console_report

SAMPLE_DIR = Path(__file__).resolve().parent / "sample_logs"


def main() -> None:
    # Built-in rules are enabled by default; override anything via Config.
    analyzer = Analyzer(Config(use_builtin_rules=True))
    print(f"Loaded {analyzer.rules_loaded} rules "
          f"({len(analyzer.detection_rules)} detection, "
          f"{len(analyzer.correlation_rules)} correlation)\n")

    result = analyzer.analyze_paths([SAMPLE_DIR])

    # Pretty terminal report.
    console_report.render(result)

    # Programmatic access to the structured result.
    print("\nTop alerts:")
    for alert in result.alerts[:5]:
        print(
            f"  [{alert.severity.label:>8}] {alert.rule_id:<28} "
            f"{alert.entity or '-'}  (x{alert.count})"
        )

    print(f"\nVerdict: {result.verdict}  |  Risk score: {result.risk_score}/100")


if __name__ == "__main__":
    main()
