"""Click-based command-line interface for LogSentry.

Commands::

    logsentry scan <inputs...>   # analyse logs and report
    logsentry rules              # list loaded detection/correlation rules
    logsentry version            # print version

The ``scan`` command supports console/JSON/CSV/SARIF/HTML output, severity
filtering, rule exclusion, custom rule packs, and a ``--fail-on`` threshold for
CI/CD gating.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .analyzer import Analyzer
from .config import Config
from .models import Severity
from .reporting import console as console_report
from .reporting import write_report

_SEVERITY_CHOICES = [s.name.lower() for s in Severity]


@click.group(help="LogSentry - offline SIEM detection & correlation engine.")
@click.version_option(__version__, prog_name="logsentry")
def cli() -> None:  # pragma: no cover - thin Click group
    pass


@cli.command("scan", help="Analyse one or more log files or directories.")
@click.argument("inputs", nargs=-1, required=True, type=click.Path(path_type=Path))
@click.option(
    "--format",
    "out_format",
    type=click.Choice(["console", "json", "csv", "sarif", "html"]),
    default="console",
    help="Output format.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    help="Write the report to a file instead of stdout.",
)
@click.option(
    "--rules",
    "-r",
    "rule_paths",
    multiple=True,
    type=click.Path(path_type=Path),
    help="Additional rule file(s) or directory(ies).",
)
@click.option("--no-builtin", is_flag=True, help="Disable the built-in rule packs.")
@click.option(
    "--min-severity",
    type=click.Choice(_SEVERITY_CHOICES),
    default="info",
    help="Suppress alerts below this severity.",
)
@click.option(
    "--fail-on",
    type=click.Choice(_SEVERITY_CHOICES),
    default=None,
    help="Exit non-zero if any alert is at/above this severity.",
)
@click.option(
    "--exclude-rule",
    "exclude_rules",
    multiple=True,
    help="Rule id(s) to exclude (repeatable).",
)
@click.option(
    "--input-format",
    type=click.Choice(["jsonl", "json", "csv", "syslog", "kv"]),
    default=None,
    help="Force a log input format instead of auto-detecting.",
)
@click.option(
    "--config",
    "config_file",
    type=click.Path(path_type=Path),
    help="Path to a .logsentry.yml config file.",
)
def scan(
    inputs: tuple[Path, ...],
    out_format: str,
    output: Path | None,
    rule_paths: tuple[Path, ...],
    no_builtin: bool,
    min_severity: str,
    fail_on: str | None,
    exclude_rules: tuple[str, ...],
    input_format: str | None,
    config_file: Path | None,
) -> None:
    console = Console()
    overrides = {
        "rule_paths": [str(p) for p in rule_paths] or None,
        "use_builtin_rules": False if no_builtin else None,
        "min_severity": min_severity,
        "fail_on": fail_on,
        "exclude_rules": list(exclude_rules) or None,
        "forced_format": input_format,
    }
    config = Config.load(config_file=config_file, overrides=overrides)
    # Merge config-file rule paths with CLI-provided ones.
    if rule_paths:
        merged = list(config.rule_paths)
        for path in rule_paths:
            if path not in merged:
                merged.append(path)
        config.rule_paths = merged

    analyzer = Analyzer(config)
    if analyzer.rules_loaded == 0:
        console.print("[red]No rules loaded - nothing to detect.[/]")
        raise SystemExit(2)

    result = analyzer.analyze_paths(list(inputs))

    if out_format == "console" and not output:
        console_report.render(result, console)
    else:
        rendered_format = out_format if out_format != "console" else "json"
        if output:
            write_report(result, rendered_format, output)
            console.print(
                f"[green]Wrote {rendered_format} report to {output}[/] "
                f"({len(result.alerts)} alerts, verdict {result.verdict})"
            )
        else:
            from .reporting import render_to_string

            click.echo(render_to_string(result, rendered_format))

    if analyzer.should_fail(result):
        raise SystemExit(1)


@cli.command("rules", help="List loaded detection and correlation rules.")
@click.option(
    "--rules",
    "-r",
    "rule_paths",
    multiple=True,
    type=click.Path(path_type=Path),
    help="Additional rule file(s) or directory(ies).",
)
@click.option("--no-builtin", is_flag=True, help="Disable the built-in rule packs.")
def rules(rule_paths: tuple[Path, ...], no_builtin: bool) -> None:
    console = Console()
    config = Config.load(
        overrides={
            "rule_paths": [str(p) for p in rule_paths] or None,
            "use_builtin_rules": False if no_builtin else None,
        }
    )
    analyzer = Analyzer(config)

    table = Table(title="Loaded rules", expand=True)
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Kind", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Title")
    table.add_column("MITRE", no_wrap=True)

    for det in analyzer.detection_rules:
        table.add_row(
            det.id,
            "detection",
            det.severity.label,
            det.title,
            ", ".join(det.mitre) or "-",
        )
    for corr in analyzer.correlation_rules:
        table.add_row(
            corr.id,
            "correlation",
            corr.severity.label,
            corr.title,
            ", ".join(corr.mitre) or "-",
        )
    console.print(table)
    console.print(
        f"[dim]{len(analyzer.detection_rules)} detection + "
        f"{len(analyzer.correlation_rules)} correlation rules[/]"
    )
    if analyzer.load_errors:
        console.print(f"[yellow]{len(analyzer.load_errors)} rule load error(s)[/]")


@cli.command("version", help="Print the LogSentry version.")
def version() -> None:
    click.echo(f"logsentry {__version__}")


def main() -> None:  # pragma: no cover - console-script entry point
    cli()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(cli())
