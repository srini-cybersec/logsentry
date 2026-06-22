"""Rich-powered console renderer for terminal output."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import ScanResult, Severity

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_VERDICT_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH_RISK": "bold red",
    "MODERATE": "bold yellow",
    "LOW_RISK": "bold cyan",
    "CLEAN": "bold green",
}


def render(result: ScanResult, console: Console | None = None) -> None:
    console = console or Console()
    summary = result.to_dict()["summary"]

    verdict_style = _VERDICT_STYLE.get(result.verdict, "bold")
    header = Text()
    header.append("Verdict: ", style="bold")
    header.append(f" {result.verdict} ", style=verdict_style)
    header.append(f"   Risk score: {result.risk_score}/100\n", style="bold")
    header.append(
        f"Events: {summary['events_total']}   "
        f"Rules: {summary['rules_loaded']}   "
        f"Alerts: {summary['alerts_total']}",
        style="dim",
    )
    console.print(Panel(header, title="LogSentry", border_style=verdict_style))

    sev_counts = summary["severity_counts"]
    chips = "  ".join(
        f"[{_severity_style_name(label)}]{label}: {count}[/]"
        for label, count in sev_counts.items()
        if count
    )
    if chips:
        console.print(chips)

    if not result.alerts:
        console.print("[green]No alerts raised.[/]")
        _print_errors(console, result)
        return

    table = Table(show_lines=False, expand=True)
    table.add_column("Sev", no_wrap=True)
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Detection")
    table.add_column("Kind", no_wrap=True)
    table.add_column("Entity")
    table.add_column("Hits", justify="right")
    table.add_column("MITRE", no_wrap=True)

    for alert in result.alerts:
        table.add_row(
            Text(alert.severity.label, style=_SEVERITY_STYLE[alert.severity]),
            alert.rule_id,
            alert.message,
            alert.kind,
            alert.entity or "-",
            str(alert.count),
            ", ".join(alert.mitre) or "-",
        )
    console.print(table)
    _print_errors(console, result)


def _severity_style_name(label: str) -> str:
    for severity, style in _SEVERITY_STYLE.items():
        if severity.label == label:
            return style
    return "white"


def _print_errors(console: Console, result: ScanResult) -> None:
    if result.errors:
        console.print(f"[yellow]{len(result.errors)} warning(s) during analysis:[/]")
        for err in result.errors[:10]:
            console.print(f"  [dim]- {err}[/]")
