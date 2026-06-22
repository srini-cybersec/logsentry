"""Report renderers for LogSentry scan results."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ..models import ScanResult
from . import csv_report, html, json_report, sarif

FORMATS = ("console", "json", "csv", "sarif", "html")

_FILE_RENDERERS: dict[str, Callable[[ScanResult], str]] = {
    "json": json_report.render,
    "csv": csv_report.render,
    "sarif": sarif.render,
    "html": html.render,
}


def render_to_string(result: ScanResult, fmt: str) -> str:
    """Render a result to a string for any non-console format."""

    renderer = _FILE_RENDERERS.get(fmt)
    if renderer is None:
        raise ValueError(f"unsupported report format: {fmt}")
    return renderer(result)


def write_report(result: ScanResult, fmt: str, output: Path) -> None:
    """Render and write a report to disk."""

    output.write_text(render_to_string(result, fmt), encoding="utf-8")


__all__ = ["FORMATS", "render_to_string", "write_report"]
