"""CSV report renderer (one row per alert)."""

from __future__ import annotations

import csv
import io

from ..models import ScanResult

_COLUMNS = [
    "rule_id",
    "title",
    "severity",
    "kind",
    "entity",
    "count",
    "event_count",
    "first_seen",
    "last_seen",
    "mitre",
    "source",
    "message",
]


def render(result: ScanResult) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(_COLUMNS)
    for alert in result.alerts:
        data = alert.to_dict()
        writer.writerow(
            [
                data["rule_id"],
                data["title"],
                data["severity"],
                data["kind"],
                data["entity"],
                data["count"],
                data["event_count"],
                data["first_seen"] or "",
                data["last_seen"] or "",
                ";".join(data["mitre"]),
                data["source"],
                data["message"],
            ]
        )
    return buffer.getvalue()
