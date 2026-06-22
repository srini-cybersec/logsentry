"""SARIF 2.1.0 renderer for GitHub Code Scanning integration.

Each unique rule becomes a SARIF ``rule`` descriptor; each alert becomes a
``result``. Severity maps onto SARIF ``level`` (error/warning/note) plus a
numeric ``security-severity`` property so GitHub renders the right badge.
"""

from __future__ import annotations

import json

from ..models import Alert, ScanResult, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}

_TOOL_URI = "https://github.com/srini-cybersec/logsentry"


def render(result: ScanResult) -> str:
    return json.dumps(_build(result), indent=2, default=str)


def _build(result: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for alert in result.alerts:
        if alert.rule_id not in rules:
            rules[alert.rule_id] = _rule_descriptor(alert)
        results.append(_result(alert))

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LogSentry",
                        "informationUri": _TOOL_URI,
                        "version": _version(),
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "riskScore": result.risk_score,
                    "verdict": result.verdict,
                    "eventsAnalyzed": result.events_total,
                },
            }
        ],
    }


def _rule_descriptor(alert: Alert) -> dict:
    tags = list(alert.tags) + [f"mitre:{m}" for m in alert.mitre]
    return {
        "id": alert.rule_id,
        "name": alert.title.replace(" ", ""),
        "shortDescription": {"text": alert.title},
        "fullDescription": {"text": alert.message},
        "helpUri": _TOOL_URI,
        "help": {"text": alert.remediation or alert.message},
        "properties": {
            "tags": tags,
            "security-severity": _SECURITY_SEVERITY[alert.severity],
            "kind": alert.kind,
        },
        "defaultConfiguration": {"level": _SARIF_LEVEL[alert.severity]},
    }


def _result(alert: Alert) -> dict:
    location = alert.evidence[0] if alert.evidence else {}
    line = int(location.get("line_no", 1) or 1)
    artifact = location.get("source", alert.source) or "events"
    return {
        "ruleId": alert.rule_id,
        "level": _SARIF_LEVEL[alert.severity],
        "message": {"text": f"{alert.message} [count={alert.count}]"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": str(artifact)},
                    "region": {"startLine": max(line, 1)},
                }
            }
        ],
        "properties": {
            "severity": alert.severity.label,
            "entity": alert.entity,
            "count": alert.count,
            "mitre": alert.mitre,
        },
    }


def _version() -> str:
    from .. import __version__

    return __version__
