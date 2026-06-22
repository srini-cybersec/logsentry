"""Load detection and correlation rules from YAML (Sigma-compatible subset).

A rule file may contain multiple YAML documents (``---`` separated). Each
document becomes either a :class:`DetectionRule` or a :class:`CorrelationRule`.
Correlation rules are recognised by a top-level ``correlation`` block (matching
modern Sigma correlation rules) or ``type: correlation``.

The loader is deliberately permissive: a single malformed document is recorded
as an error and skipped rather than aborting the whole load.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from ..models import CorrelationRule, DetectionRule, Severity

# Map Sigma "level" values onto our Severity scale.
_LEVEL_MAP = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

_TIMESPAN_RE = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$", re.IGNORECASE)
_TIMESPAN_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "": 1}

_MITRE_RE = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.IGNORECASE)


class RuleLoadError(Exception):
    """Raised for an unrecoverable rule-loading problem."""


def parse_timespan(value: Any) -> int:
    """Convert ``"60s"`` / ``"5m"`` / ``"1h"`` / ``30`` into seconds."""

    if isinstance(value, (int, float)):
        return int(value)
    match = _TIMESPAN_RE.match(str(value or "0"))
    if not match:
        return 0
    amount, unit = match.groups()
    return int(amount) * _TIMESPAN_UNITS[unit.lower()]


def _severity_from_doc(doc: dict[str, Any]) -> Severity:
    level = str(doc.get("level", doc.get("severity", "medium"))).lower()
    return _LEVEL_MAP.get(level, Severity.from_name(level))


def _extract_mitre(tags: list[str]) -> list[str]:
    found: list[str] = []
    for tag in tags:
        match = _MITRE_RE.search(str(tag))
        if match:
            found.append(match.group(1).upper())
    return found


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def load_detection_rule(doc: dict[str, Any], origin: str = "") -> DetectionRule:
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise RuleLoadError("detection rule missing 'detection' block")
    condition = detection.get("condition", "")
    if isinstance(condition, list):  # Sigma allows a list of conditions (OR).
        condition = " or ".join(f"({c})" for c in condition)
    selections = {k: v for k, v in detection.items() if k != "condition"}
    if not condition:
        # Default Sigma behaviour: if a single selection exists, use it.
        condition = next(iter(selections), "selection")
    tags = _as_list(doc.get("tags"))
    return DetectionRule(
        id=str(doc.get("id") or doc.get("title") or origin),
        title=str(doc.get("title", "Untitled rule")),
        severity=_severity_from_doc(doc),
        detection=selections,
        condition=str(condition),
        description=str(doc.get("description", "")),
        logsource=dict(doc.get("logsource", {}) or {}),
        tags=tags,
        mitre=_extract_mitre(tags),
        references=_as_list(doc.get("references")),
        remediation=str(doc.get("remediation", "")),
        fields_of_interest=_as_list(doc.get("fields")),
        enabled=bool(doc.get("enabled", True)),
    )


def load_correlation_rule(doc: dict[str, Any], origin: str = "") -> CorrelationRule:
    block = doc.get("correlation")
    if not isinstance(block, dict):
        block = doc  # allow a flat layout too
    condition = block.get("condition", {})
    threshold = 0
    if isinstance(condition, dict):
        for key in ("gte", "gt", "eq", "value"):
            if key in condition:
                threshold = int(condition[key])
                break
    elif isinstance(condition, (int, str)):
        threshold = int(condition)
    tags = _as_list(doc.get("tags"))
    return CorrelationRule(
        id=str(doc.get("id") or doc.get("title") or origin),
        title=str(doc.get("title", "Untitled correlation")),
        severity=_severity_from_doc(doc),
        correlation_type=str(block.get("type", "event_count")),
        group_by=_as_list(block.get("group-by", block.get("group_by"))),
        timespan_seconds=parse_timespan(block.get("timespan", "60s")),
        threshold=threshold or int(block.get("threshold", 0) or 0),
        base_rules=_as_list(block.get("rules", block.get("base_rules"))),
        count_field=str(block.get("count-field", block.get("count_field", "")) or ""),
        ordered=bool(block.get("ordered", True)),
        description=str(doc.get("description", "")),
        tags=tags,
        mitre=_extract_mitre(tags),
        references=_as_list(doc.get("references")),
        remediation=str(doc.get("remediation", "")),
        enabled=bool(doc.get("enabled", True)),
    )


def _is_correlation(doc: dict[str, Any]) -> bool:
    return doc.get("type") == "correlation" or "correlation" in doc


def load_documents(
    text: str, origin: str = ""
) -> tuple[list[DetectionRule], list[CorrelationRule], list[str]]:
    """Load all YAML documents from ``text`` into rule objects."""

    detections: list[DetectionRule] = []
    correlations: list[CorrelationRule] = []
    errors: list[str] = []
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        return [], [], [f"{origin}: YAML error: {exc}"]

    for index, doc in enumerate(documents):
        if not isinstance(doc, dict):
            continue
        try:
            if _is_correlation(doc):
                correlations.append(
                    load_correlation_rule(doc, origin=f"{origin}#{index}")
                )
            else:
                detections.append(load_detection_rule(doc, origin=f"{origin}#{index}"))
        except (RuleLoadError, ValueError, TypeError) as exc:
            errors.append(f"{origin}#{index}: {exc}")
    return detections, correlations, errors


def load_rules_from_paths(
    paths: list[Path],
) -> tuple[list[DetectionRule], list[CorrelationRule], list[str]]:
    """Load rules from a list of files and/or directories (``*.yml``/``*.yaml``)."""

    detections: list[DetectionRule] = []
    correlations: list[CorrelationRule] = []
    errors: list[str] = []
    for rule_file in _expand_paths(paths):
        try:
            text = rule_file.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{rule_file}: {exc}")
            continue
        dets, corrs, errs = load_documents(text, origin=str(rule_file))
        detections.extend(dets)
        correlations.extend(corrs)
        errors.extend(errs)
    return detections, correlations, errors


def builtin_rules_dir() -> Path:
    return Path(__file__).resolve().parent / "builtin"


def _expand_paths(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(path.rglob("*.yml")))
            files.extend(sorted(path.rglob("*.yaml")))
        elif path.is_file():
            files.append(path)
    # De-duplicate while preserving order.
    seen: set[Path] = set()
    unique: list[Path] = []
    for file in files:
        resolved = file.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(file)
    return unique


def load_builtin_rules() -> (
    tuple[list[DetectionRule], list[CorrelationRule], list[str]]
):
    return load_rules_from_paths([builtin_rules_dir()])
