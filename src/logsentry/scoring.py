"""Risk scoring and verdict assignment.

The score is a capped 0-100 number derived from per-severity weighted alert
counts. Each severity contributes a weight per alert, but the contribution of
any single severity is capped so a flood of low-severity alerts can never on its
own dominate the score - mirroring how analysts triage.
"""

from __future__ import annotations

from .models import Alert, Severity

# Per-alert weight and the maximum total contribution for each severity.
_WEIGHTS: dict[Severity, tuple[int, int]] = {
    Severity.CRITICAL: (40, 100),
    Severity.HIGH: (18, 70),
    Severity.MEDIUM: (7, 40),
    Severity.LOW: (2, 20),
    Severity.INFO: (0, 0),
}

# Verdict thresholds, evaluated high-to-low.
_VERDICTS = (
    (80, "CRITICAL"),
    (55, "HIGH_RISK"),
    (25, "MODERATE"),
    (1, "LOW_RISK"),
    (0, "CLEAN"),
)


def score(alerts: list[Alert]) -> int:
    """Return a capped 0-100 risk score for a set of alerts."""

    contributions: dict[Severity, int] = dict.fromkeys(Severity, 0)
    for alert in alerts:
        weight, _cap = _WEIGHTS[alert.severity]
        # Correlation hits and high-count detections count for a little more.
        multiplier = 1 + min(alert.count - 1, 3) * 0.25
        contributions[alert.severity] += int(weight * multiplier)

    total = 0
    for severity, raw in contributions.items():
        _weight, cap = _WEIGHTS[severity]
        total += min(raw, cap)
    return min(total, 100)


def verdict(risk_score: int) -> str:
    """Map a numeric risk score onto a five-level verdict."""

    for threshold, label in _VERDICTS:
        if risk_score >= threshold:
            return label
    return "CLEAN"
