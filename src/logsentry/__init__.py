"""LogSentry - a pure-Python SIEM detection & correlation engine.

LogSentry ingests heterogeneous logs, normalizes them onto a shared taxonomy,
evaluates Sigma-style detection-as-code rules plus stateful correlation rules,
and produces scored, MITRE ATT&CK-tagged alerts with console/JSON/CSV/SARIF/HTML
reports. It is fully offline: zero network calls, no telemetry.
"""

from __future__ import annotations

__version__ = "1.0.0"
__author__ = "srini-cybersec"

from .analyzer import Analyzer
from .config import Config
from .models import Alert, Event, ScanResult, Severity

__all__ = [
    "Analyzer",
    "Config",
    "Alert",
    "Event",
    "ScanResult",
    "Severity",
    "__version__",
]
