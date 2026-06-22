"""Field normalization: map heterogeneous log fields onto one taxonomy.

Real SIEMs survive because every log source is flattened onto a shared schema
("Elastic Common Schema", "Splunk CIM", etc.). LogSentry does the same with a
compact alias table so that a single detection rule referencing ``user`` or
``src_ip`` works whether the event came from a Windows Security log
(``TargetUserName`` / ``IpAddress``), sshd (``user`` / ``rhost``) or a firewall.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

# Canonical field -> list of source-specific aliases (case-insensitive match).
# The first alias present on an event wins. Canonical fields are *added* to the
# event; original fields are always retained so source-specific rules still work.
ALIAS_TABLE: dict[str, list[str]] = {
    "user": [
        "TargetUserName",
        "SubjectUserName",
        "user",
        "username",
        "user_name",
        "account",
        "acct",
        "uid",
    ],
    "src_ip": [
        "IpAddress",
        "SourceIp",
        "src_ip",
        "source_ip",
        "src",
        "clientip",
        "client_ip",
        "rhost",
        "remote_addr",
    ],
    "dst_ip": [
        "DestinationIp",
        "dst_ip",
        "destination_ip",
        "dest_ip",
        "dst",
        "target_ip",
    ],
    "host": ["Computer", "host", "hostname", "ComputerName", "device", "server"],
    "process": [
        "Image",
        "NewProcessName",
        "process",
        "process_name",
        "proc",
        "exe",
    ],
    "command_line": [
        "CommandLine",
        "command_line",
        "command",
        "cmdline",
        "cmd",
        "ProcessCommandLine",
    ],
    "parent_process": [
        "ParentImage",
        "ParentProcessName",
        "parent_process",
        "parent_image",
    ],
    "event_id": ["EventID", "event_id", "eventid", "id", "event_code"],
    "outcome": ["outcome", "status", "result", "event_outcome", "action"],
    "service": ["service", "ServiceName", "app", "application", "program"],
    "port": ["port", "DestinationPort", "dst_port", "dest_port"],
    "url": ["url", "uri", "request_uri", "path", "request"],
    "http_method": ["method", "http_method", "verb", "RequestMethod"],
    "status_code": ["status_code", "status", "response_code", "sc_status"],
    "user_agent": ["user_agent", "useragent", "ua", "http_user_agent"],
}

# Reverse index for fast case-insensitive lookups.
_REVERSE: dict[str, str] = {}
for _canon, _aliases in ALIAS_TABLE.items():
    for _alias in _aliases:
        _REVERSE.setdefault(_alias.lower(), _canon)


# Timestamp formats we attempt, most-specific first.
_TS_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",  # Apache/Nginx access log
    "%b %d %H:%M:%S",  # syslog (no year)
    "%b  %d %H:%M:%S",  # syslog single-digit day
)

_TS_FIELD_CANDIDATES = (
    "timestamp",
    "@timestamp",
    "time",
    "TimeCreated",
    "datetime",
    "date",
    "eventtime",
    "ts",
)


def parse_timestamp(value: Any, default: datetime | None = None) -> datetime:
    """Best-effort timestamp parser.

    Handles ISO-8601 (with/without timezone and fractional seconds), common log
    formats, and epoch seconds/milliseconds. Naive datetimes are assumed UTC so
    correlation windows behave deterministically. Returns ``default`` (or epoch)
    when parsing fails rather than raising.
    """

    if value is None:
        return default or _epoch()
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))

    text = str(value).strip()
    if not text:
        return default or _epoch()

    # Pure numeric strings are epoch timestamps.
    if re.fullmatch(r"\d{10}(\.\d+)?", text):
        return _from_epoch(float(text))
    if re.fullmatch(r"\d{13}", text):
        return _from_epoch(float(text) / 1000.0)

    for fmt in _TS_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if parsed.year == 1900:  # syslog formats omit the year
            parsed = parsed.replace(year=(default or _epoch()).year)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)

    # Last resort: fromisoformat handles a few odd separators.
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        return default or _epoch()


def extract_timestamp(fields: dict[str, Any], default: datetime) -> datetime:
    """Find and parse the most likely timestamp field in an event."""

    lowered = {k.lower(): v for k, v in fields.items()}
    for candidate in _TS_FIELD_CANDIDATES:
        if candidate.lower() in lowered:
            return parse_timestamp(lowered[candidate.lower()], default)
    return default


def normalize_fields(fields: dict[str, Any]) -> dict[str, Any]:
    """Add canonical alias fields to ``fields`` without dropping originals.

    Returns a new dict; the input is not mutated. When several aliases for the
    same canonical field are present, the first defined in :data:`ALIAS_TABLE`
    order wins.
    """

    enriched = dict(fields)
    chosen: dict[str, str] = {}
    for key, value in fields.items():
        canon = _REVERSE.get(key.lower())
        if canon is None or value in (None, ""):
            continue
        # Respect alias priority: keep the earliest alias for each canonical key.
        priority = ALIAS_TABLE[canon]
        existing = chosen.get(canon)
        if existing is None or _alias_rank(priority, key) < _alias_rank(
            priority, existing
        ):
            chosen[canon] = key
            enriched[canon] = value
    return enriched


def _alias_rank(priority: list[str], alias: str) -> int:
    lowered = alias.lower()
    for index, candidate in enumerate(priority):
        if candidate.lower() == lowered:
            return index
    return len(priority)


def _epoch() -> datetime:
    return datetime(1970, 1, 1, tzinfo=UTC)


def _from_epoch(seconds: float) -> datetime:
    return datetime.fromtimestamp(seconds, tz=UTC)
