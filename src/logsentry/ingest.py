"""Log ingestion: turn files of various formats into normalized Events.

Supported formats (auto-detected unless forced):

* ``jsonl``  - one JSON object per line (Sysmon/Windows EVTX exports, Filebeat)
* ``json``   - a JSON array of objects, or ``{"records": [...]}`` wrappers
* ``csv``    - delimited with a header row
* ``syslog`` - RFC 3164-ish ``<pri>MON DD HH:MM:SS host tag: msg`` lines
* ``kv``     - ``key=value key2="value 2"`` logfmt-style lines

Everything is read line-by-line so multi-gigabyte logs never need to fit in
memory (the JSON-array reader is the one exception and is only used for small
exports).
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import Event
from .normalizer import extract_timestamp, normalize_fields, parse_timestamp

# Reference "now" used to fill in year-less syslog timestamps deterministically.
_DEFAULT_TS = datetime(2025, 1, 1, tzinfo=UTC)

_SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d+)>)?"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<tag>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)

_KV_RE = re.compile(r'(\w[\w.\-]*)=("([^"]*)"|\'([^\']*)\'|(\S+))')

# Lightweight enrichment for unstructured syslog bodies (sshd/sudo style).
_MSG_IP_RE = re.compile(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b")
_MSG_USER_RE = re.compile(r"\bfor\s+(?:invalid user\s+)?(\w[\w.\-$]*)\b")


class IngestError(Exception):
    """Raised when an input cannot be parsed in the requested format."""


def detect_format(sample: str, filename: str = "") -> str:
    """Guess the log format from a text sample and/or filename.

    The filename extension is only a tie-breaker; content sniffing wins so that
    a ``.log`` file containing JSON lines is still parsed as ``jsonl``.
    """

    stripped = sample.lstrip()
    if not stripped:
        ext = Path(filename).suffix.lower()
        return {".json": "json", ".csv": "csv"}.get(ext, "jsonl")

    if stripped[0] == "[" or stripped.startswith('{"records"'):
        return "json"

    first_line = stripped.splitlines()[0].strip()
    if first_line.startswith("{") and first_line.endswith("}"):
        return "jsonl"
    if _SYSLOG_RE.match(first_line):
        return "syslog"
    # CSV header rows rarely contain '=' but usually contain multiple commas.
    if (
        "," in first_line
        and not _looks_like_kv(first_line)
        and first_line.count(",") >= 1
        and "=" not in first_line
    ):
        return "csv"
    if _looks_like_kv(first_line):
        return "kv"
    ext = Path(filename).suffix.lower()
    return {".json": "json", ".csv": "csv", ".jsonl": "jsonl"}.get(ext, "syslog")


def _looks_like_kv(line: str) -> bool:
    matches = _KV_RE.findall(line)
    return len(matches) >= 2


def read_events(
    path: Path,
    source: str = "",
    fmt: str | None = None,
) -> Iterator[Event]:
    """Read a file and yield normalized :class:`Event` objects.

    ``source`` labels the logical origin (e.g. ``windows-security``) and is used
    for grouping in reports; it defaults to the file stem. ``fmt`` forces a
    parser instead of auto-detecting.
    """

    text = path.read_text(encoding="utf-8", errors="replace")
    source = source or path.stem
    chosen = fmt or detect_format(text[:4096], path.name)
    yield from parse_text(text, source=source, fmt=chosen, origin=str(path))


def parse_text(
    text: str,
    source: str,
    fmt: str,
    origin: str = "<text>",
) -> Iterator[Event]:
    """Parse an in-memory string into events using the named format."""

    parsers = {
        "jsonl": _parse_jsonl,
        "json": _parse_json_array,
        "csv": _parse_csv,
        "syslog": _parse_syslog,
        "kv": _parse_kv,
    }
    parser = parsers.get(fmt)
    if parser is None:
        raise IngestError(f"unknown format: {fmt!r}")
    yield from parser(text, source, origin)


def _build_event(
    fields: dict[str, Any], source: str, raw: str, line_no: int, origin: str
) -> Event:
    enriched = normalize_fields(fields)
    ts = extract_timestamp(enriched, _DEFAULT_TS)
    return Event(
        timestamp=ts,
        source=source,
        raw=raw,
        fields=enriched,
        line_no=line_no,
        origin=origin,
    )


def _parse_jsonl(text: str, source: str, origin: str) -> Iterator[Event]:
    for line_no, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            yield _build_event(_flatten(obj), source, line, line_no, origin)


def _parse_json_array(text: str, source: str, origin: str) -> Iterator[Event]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IngestError(f"invalid JSON: {exc}") from exc
    if isinstance(data, dict):
        # Common wrappers: {"records": [...]} (Azure), {"Events": [...]}.
        for key in ("records", "Records", "events", "Events", "data"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        raise IngestError("expected a JSON array of objects")
    for line_no, obj in enumerate(data, start=1):
        if isinstance(obj, dict):
            raw = json.dumps(obj, separators=(",", ":"), default=str)
            yield _build_event(_flatten(obj), source, raw, line_no, origin)


def _parse_csv(text: str, source: str, origin: str) -> Iterator[Event]:
    reader = csv.DictReader(io.StringIO(text))
    for line_no, row in enumerate(reader, start=1):
        fields = {k: v for k, v in row.items() if k is not None}
        raw = ",".join(f"{k}={v}" for k, v in fields.items())
        yield _build_event(fields, source, raw, line_no, origin)


def _parse_syslog(text: str, source: str, origin: str) -> Iterator[Event]:
    for line_no, line in enumerate(text.splitlines(), start=1):
        line = line.rstrip("\n")
        if not line.strip():
            continue
        match = _SYSLOG_RE.match(line)
        if not match:
            # Keep unparseable lines as opaque events so nothing is silently lost.
            yield _build_event({"message": line}, source, line, line_no, origin)
            continue
        groups = match.groupdict()
        fields: dict[str, Any] = {
            "timestamp": parse_timestamp(groups["ts"], _DEFAULT_TS).isoformat(),
            "host": groups["host"],
            "service": groups["tag"],
            "message": groups["msg"],
        }
        if groups.get("pid"):
            fields["pid"] = groups["pid"]
        # Merge any embedded key=value pairs from the message body.
        for key, _, dq, sq, bare in _KV_RE.findall(groups["msg"]):
            fields.setdefault(key, dq or sq or bare)
        # Pull source IP / user out of free-text sshd/sudo style messages.
        ip_match = _MSG_IP_RE.search(groups["msg"])
        if ip_match:
            fields.setdefault("src_ip", ip_match.group(1))
        user_match = _MSG_USER_RE.search(groups["msg"])
        if user_match:
            fields.setdefault("user", user_match.group(1))
        yield _build_event(fields, source, line, line_no, origin)


def _parse_kv(text: str, source: str, origin: str) -> Iterator[Event]:
    for line_no, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        fields: dict[str, Any] = {}
        for key, _, dq, sq, bare in _KV_RE.findall(line):
            fields[key] = dq or sq or bare
        if not fields:
            fields = {"message": line}
        yield _build_event(fields, source, line, line_no, origin)


def _flatten(obj: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten nested JSON into dotted keys (Sysmon ``EventData`` style).

    Lists of scalars are kept as-is so rules can match against them; lists of
    objects are JSON-encoded so they remain queryable as strings.
    """

    flat: dict[str, Any] = {}
    for key, value in obj.items():
        composite = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, prefix=f"{composite}."))
            # Also expose a top-level key for convenience when unambiguous.
            for inner_key, inner_val in _flatten(value).items():
                flat.setdefault(inner_key, inner_val)
        elif isinstance(value, list) and value and isinstance(value[0], dict):
            flat[composite] = json.dumps(value, default=str)
        else:
            flat[composite] = value
    return flat


def read_many(
    paths: Iterable[Path], fmt: str | None = None
) -> tuple[list[Event], list[str]]:
    """Read several files, returning all events plus a list of error strings."""

    events: list[Event] = []
    errors: list[str] = []
    for path in paths:
        try:
            events.extend(read_events(path, fmt=fmt))
        except (OSError, IngestError) as exc:
            errors.append(f"{path}: {exc}")
    return events, errors
