"""Shared pytest fixtures."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from logsentry.models import Event


def make_event(ts: str, source: str = "test", **fields) -> Event:
    """Build an Event with a UTC timestamp from an ISO string."""

    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    raw = " ".join(f"{k}={v}" for k, v in fields.items())
    return Event(timestamp=dt, source=source, raw=raw, fields=dict(fields))


@pytest.fixture
def event_factory():
    return make_event
