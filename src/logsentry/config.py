"""Configuration management for LogSentry.

Precedence (lowest to highest): built-in defaults < ``.logsentry.yml`` file <
``LOGSENTRY_*`` environment variables < explicit CLI flags. Nothing here reaches
the network and no secrets are required - LogSentry is fully offline.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import Severity

DEFAULT_CONFIG_NAME = ".logsentry.yml"
ENV_PREFIX = "LOGSENTRY_"


@dataclass
class Config:
    """Runtime configuration."""

    rule_paths: list[Path] = field(default_factory=list)
    use_builtin_rules: bool = True
    min_severity: Severity = Severity.INFO
    fail_on: Severity | None = None
    exclude_rules: list[str] = field(default_factory=list)
    forced_format: str | None = None
    max_events: int = 0  # 0 == unlimited

    @classmethod
    def load(
        cls,
        config_file: Path | None = None,
        overrides: dict[str, Any] | None = None,
    ) -> Config:
        data: dict[str, Any] = {}

        discovered = config_file or _discover_config()
        if discovered and discovered.is_file():
            loaded = yaml.safe_load(discovered.read_text(encoding="utf-8")) or {}
            if isinstance(loaded, dict):
                data.update(loaded)

        data.update(_from_env())

        if overrides:
            data.update({k: v for k, v in overrides.items() if v is not None})

        return cls(
            rule_paths=[Path(p) for p in _as_list(data.get("rule_paths"))],
            use_builtin_rules=bool(data.get("use_builtin_rules", True)),
            min_severity=_severity(data.get("min_severity"), Severity.INFO),
            fail_on=_severity(data.get("fail_on"), None),
            exclude_rules=_as_list(data.get("exclude_rules")),
            forced_format=data.get("forced_format"),
            max_events=int(data.get("max_events", 0) or 0),
        )


def _discover_config() -> Path | None:
    candidate = Path.cwd() / DEFAULT_CONFIG_NAME
    return candidate if candidate.is_file() else None


def _from_env() -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    raw = {
        key[len(ENV_PREFIX) :].lower(): value
        for key, value in os.environ.items()
        if key.startswith(ENV_PREFIX)
    }
    if "min_severity" in raw:
        mapping["min_severity"] = raw["min_severity"]
    if "fail_on" in raw:
        mapping["fail_on"] = raw["fail_on"]
    if "use_builtin_rules" in raw:
        mapping["use_builtin_rules"] = raw["use_builtin_rules"].lower() not in (
            "0",
            "false",
            "no",
        )
    if "rule_paths" in raw:
        mapping["rule_paths"] = [p for p in raw["rule_paths"].split(os.pathsep) if p]
    if "exclude_rules" in raw:
        mapping["exclude_rules"] = [
            r for r in raw["exclude_rules"].split(",") if r.strip()
        ]
    if "max_events" in raw:
        mapping["max_events"] = raw["max_events"]
    return mapping


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _severity(value: Any, default: Severity | None) -> Severity | None:
    if value is None or value == "":
        return default
    if isinstance(value, Severity):
        return value
    return Severity.from_name(str(value))
