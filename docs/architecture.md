# LogSentry Architecture

LogSentry is a single-pass, fully offline detection pipeline. Logs flow through
five stages, each implemented as an independent, testable module.

```mermaid
flowchart LR
    A[Log files\nJSONL / JSON / CSV / syslog / KV] --> B[Ingest\nformat auto-detect]
    B --> C[Normalize\ncanonical taxonomy + timestamps]
    C --> D[Detection Engine\nSigma-style rules]
    D --> E[Correlation Engine\nsliding-window aggregation]
    D --> F[Alert aggregation\ndedup + counts]
    E --> F
    F --> G[Scoring\n0-100 + verdict]
    G --> H[Reporters\nconsole / JSON / CSV / SARIF / HTML]
```

## Stage 1 - Ingest (`ingest.py`)

A content sniffer (`detect_format`) classifies each file as `jsonl`, `json`,
`csv`, `syslog` or `kv`, then the matching streaming parser yields raw field
dicts. Nested JSON (e.g. Sysmon `EventData`) is flattened to dotted keys, and
unstructured syslog bodies are lightly enriched (source IP / user extraction)
so that free-text `auth.log` lines become queryable.

## Stage 2 - Normalize (`normalizer.py`)

Every event is mapped onto a vendor-neutral taxonomy via an alias table
(`TargetUserName` / `rhost` / `clientip` -> `user` / `src_ip`). Original fields
are retained, so rules can target either the canonical name or the raw field.
Timestamps are parsed from ISO-8601, epoch, Apache and syslog formats; naive
values are assumed UTC for deterministic correlation windows.

## Stage 3 - Detection Engine (`rules/engine.py`, `rules/matcher.py`)

Detection rules are a Sigma-compatible subset:

* **Selections** - maps of `field` / `field|modifier` criteria. Modifiers
  include `contains`, `startswith`, `endswith`, `re`, `cidr`, numeric
  comparisons (`gt`/`lt`/...), `all`, and `not`. List values are OR by default.
* **Conditions** - a small recursive-descent parser evaluates expressions like
  `selection and not filter`, `1 of selection_*`, `all of them`.

Each rule is compiled once and run against every event; matches produce one
`Alert` and are indexed by rule id for the next stage.

## Stage 4 - Correlation Engine (`correlation.py`)

Consumes the per-rule match index and applies stateful, sliding-window logic:

| Type                 | Question answered                                        |
|----------------------|----------------------------------------------------------|
| `event_count`        | N matching events for one entity within a window?        |
| `value_count`        | N *distinct* field values for one entity within a window?|
| `temporal_sequence`  | base rules observed in order within a window?            |

This is what turns "a failed login" into "a brute-force attack" and "a
brute-force then a success" into "a likely account takeover".

## Stage 5 - Aggregate, Score & Report

`alerts.py` collapses duplicate `(rule_id, entity)` alerts into a single hit
with a count and a first/last-seen window. `scoring.py` computes a capped 0-100
risk score (per-severity weights, each capped so a low-severity flood can't
dominate) and a five-level verdict. Reporters render to console (Rich), JSON,
CSV, SARIF 2.1.0 (for GitHub Code Scanning) and a self-contained HTML dashboard.

## Design principles

* **Offline by construction** - zero network calls, no telemetry, no remote
  rule downloads. Safe for air-gapped IR and CI.
* **Detection-as-code** - rules are version-controllable YAML, decoupled from
  the engine.
* **Defensive parsing** - malformed rules/inputs degrade gracefully instead of
  crashing the run.
* **Deterministic** - identical inputs always produce identical output, which
  makes the tool trivially testable and CI-friendly.
