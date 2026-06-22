# LogSentry

> Offline SIEM detection & correlation engine with Sigma-style detection-as-code, stateful correlation, MITRE ATT&CK tagging, and SARIF output.

[![CI](https://github.com/srini-cybersec/logsentry/actions/workflows/ci.yml/badge.svg)](https://github.com/srini-cybersec/logsentry/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Coverage](https://img.shields.io/badge/coverage-95%25-brightgreen.svg)](#testing)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

LogSentry is a **pure-Python, fully offline** security-monitoring engine. Point
it at log files, and it normalizes them onto a common taxonomy, evaluates
**Sigma-style detection rules**, runs a **stateful correlation engine** (brute
force, port scans, attack sequences), and emits scored, MITRE ATT&CK-tagged
alerts as console / JSON / CSV / **SARIF 2.1.0** / HTML.

It is the kind of detection core that sits at the heart of a SIEM - but small
enough to run in CI, on a forensic workstation, or inside an air-gapped network.

---

## Why LogSentry?

Most "log analysis" scripts hard-code a handful of `grep` patterns. Real
detection engineering needs three things LogSentry provides out of the box:

1. **Detection-as-code** - portable, reviewable YAML rules (a Sigma-compatible
   subset) decoupled from the engine, so detections live in version control.
2. **Correlation, not just matching** - a single failed login is noise; *five
   in sixty seconds followed by a success* is an incident. LogSentry models that
   with sliding-window `event_count`, `value_count` and `temporal_sequence`
   rules.
3. **Source-agnostic normalization** - one rule referencing `user` / `src_ip`
   fires whether the event came from Windows Security, sshd, Sysmon or a
   firewall, thanks to a field-alias taxonomy.

All of it offline: **zero network calls, no telemetry, no API keys.**

## Features

- **5 ingest formats, auto-detected**: JSONL, JSON arrays (incl. `{"records":[]}`
  wrappers), CSV, RFC-3164 syslog, and `key=value` logfmt.
- **Field normalization** onto a vendor-neutral schema (`TargetUserName` /
  `rhost` / `clientip` -> `user` / `src_ip` ...), with robust timestamp parsing
  (ISO-8601, epoch ms/s, Apache, syslog).
- **Sigma-style detection engine** with `contains`, `startswith`, `endswith`,
  `re`, `cidr`, numeric comparisons, `all`/`not` modifiers, and a real condition
  parser (`selection and not filter`, `1 of selection_*`, `all of them`).
- **Correlation engine**: `event_count`, `value_count` (distinct), and
  `temporal_sequence` over configurable time windows and entities.
- **24 built-in rules** (19 detection + 5 correlation) across Linux auth,
  Windows Security, Sysmon process creation, and web-server attacks - all
  MITRE ATT&CK-tagged.
- **Risk scoring**: capped 0-100 score with `CRITICAL` / `HIGH_RISK` /
  `MODERATE` / `LOW_RISK` / `CLEAN` verdicts.
- **5 report formats**: Rich console, JSON, CSV, **SARIF 2.1.0** (GitHub Code
  Scanning), self-contained HTML dashboard.
- **CI/CD-ready**: `--fail-on` threshold for pipeline gating, hardened non-root
  Docker image, full GitHub Actions workflow.

## Architecture

```
 logs ──▶ Ingest ──▶ Normalize ──▶ Detection Engine ──┬─▶ Correlation Engine ──┐
 (5 fmts) (sniff)   (taxonomy)     (Sigma rules)       │   (sliding windows)    │
                                                       └────────────┬───────────┘
                                                                    ▼
                                       Aggregate ─▶ Score (0-100) ─▶ Reports
                                       (dedup)      + verdict        (console/JSON/
                                                                      CSV/SARIF/HTML)
```

See [docs/architecture.md](docs/architecture.md) for the full design and a
Mermaid diagram.

## Installation

```bash
# From source (recommended while pre-release)
git clone https://github.com/srini-cybersec/logsentry
cd logsentry
pip install -e .

# Or build a wheel
pip install build && python -m build
```

Requires Python 3.11+. Runtime dependencies are minimal: `click`, `rich`,
`PyYAML`.

## Quick start

```bash
# Scan a directory of logs with the built-in rules
logsentry scan examples/sample_logs

# Force-fail a CI job if anything HIGH or worse is found
logsentry scan /var/log/auth.log --fail-on high

# Produce SARIF for GitHub Code Scanning
logsentry scan ./logs --format sarif -o logsentry.sarif

# Generate an HTML dashboard
logsentry scan ./logs --format html -o report.html

# List every loaded rule (built-in + custom)
logsentry rules --rules ./my-rules/
```

### Example output

```
╭───────────────────────────── LogSentry ─────────────────────────────╮
│ Verdict:  CRITICAL    Risk score: 100/100                            │
│ Events: 26   Rules: 24   Alerts: 20                                  │
╰──────────────────────────────────────────────────────────────────────╯
Info: 3  Low: 3  Medium: 3  High: 8  Critical: 3

┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┓
┃ Sev      ┃ Rule                        ┃ Kind        ┃ Entity             ┃ MITRE       ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━┩
│ Critical │ corr-ssh-bruteforce-success │ correlation │ src_ip=203.0.113.66│ T1110.001   │
│ Critical │ sysmon-lsass-access         │ detection   │ command_line=...   │ T1003.001   │
│ Critical │ web-shell-access            │ detection   │ url=/uploads/...   │ T1505.003   │
│ High     │ corr-ssh-bruteforce         │ correlation │ src_ip=203.0.113.66│ T1110.001   │
│ High     │ corr-win-bruteforce         │ correlation │ user=administrator │ T1110       │
└──────────┴─────────────────────────────┴─────────────┴────────────────────┴─────────────┘
```

## Writing detection rules

Rules are Sigma-style YAML. Drop them in a directory and pass `--rules ./dir`:

```yaml
title: PowerShell encoded command
id: sysmon-powershell-encoded
level: high
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    command_line|contains:
      - '-enc'
      - '-EncodedCommand'
  powershell:
    process|endswith: ['\powershell.exe', '\pwsh.exe']
  condition: selection and powershell
fields: [command_line, host]
tags:
  - attack.execution
  - attack.t1059.001
remediation: Decode the command, inspect the payload, and isolate the host.
```

### Writing correlation rules

```yaml
title: Successful SSH logon after brute-force
id: corr-ssh-bruteforce-success
type: correlation
level: critical
correlation:
  type: temporal_sequence          # event_count | value_count | temporal_sequence
  rules:                           # base detection rule ids, in order
    - linux-ssh-failed-password
    - linux-ssh-accepted-password
  group-by: [src_ip]               # the entity to correlate on
  timespan: 300s                   # 60s | 5m | 1h ...
  ordered: true
tags: [attack.t1110.001]
remediation: Treat the host as compromised; rotate credentials.
```

## Configuration

Precedence: built-in defaults < `.logsentry.yml` < `LOGSENTRY_*` env vars < CLI
flags. See [`.logsentry.yml.example`](.logsentry.yml.example).

| Env var | Purpose |
|---|---|
| `LOGSENTRY_MIN_SEVERITY` | Suppress alerts below this severity |
| `LOGSENTRY_FAIL_ON` | Exit non-zero at/above this severity |
| `LOGSENTRY_USE_BUILTIN_RULES` | `false` to disable bundled rules |
| `LOGSENTRY_RULE_PATHS` | `os.pathsep`-separated extra rule paths |
| `LOGSENTRY_EXCLUDE_RULES` | Comma-separated rule ids to silence |

## CLI reference

```
logsentry scan <inputs...>     Analyse log files/directories
  --format [console|json|csv|sarif|html]
  -o, --output PATH            Write report to a file
  -r, --rules PATH             Extra rule file(s)/dir(s)  (repeatable)
  --no-builtin                 Disable the bundled rule packs
  --min-severity LEVEL         Suppress alerts below LEVEL
  --fail-on LEVEL              Exit 1 if any alert >= LEVEL
  --exclude-rule ID            Silence a rule  (repeatable)
  --input-format FMT           Force jsonl|json|csv|syslog|kv
  --config PATH                Path to a .logsentry.yml

logsentry rules                List loaded detection & correlation rules
logsentry version              Print version
```

## Docker

```bash
docker build -t logsentry .

# Hardened: non-root, read-only FS, no network, all caps dropped
docker run --rm --network none --read-only \
  -v "$PWD/logs:/data:ro" logsentry scan /data --format json
```

Or use `docker compose run --rm logsentry scan /data`.

## Use as a library

```python
from logsentry import Analyzer, Config

analyzer = Analyzer(Config(use_builtin_rules=True))
result = analyzer.analyze_paths([Path("auth.log")])

print(result.verdict, result.risk_score)
for alert in result.alerts:
    print(alert.rule_id, alert.entity, alert.mitre)
```

See [`examples/demo.py`](examples/demo.py) for a runnable walk-through.

## Testing

```bash
pytest tests/ --cov=src/logsentry --cov-report=term-missing
```

135 tests, **95% coverage**, `black` / `ruff` / `mypy` clean, **zero Bandit
findings**.

## Security considerations

LogSentry is a **defensive, read-only, offline** tool. It never modifies input
logs, makes no network calls, parses rules with `yaml.safe_load_all`, and ships
a hardened non-root container. See [SECURITY.md](SECURITY.md) for the full
threat model.

> **Note**: LogSentry analyses logs you are authorized to access. The bundled
> detections are for monitoring your own environments and for blue-team
> education - use responsibly.

## Contributing

Contributions welcome - see [CONTRIBUTING.md](CONTRIBUTING.md). Please run the
quality gate and add tests for new rules or behaviour.

## License

MIT © srini-cybersec - see [LICENSE](LICENSE).
