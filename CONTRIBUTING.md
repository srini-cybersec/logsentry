# Contributing to LogSentry

Thanks for your interest in improving LogSentry!

## Development setup

```bash
git clone https://github.com/srini-cybersec/logsentry
cd logsentry
./scripts/setup.sh        # venv + deps + full quality gate
```

## Quality gate

All changes must pass the same checks CI runs:

```bash
black src/ tests/ --line-length 88
ruff check src/ tests/
mypy src/logsentry --ignore-missing-imports --no-strict-optional
bandit -r src/ -ll
pytest tests/ --cov=src/logsentry --cov-report=term-missing --cov-fail-under=80
```

## Adding a detection rule

1. Drop a Sigma-style YAML document into `src/logsentry/rules/builtin/` (or your
   own rule directory passed via `--rules`).
2. Give it a unique `id`, a `level`, a `detection` block and a `condition`.
3. Add `attack.tXXXX` tags so the MITRE technique is surfaced in reports.
4. Add a fixture/test under `tests/` demonstrating it fires (and does not
   over-fire). See `tests/test_loader.py` for examples.

## Adding a correlation rule

Use `type: correlation` with a `correlation` block (`event_count`,
`value_count`, or `temporal_sequence`). Reference base detection rule ids in
`rules:` and pick a `group-by` entity plus a `timespan`.

## Commit style

Conventional commits (`feat:`, `fix:`, `docs:`, `test:`...). Keep PRs focused
and include tests for new behaviour.

## Reporting security issues

Please do not open public issues for vulnerabilities. See `SECURITY.md`.
