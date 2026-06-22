#!/usr/bin/env bash
# Bootstrap a local development environment for LogSentry.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[*] Creating virtual environment (.venv)"
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

echo "[*] Installing LogSentry (editable) + dev dependencies"
pip install --upgrade pip
pip install -e .
pip install -r requirements-dev.txt

echo "[*] Running the quality gate"
black --check src/ tests/ --line-length 88
ruff check src/ tests/
mypy src/logsentry --ignore-missing-imports --no-strict-optional
bandit -r src/ -ll
pytest tests/ --cov=src/logsentry --cov-report=term-missing --cov-fail-under=80

echo "[+] Done. Try: logsentry scan examples/sample_logs"
