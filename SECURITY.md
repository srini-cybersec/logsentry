# Security Policy

## Reporting a vulnerability

Email **srinijakolapalli86@gmail.com** with details and reproduction steps.
Please allow up to 7 days for an initial response before public disclosure.

## Threat model & guarantees

LogSentry is a **defensive, read-only, offline** tool:

* It makes **zero network calls** and ships no telemetry.
* It only **reads** the log files you point it at and **writes** the report you
  request - it never modifies input data.
* Rule files are parsed with `yaml.safe_load_all` (no arbitrary object
  construction) and regular expressions from rules are executed against event
  fields only.
* The published Docker image runs as a non-root user (UID 10001) with a
  read-only root filesystem, all Linux capabilities dropped, and no network.

## Hardening notes

* Treat third-party rule packs as untrusted input - review regex patterns for
  catastrophic backtracking before loading large rule sets.
* Reports may contain redacted-but-sensitive evidence snippets; store them with
  the same care as the source logs.
