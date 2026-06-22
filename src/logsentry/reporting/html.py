"""Self-contained HTML report renderer (no external assets, no JS frameworks)."""

from __future__ import annotations

import html as html_lib

from ..models import ScanResult

_SEVERITY_COLOR = {
    "Critical": "#7c1d1d",
    "High": "#b45309",
    "Medium": "#a16207",
    "Low": "#1d4ed8",
    "Info": "#475569",
}

_VERDICT_COLOR = {
    "CRITICAL": "#7c1d1d",
    "HIGH_RISK": "#b45309",
    "MODERATE": "#a16207",
    "LOW_RISK": "#1d4ed8",
    "CLEAN": "#15803d",
}


def render(result: ScanResult) -> str:
    summary = result.to_dict()["summary"]
    verdict_color = _VERDICT_COLOR.get(result.verdict, "#475569")
    rows = "\n".join(_alert_row(a) for a in result.alerts) or _empty_row()
    sev_chips = "".join(
        _chip(label, count)
        for label, count in summary["severity_counts"].items()
        if count
    )
    return _TEMPLATE.format(
        verdict=html_lib.escape(result.verdict),
        verdict_color=verdict_color,
        risk_score=result.risk_score,
        events_total=summary["events_total"],
        rules_loaded=summary["rules_loaded"],
        alerts_total=summary["alerts_total"],
        sev_chips=sev_chips,
        rows=rows,
    )


def _chip(label: str, count: int) -> str:
    color = _SEVERITY_COLOR.get(label, "#475569")
    return (
        f'<span class="chip" style="background:{color}">'
        f"{html_lib.escape(label)}: {count}</span>"
    )


def _alert_row(alert) -> str:
    data = alert.to_dict()
    color = _SEVERITY_COLOR.get(data["severity"], "#475569")
    mitre = ", ".join(data["mitre"]) or "-"
    evidence = html_lib.escape(data["evidence"][0]["raw"] if data["evidence"] else "")[
        :300
    ]
    return f"""<tr>
  <td><span class="sev" style="background:{color}">{html_lib.escape(data['severity'])}</span></td>
  <td><code>{html_lib.escape(data['rule_id'])}</code></td>
  <td>{html_lib.escape(data['title'])}<br><small>{html_lib.escape(data['message'])}</small></td>
  <td>{html_lib.escape(data['kind'])}</td>
  <td>{html_lib.escape(data['entity']) or '-'}</td>
  <td style="text-align:center">{data['count']}</td>
  <td>{html_lib.escape(mitre)}</td>
  <td><code class="evi">{evidence}</code></td>
</tr>"""


def _empty_row() -> str:
    return (
        '<tr><td colspan="8" style="text-align:center;padding:24px">'
        "No alerts raised. </td></tr>"
    )


_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogSentry Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 0;
         background: #0f172a; color: #e2e8f0; }}
  header {{ padding: 24px 32px; background: #1e293b; border-bottom: 3px solid {verdict_color}; }}
  h1 {{ margin: 0; font-size: 22px; }}
  .verdict {{ display:inline-block; margin-top:8px; padding:6px 14px; border-radius:6px;
             background:{verdict_color}; font-weight:700; letter-spacing:.5px; }}
  .grid {{ display:flex; gap:16px; flex-wrap:wrap; padding:24px 32px; }}
  .card {{ background:#1e293b; border-radius:10px; padding:16px 20px; min-width:140px; }}
  .card .n {{ font-size:28px; font-weight:700; }}
  .card .l {{ font-size:12px; text-transform:uppercase; color:#94a3b8; }}
  .chip, .sev {{ color:#fff; padding:3px 9px; border-radius:12px; font-size:12px;
                font-weight:600; margin-right:6px; }}
  table {{ width:calc(100% - 64px); margin:0 32px 40px; border-collapse:collapse;
          background:#1e293b; border-radius:10px; overflow:hidden; }}
  th, td {{ padding:11px 14px; text-align:left; font-size:13px;
           border-bottom:1px solid #334155; vertical-align:top; }}
  th {{ background:#0f172a; text-transform:uppercase; font-size:11px; color:#94a3b8; }}
  code {{ background:#0f172a; padding:2px 6px; border-radius:4px; font-size:12px; }}
  code.evi {{ display:block; white-space:pre-wrap; word-break:break-all; }}
  small {{ color:#94a3b8; }}
</style>
</head>
<body>
<header>
  <h1> LogSentry &mdash; SIEM Detection Report</h1>
  <div class="verdict">{verdict} &middot; risk {risk_score}/100</div>
</header>
<div class="grid">
  <div class="card"><div class="n">{events_total}</div><div class="l">Events</div></div>
  <div class="card"><div class="n">{rules_loaded}</div><div class="l">Rules</div></div>
  <div class="card"><div class="n">{alerts_total}</div><div class="l">Alerts</div></div>
  <div class="card"><div class="l">Severity</div><div style="margin-top:8px">{sev_chips}</div></div>
</div>
<table>
  <thead><tr>
    <th>Severity</th><th>Rule</th><th>Detection</th><th>Kind</th>
    <th>Entity</th><th>Hits</th><th>MITRE</th><th>Evidence</th>
  </tr></thead>
  <tbody>
  {rows}
  </tbody>
</table>
</body>
</html>
"""
