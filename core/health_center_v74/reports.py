"""Sanitized diagnostic report exports (HTML, CSV, JSON, PDF via Typst) for SNMK V7.4.

Protections:
- Secret redaction via redact_dict/redact_text.
- CSV formula-injection neutralization (prefix =, +, -, @, \\t, \\r with ').
- Strict html.escape() in offline self-contained HTML reports (zero external CDNs).
- Safe sanitized Content-Disposition filenames.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
from typing import Any

from core.health_center_v74.models import redact_dict, redact_text, utc_now_iso


def safe_filename(run_id: str, ext: str) -> str:
    clean_id = re.sub(r"[^A-Za-z0-9_-]", "_", str(run_id or "run"))
    clean_id = re.sub(r"_+", "_", clean_id).strip("_")[:64] or "run"
    clean_ext = re.sub(r"[^a-z0-9]", "", str(ext or "json").lower())[:8] or "json"
    return f"snmk-v74-health-{clean_id}.{clean_ext}"


def _csv_safe(value: Any) -> str:
    text = redact_text("" if value is None else str(value), 1200)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_json_report(
    run: dict[str, Any],
    results: list[dict[str, Any]],
    issues: list[dict[str, Any]],
    repairs: list[dict[str, Any]],
    comparison: dict[str, Any] | None = None,
) -> bytes:
    payload = redact_dict({
        "report_format": "snmk-v74-health-report",
        "generated_at": utc_now_iso(),
        "run": run,
        "summary": {
            "total": run.get("total_checks", len(results)),
            "completed": run.get("completed_checks", 0),
            "passed": run.get("passed", 0),
            "warnings": run.get("warnings", 0),
            "failed": run.get("failed", 0),
            "blocked": run.get("blocked", 0),
            "skipped": run.get("skipped", 0),
            "cancelled": run.get("cancelled", 0),
            "unavailable": run.get("unavailable", 0),
            "pending": run.get("pending", 0),
        },
        "issues": issues,
        "results": results,
        "repair_history": repairs,
        "comparison": comparison,
        "coverage_limitations": [
            "Optional external provider credentials that are unconfigured are classified honestly and never trigger billable probes.",
            "External security scans, malware execution, and evidence uploads are never run by self-diagnostics.",
        ],
    })
    return json.dumps(payload, indent=2).encode("utf-8")


def build_csv_report(run: dict[str, Any], results: list[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "run_id", "component_id", "check_id", "check_name", "status", "severity",
        "duration_ms", "summary", "expected_result", "observed_result",
        "error_category", "remediation", "blocked_by", "repair_available",
        "verification_status", "started_at", "finished_at",
    ])
    for r in results:
        writer.writerow([
            _csv_safe(r.get("run_id") or run.get("run_id")),
            _csv_safe(r.get("component_id")),
            _csv_safe(r.get("check_id")),
            _csv_safe(r.get("check_name")),
            _csv_safe(r.get("status")),
            _csv_safe(r.get("severity")),
            _csv_safe(r.get("duration_ms")),
            _csv_safe(r.get("summary")),
            _csv_safe(r.get("expected_result")),
            _csv_safe(r.get("observed_result")),
            _csv_safe(r.get("error_category")),
            _csv_safe(r.get("remediation")),
            _csv_safe(",".join(r.get("blocked_by") or [])),
            _csv_safe(r.get("repair_available")),
            _csv_safe(r.get("verification_status")),
            _csv_safe(r.get("started_at")),
            _csv_safe(r.get("finished_at")),
        ])
    return buf.getvalue().encode("utf-8")


def build_html_report(
    run: dict[str, Any],
    results: list[dict[str, Any]],
    issues: list[dict[str, Any]],
    repairs: list[dict[str, Any]],
    comparison: dict[str, Any] | None = None,
) -> bytes:
    esc = lambda v: html.escape(redact_text("" if v is None else str(v), 1200))
    status_color = {
        "passed": "#20E6AC",
        "warning": "#FFB647",
        "failed": "#FF526D",
        "blocked": "#FFB647",
        "skipped": "#94ACC5",
        "cancelled": "#94ACC5",
        "unavailable": "#7D93AE",
        "running": "#28DFFF",
        "pending": "#6282A8",
    }
    rows_html = []
    for r in results:
        st = str(r.get("status") or "unknown").lower()
        col = status_color.get(st, "#94ACC5")
        rows_html.append(
            f"<tr>"
            f"<td><code>{esc(r.get('check_id'))}</code></td>"
            f"<td>{esc(r.get('component_id'))}</td>"
            f"<td>{esc(r.get('check_name'))}</td>"
            f"<td><span class='pill' style='color:{col};border-color:{col}55'>{esc(st.upper())}</span></td>"
            f"<td>{esc(r.get('severity'))}</td>"
            f"<td>{esc(r.get('duration_ms'))} ms</td>"
            f"<td>{esc(r.get('summary'))}</td>"
            f"<td>{esc(r.get('remediation'))}</td>"
            f"</tr>"
        )
    issues_html = "".join(
        f"<div class='issue'><strong>{esc(i.get('title'))}</strong> "
        f"<span class='tag'>{esc(i.get('status'))} · {esc(i.get('severity'))}</span>"
        f"<p>{esc(i.get('summary'))}</p>"
        f"<small>Component: {esc(i.get('component_id'))} · Cause: {esc(i.get('remediation') or 'Review details')}</small></div>"
        for i in issues
    ) or "<p class='muted'>No unresolved failures or warnings recorded in this run.</p>"

    repairs_html = "".join(
        f"<tr><td>{esc(rp.get('repair_exec_id'))}</td><td>{esc(rp.get('repair_id'))}</td>"
        f"<td>{esc(rp.get('check_id'))}</td><td>{esc(rp.get('status'))}</td>"
        f"<td>{esc(rp.get('recheck_status'))}</td><td>{esc(rp.get('summary'))}</td></tr>"
        for rp in repairs
    ) or "<tr><td colspan='6' class='muted'>No repair executions recorded.</td></tr>"

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SNMK V7.4 Health Report — {esc(run.get('run_id'))}</title>
<style>
  body {{ margin:0; font-family:Inter,Segoe UI,system-ui,sans-serif; background:#050D1B; color:#EAF5FF; padding:24px; line-height:1.45; }}
  .wrap {{ max-width:1280px; margin:0 auto; }}
  .hdr {{ background:linear-gradient(120deg,#0A1728,#10223A); border:1px solid #20364F; border-radius:14px; padding:20px 24px; margin-bottom:18px; }}
  h1 {{ margin:0 0 6px; font-size:22px; }}
  .meta {{ color:#94ACC5; font-size:12.5px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:12px; margin-bottom:18px; }}
  .kpi {{ background:#0A1728; border:1px solid #20364F; border-radius:12px; padding:14px; }}
  .kpi .lbl {{ color:#94ACC5; font-size:11px; text-transform:uppercase; letter-spacing:.06em; }}
  .kpi .val {{ font-size:26px; font-weight:800; margin-top:4px; }}
  .card {{ background:#0A1728; border:1px solid #20364F; border-radius:12px; padding:16px 18px; margin-bottom:16px; overflow:auto; }}
  h2 {{ margin:0 0 12px; font-size:15px; color:#28DFFF; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid #172B42; text-align:left; vertical-align:top; }}
  th {{ color:#94ACC5; font-weight:600; background:#0D1C31; }}
  code {{ color:#8BDFFF; font-size:11px; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; border:1px solid; font-size:10.5px; font-weight:700; }}
  .issue {{ background:#10223A; border:1px solid #20364F; border-radius:10px; padding:10px 12px; margin-bottom:8px; }}
  .tag {{ color:#FFB647; font-size:11px; margin-left:6px; }}
  .muted {{ color:#94ACC5; font-size:12.5px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1>SNMK V7.4 — Application Health Center Report</h1>
    <div class="meta">Run ID: <code>{esc(run.get('run_id'))}</code> · Mode: {esc(run.get('mode'))} · Status: {esc(run.get('status'))} · App v{esc(run.get('application_version'))} · Commit: {esc(run.get('git_commit'))} · Generated: {esc(utc_now_iso())}</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">All Checks</div><div class="val" style="color:#28DFFF">{esc(run.get('total_checks'))}</div></div>
    <div class="kpi"><div class="lbl">Passed</div><div class="val" style="color:#20E6AC">{esc(run.get('passed'))}</div></div>
    <div class="kpi"><div class="lbl">Warnings</div><div class="val" style="color:#FFB647">{esc(run.get('warnings'))}</div></div>
    <div class="kpi"><div class="lbl">Failed</div><div class="val" style="color:#FF526D">{esc(run.get('failed'))}</div></div>
    <div class="kpi"><div class="lbl">Blocked</div><div class="val" style="color:#FFB647">{esc(run.get('blocked'))}</div></div>
    <div class="kpi"><div class="lbl">Skipped</div><div class="val" style="color:#94ACC5">{esc(run.get('skipped'))}</div></div>
  </div>
  <div class="card"><h2>Needs Attention &amp; Root-Cause Summary</h2>{issues_html}</div>
  <div class="card"><h2>Diagnostic Check Results ({len(results)})</h2>
    <table><thead><tr><th>Check ID</th><th>Component</th><th>Name</th><th>Status</th><th>Severity</th><th>Duration</th><th>Summary</th><th>Remediation</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody></table>
  </div>
  <div class="card"><h2>Repair Audit History</h2>
    <table><thead><tr><th>Exec ID</th><th>Repair</th><th>Check</th><th>Status</th><th>Recheck</th><th>Summary</th></tr></thead>
    <tbody>{repairs_html}</tbody></table>
  </div>
  <div class="card"><h2>Coverage Limitations &amp; Redaction Policy</h2>
    <p class="muted">All credentials, tokens, passwords, and session values are redacted prior to export. Missing optional API credentials are not classified as software bugs. No billable AI inference, external security scans, or malware execution occur during self-diagnostics. This HTML report is fully self-contained and opens offline.</p>
  </div>
</div>
</body>
</html>"""
    return doc.encode("utf-8")


def build_pdf_report(run: dict[str, Any], results: list[dict[str, Any]], issues: list[dict[str, Any]]) -> bytes:
    """Compile a clean PDF report via Typst (existing approved PDF engine)."""
    import typst

    def t_esc(v: Any) -> str:
        s = redact_text("" if v is None else str(v), 300)
        for ch in ("\\", "#", "*", "_", "[", "]", "$", "@", "<", ">"):
            s = s.replace(ch, "\\" + ch)
        return s

    rows = "\n".join(
        f"  [{t_esc(r.get('check_id'))}], [{t_esc(str(r.get('status','')).upper())}], [{t_esc(r.get('duration_ms'))} ms], [{t_esc(r.get('summary'))}],"
        for r in results[:80]
    )
    markup = f"""
#set page(paper: "a4", margin: 1.4cm)
#set text(size: 9pt)
= SNMK V7.4 — Application Health Center Report
Run ID: {t_esc(run.get('run_id'))} | Mode: {t_esc(run.get('mode'))} | Status: {t_esc(run.get('status'))}
App Version: {t_esc(run.get('application_version'))} | Commit: {t_esc(run.get('git_commit'))}

== Summary
Total: {int(run.get('total_checks') or 0)} | Passed: {int(run.get('passed') or 0)} | Warnings: {int(run.get('warnings') or 0)} | Failed: {int(run.get('failed') or 0)} | Blocked: {int(run.get('blocked') or 0)} | Skipped: {int(run.get('skipped') or 0)}

== Diagnostic Results
#table(
  columns: (2.6fr, 1fr, 0.9fr, 4fr),
  inset: 5pt,
  [*Check ID*], [*Status*], [*Duration*], [*Summary*],
{rows}
)
"""
    return typst.compile(markup.encode("utf-8"))
