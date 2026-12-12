"""
SNMK Multi-Format Cyber Reporting and Compliance Export API Router
Generates OASIS SARIF 2.1.0, HTML executive briefs, PDF, JSON, CSV, and Markdown exports.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Optional
from fastapi import APIRouter, HTTPException, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

from core.database import db
from core.persistent_store import persistent_store
from core.time_utils import format_dual_timestamp
from reports.generator import ReportGenerator

logger = logging.getLogger("snmk.api.reports")
router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/export")
async def export_latest_report(format: str = "json", scan_id: Optional[str] = None):
    """Export an authoritative report built from persisted records across JSON, CSV, XML, HTML, PDF, Markdown, and SARIF 2.1.0."""
    with db.get_connection() as conn:
        if scan_id:
            row = conn.execute("SELECT id FROM scans WHERE id = ?", (scan_id,)).fetchone()
        else:
            row = conn.execute("SELECT id FROM scans ORDER BY created_at DESC LIMIT 1").fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="No scan records available to export")

    sid = row[0]
    fmt = format.lower().strip()
    scan = db.get_scan(sid)
    findings = db.list_findings(sid)

    if scan is not None:
        generator = ReportGenerator(scan, findings)
        safe_id = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in sid)
        # Rendering is CPU-bound (HTML templating, SARIF/XML serialisation, PDF
        # layout). Keep it off the event loop so the rest of the API stays
        # responsive while a large report is produced.
        if fmt == "sarif":
            return Response(
                content=await asyncio.to_thread(generator.generate_sarif),
                media_type="application/sarif+json",
                headers={"Content-Disposition": f"attachment; filename=snmk_{safe_id}.sarif"},
            )
        if fmt == "xml":
            return Response(
                content=await asyncio.to_thread(generator.generate_xml),
                media_type="application/xml",
                headers={"Content-Disposition": f"attachment; filename=snmk_{safe_id}.xml"},
            )
        if fmt == "html":
            return HTMLResponse(
                content=await asyncio.to_thread(generator.generate_html),
                headers={"Content-Disposition": f"attachment; filename=snmk_{safe_id}.html"},
            )
        if fmt in ("markdown", "md"):
            return PlainTextResponse(
                content=await asyncio.to_thread(generator.generate_markdown),
                media_type="text/markdown",
                headers={"Content-Disposition": f"attachment; filename=snmk_{safe_id}.md"},
            )
        if fmt == "pdf":
            pdf_bytes = await asyncio.to_thread(generator.generate_pdf)
            if not pdf_bytes:
                raise HTTPException(status_code=503, detail="PDF generator unavailable")
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f"attachment; filename=snmk_{safe_id}_audit_report.pdf"},
            )
        if fmt == "csv":
            return Response(
                content=await asyncio.to_thread(generator.generate_csv),
                media_type="text/csv",
                headers={"Content-Disposition": f"attachment; filename=snmk_{sid}.csv"},
            )

    # Only the persistent-store fallback and the JSON envelope need these
    # records; loading them for every format was wasted work.
    p_findings = persistent_store.get_findings(sid)
    subdomains = persistent_store.get_subdomains(sid)

    if fmt == "csv":
        lines = ["scan_id,title,severity,scanner,evidence"]
        for f in p_findings:
            cells = [sid, f.get("finding_title", ""), f.get("severity", ""), f.get("scanner_name", ""), f.get("evidence", "")]
            lines.append(",".join('"' + str(c).replace('"', '""') + '"' for c in cells))
        return PlainTextResponse("\n".join(lines), media_type="text/csv")

    if fmt == "json":
        return {
            "scan_id": sid,
            "format": "json",
            "generated_at": format_dual_timestamp(),
            "findings_count": len(p_findings),
            "subdomains_count": len(subdomains),
            "findings": p_findings,
            "subdomains": subdomains,
        }

    raise HTTPException(status_code=400, detail=f"Unsupported report format: {format}")


@router.get("/vulnerability-assessment/templates")
async def list_report_templates() -> dict[str, Any]:
    """List available standardized cybersecurity report templates (Executive, Technical, Compliance, SARIF)."""
    return {
        "templates": [
            {"id": "executive", "name": "Executive Brief", "description": "High-level risk posture and business impact"},
            {"id": "technical", "name": "Technical In-Depth", "description": "Reproducible vulnerability PoCs and endpoints"},
            {"id": "compliance", "name": "Regulatory Compliance", "description": "OWASP Top 10, NIST, and ISO 27001 mapping"},
            {"id": "sarif", "name": "OASIS SARIF 2.1.0", "description": "Standardized static/dynamic analysis interchange format"},
        ]
    }
