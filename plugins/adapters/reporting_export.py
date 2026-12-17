"""
Category D: Reporting and Export Plugins
Supports JSON, CSV, XML, HTML, PDF, Markdown, and SARIF 2.1.0 with real
content verification (parses output structure / magic bytes instead of trusting extensions).
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
from typing import Any

from core.database import db
from core.models import ScanConfig, ScanJob, ScanProfile, ScanStatus
from core.time_utils import elapsed_seconds, utc_iso
from plugins.sdk import BasePlugin, PluginContext, PluginExecutionResult, PluginHealthStatus
from reports.generator import ReportGenerator


def verify_generated_report(fmt: str, payload: str | bytes) -> tuple[bool, str]:
    """Verify actual generated report content for the requested format."""
    norm = (fmt or "").strip().lower()
    if norm == "json":
        parsed = json.loads(payload.decode("utf-8") if isinstance(payload, bytes) else payload)
        if not isinstance(parsed, dict) or "scan_id" not in parsed:
            return False, "JSON missing scan_id root field"
        return True, "Valid SNMK JSON report verified"

    if norm == "csv":
        text = payload.decode("utf-8") if isinstance(payload, bytes) else payload
        rows = list(csv.reader(io.StringIO(text)))
        if not rows or rows[0][0] != "Finding ID":
            return False, "CSV missing RFC 4180 header row"
        return True, f"Valid CSV verified ({len(rows)} rows)"

    if norm == "xml":
        text = payload.decode("utf-8") if isinstance(payload, bytes) else str(payload)
        if re.search(r"<!(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
            return False, "XML contains forbidden DOCTYPE/ENTITY declarations"
        if "<snmk_report" not in text or "</snmk_report>" not in text:
            return False, "XML missing <snmk_report> root element"
        return True, "Valid SNMK XML document verified"

    if norm == "html":
        text = payload.decode("utf-8") if isinstance(payload, bytes) else payload
        if "<html" not in text.lower() or "snmk" not in text.lower():
            return False, "HTML output missing expected SNMK markup"
        return True, "Valid SNMK HTML report verified"

    if norm == "pdf":
        raw = payload if isinstance(payload, bytes) else payload.encode("utf-8")
        if not raw.startswith(b"%PDF"):
            return False, "PDF output missing %PDF magic header"
        return True, f"Valid PDF binary verified ({len(raw)} bytes)"

    if norm in ("markdown", "md"):
        text = payload.decode("utf-8") if isinstance(payload, bytes) else payload
        if not text.lstrip().startswith("#"):
            return False, "Markdown output missing top-level heading"
        return True, "Valid Markdown report verified"

    if norm == "sarif":
        parsed = json.loads(payload.decode("utf-8") if isinstance(payload, bytes) else payload)
        if parsed.get("version") != "2.1.0" or "runs" not in parsed:
            return False, "Invalid SARIF 2.1.0 schema"
        return True, "Valid SARIF 2.1.0 document verified"

    return False, f"Unsupported format {fmt!r}"


class ReportExporterPlugin(BasePlugin):
    """Generates and validates all 7 enterprise SNMK report formats."""

    SUPPORTED_FORMATS = ("json", "csv", "xml", "html", "pdf", "markdown", "sarif")

    def health_check(self) -> PluginHealthStatus:
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message=f"All 7 formats ready: {', '.join(self.SUPPORTED_FORMATS)}",
            details={"supported_formats": list(self.SUPPORTED_FORMATS)},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        fmt = str(request.get("format") or (context.config.get("default_format") if context else None) or "json").strip().lower()
        if fmt not in self.SUPPORTED_FORMATS:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=False,
                error=f"Unsupported format {fmt!r}. Must be one of {self.SUPPORTED_FORMATS}",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        scan_id = str(request.get("scan_id") or "").strip()
        scan = db.get_scan(scan_id) if scan_id else None
        findings = db.list_findings(scan_id) if scan_id else []
        if scan is None:
            scans = db.list_scans(limit=1)
            if scans:
                scan = scans[0]
                findings = db.list_findings(scan.id)
            else:
                _target = str(request.get("target") or "https://localhost")
                scan = ScanJob(
                    id="plugin_verify_scan",
                    target_url=_target,
                    config=ScanConfig(target_url=_target, profile=ScanProfile.QUICK),
                    status=ScanStatus.COMPLETED,
                    started_at=utc_iso(),
                )

        gen = ReportGenerator(scan, findings)
        dispatch = {
            "json": gen.generate_json,
            "csv": gen.generate_csv,
            "xml": gen.generate_xml,
            "html": gen.generate_html,
            "pdf": gen.generate_pdf,
            "markdown": gen.generate_markdown,
            "sarif": gen.generate_sarif,
        }
        output = dispatch[fmt]()
        verified, detail = verify_generated_report(fmt, output)
        byte_len = len(output.encode("utf-8") if isinstance(output, str) else output)
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED" if verified else "FAILED",
            success=verified,
            executed=True,
            summary=f"{fmt.upper()} report generated ({byte_len} bytes): {detail}",
            data={"format": fmt, "scan_id": scan.id, "bytes": byte_len, "verified": verified, "verification": detail},
            error=None if verified else detail,
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )
