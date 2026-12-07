"""
SNMK Risk API
=============
Business-risk heatmap and summary derived from persisted findings.

The technical CVSS severity and the business risk stay separate measurements:
``severity_breakdown`` is technical, the heatmap is business risk.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from core.app_security import require_role
from core.database import db
from core.risk_heatmap import build_heatmap

router = APIRouter(prefix="/api/reports", tags=["Risk Analysis"])


def _findings(scan_id: str | None, limit: int) -> list[Any]:
    if scan_id:
        return db.list_findings(scan_id)[:limit]
    return db.list_findings(limit=limit)


@router.get("/risk-heatmap", dependencies=[Depends(require_role(["admin", "operator"]))])
async def risk_heatmap(
    scan_id: str | None = None,
    limit: int = Query(5000, ge=1, le=20000),
) -> dict[str, Any]:
    """Likelihood x impact heatmap for a scan (or all findings)."""
    heatmap = build_heatmap(_findings(scan_id, limit))
    heatmap["scan_id"] = scan_id
    return heatmap


@router.get("/risk-summary", dependencies=[Depends(require_role(["admin", "operator"]))])
async def risk_summary(
    scan_id: str | None = None,
    limit: int = Query(5000, ge=1, le=20000),
) -> dict[str, Any]:
    """Compact business-risk summary with the technical severity kept apart."""
    findings = _findings(scan_id, limit)
    heatmap = build_heatmap(findings)
    severity: dict[str, int] = {}
    for finding in findings:
        raw = finding.get("severity") if isinstance(finding, dict) else getattr(finding, "severity", None)
        label = str(getattr(raw, "value", raw) or "UNCLASSIFIED").upper()
        severity[label] = severity.get(label, 0) + 1
    return {
        "success": True,
        "scan_id": scan_id,
        "total_findings": len(findings),
        "technical_severity": severity,
        "business_risk": heatmap["risk_counts"],
        "unclassified_count": heatmap["unclassified_count"],
        "top_risk_cells": [
            {
                "likelihood": cell["likelihood"],
                "impact": cell["impact"],
                "risk": cell["risk"],
                "count": len(cell["findings"]),
            }
            for cell in heatmap["ranked_cells"]
            if cell["findings"]
        ][:5],
    }
