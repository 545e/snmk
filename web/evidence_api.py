"""
SNMK Evidence Explorer API
==========================
Lists, filters and verifies stored evidence records. Evidence is redacted at
collection time; integrity is verified whenever a record is read.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from core.app_security import require_role
from core.database import db
from core.evidence_store import build_evidence_from_finding, verify_integrity

router = APIRouter(prefix="/api", tags=["Evidence Explorer"])


@router.get("/evidence", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_evidence(
    finding_id: str | None = None,
    scan_id: str | None = None,
    endpoint: str | None = None,
    http_status_code: int | None = None,
    evidence_type: str | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """Filterable, paginated evidence listing."""
    rows = db.list_evidence(
        finding_id=finding_id,
        scan_id=scan_id,
        endpoint=endpoint,
        http_status_code=http_status_code,
        evidence_type=evidence_type,
        limit=limit,
        offset=offset,
    )
    for row in rows:
        row["integrity_verified"] = verify_integrity(row)
    return {"total": len(rows), "limit": limit, "offset": offset, "evidence": rows}


@router.get("/evidence/{evidence_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def get_evidence(evidence_id: str) -> dict[str, Any]:
    """One evidence record, with its integrity re-checked on access."""
    row = db.get_evidence(evidence_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Evidence {evidence_id} not found.")
    row["integrity_verified"] = verify_integrity(row)
    return row


@router.get("/findings/{finding_id}/evidence", dependencies=[Depends(require_role(["admin", "operator"]))])
async def collect_finding_evidence(finding_id: str) -> dict[str, Any]:
    """Collects, redacts and persists the evidence attached to a finding."""
    finding = db.get_finding(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found.")

    records = build_evidence_from_finding(finding)
    persisted = []
    for record in records:
        payload = record.model_dump()
        try:
            db.save_evidence(payload)
            payload["persisted"] = True
        except Exception:  # noqa: BLE001
            payload["persisted"] = False
        payload["integrity_verified"] = verify_integrity(payload)
        persisted.append(payload)
    return {"finding_id": finding_id, "total": len(persisted), "evidence": persisted}
