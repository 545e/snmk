"""
SNMK Assessment Comparison API
==============================
Compares two stored assessments and persists the result for later retrieval.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.assessment_comparison import compare_assessments
from core.database import db
from core.persistent_store import persistent_store

router = APIRouter(prefix="/api/assessments", tags=["Assessment Comparison"])


class CompareRequest(BaseModel):
    base_scan_id: str = Field(..., min_length=1)
    compare_scan_id: str = Field(..., min_length=1)


def _scan_payload(scan: Any) -> dict[str, Any]:
    if scan is None:
        return {}
    if isinstance(scan, dict):
        return scan
    return {
        "id": getattr(scan, "id", None),
        "target_url": getattr(scan, "target_url", None),
        "status": getattr(getattr(scan, "status", None), "value", getattr(scan, "status", None)),
        "profile": getattr(getattr(scan, "profile", None), "value", getattr(scan, "profile", None)),
    }


@router.post("/compare", dependencies=[Depends(require_role(["admin", "operator"]))])
async def compare_two_assessments(req: CompareRequest) -> dict[str, Any]:
    """Compares two assessments and stores the comparison on the newer scan."""
    base = _scan_payload(db.get_scan(req.base_scan_id))
    compare = _scan_payload(db.get_scan(req.compare_scan_id))
    if not base or not compare:
        raise HTTPException(status_code=404, detail="One or both assessments were not found.")

    result = compare_assessments(
        base,
        compare,
        db.list_findings(req.base_scan_id),
        db.list_findings(req.compare_scan_id),
        db.list_http_transactions(scan_id=req.base_scan_id, limit=1000),
        db.list_http_transactions(scan_id=req.compare_scan_id, limit=1000),
    )
    try:
        persistent_store.record_result(
            req.compare_scan_id,
            f"comparison_{req.base_scan_id}",
            result,
        )
        result["persisted"] = True
    except Exception:  # noqa: BLE001
        result["persisted"] = False
    return result


@router.get("/{assessment_id}/comparisons", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_comparisons(assessment_id: str) -> dict[str, Any]:
    """Returns stored comparisons for an assessment."""
    items = []
    try:
        for row in persistent_store.get_results(assessment_id):
            if str(row.get("result_type") or "").startswith("comparison_"):
                import json

                payload = json.loads(row.get("result_data") or "{}")
                items.append({"result_type": row.get("result_type"), **payload})
    except Exception:  # noqa: BLE001
        items = []
    return {"assessment_id": assessment_id, "total": len(items), "comparisons": items}
