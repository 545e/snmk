"""Compliance mapping API: framework posture, controls, mappings and export.

Read endpoints are available to admins and auditors; changing controls or
persisting a mapping run requires the admin role.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.compliance_engine import FRAMEWORK_NAMES, assess_all
from core.compliance_store import compliance_store
from core.database import db

router = APIRouter(prefix="/api/v1/compliance", tags=["Compliance"],
                   dependencies=[Depends(require_role(["admin", "operator", "auditor"]))])


class ControlRequest(BaseModel):
    control_id: str = Field(min_length=1, max_length=60)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=1000)
    match_cwe: str | None = Field(default=None, max_length=30)
    match_owasp: str | None = Field(default=None, max_length=120)


def _assess() -> dict[str, Any]:
    findings = db.list_findings()
    custom = {c["control_id"]: c for c in compliance_store.list_controls()}
    return assess_all(findings, custom)


def _flatten(assessment: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for fw_id, fw in assessment["frameworks"].items():
        for c in fw["controls"]:
            rows.append({"framework": fw_id, "framework_name": fw["name"], **c})
    return rows


@router.get("/overview")
async def compliance_overview() -> dict[str, Any]:
    """Current posture per framework (computed live, not persisted)."""
    return _assess()


@router.post("/assess", dependencies=[Depends(require_role(["admin"]))])
async def compliance_assess() -> dict[str, Any]:
    """Runs the assessment and persists finding-to-control mappings."""
    assessment = _assess()
    mappings = [
        {"finding_id": fid, "framework": c["framework"], "control_id": c["control_id"], "status": c["status"]}
        for c in _flatten(assessment)
        for fid in c["related_findings"]
    ]
    stored = compliance_store.save_mappings(mappings)
    assessment["persisted_mappings"] = stored
    return assessment


@router.get("/frameworks")
async def compliance_frameworks() -> dict[str, Any]:
    return {"frameworks": [{"id": k, "name": v} for k, v in FRAMEWORK_NAMES.items()]}


@router.get("/frameworks/{framework}/controls")
async def compliance_framework_controls(framework: str) -> dict[str, Any]:
    assessment = _assess()
    found = assessment["frameworks"].get(framework)
    if not found:
        raise HTTPException(status_code=404, detail="Unknown or empty framework.")
    return found


@router.get("/controls")
async def compliance_custom_controls() -> dict[str, Any]:
    controls = compliance_store.list_controls()
    return {"controls": controls, "total": len(controls)}


@router.post("/controls", dependencies=[Depends(require_role(["admin"]))], status_code=201)
async def compliance_add_control(body: ControlRequest) -> dict[str, Any]:
    return compliance_store.add_control(body.control_id, body.title, body.description,
                                        body.match_cwe, body.match_owasp)


@router.delete("/controls/{control_id}", dependencies=[Depends(require_role(["admin"]))])
async def compliance_delete_control(control_id: str) -> dict[str, Any]:
    if not compliance_store.delete_control(control_id):
        raise HTTPException(status_code=404, detail="Custom control not found.")
    return {"deleted": True, "control_id": control_id}


@router.get("/findings/{finding_id}")
async def compliance_for_finding(finding_id: str) -> dict[str, Any]:
    mappings = compliance_store.list_mappings(finding_id=finding_id)
    evidence = compliance_store.list_evidence(finding_id=finding_id)
    return {"finding_id": finding_id, "mappings": mappings, "evidence": evidence}


@router.get("/evidence")
async def compliance_evidence(finding_id: str | None = None) -> dict[str, Any]:
    items = compliance_store.list_evidence(finding_id=finding_id)
    return {"items": items, "total": len(items)}


@router.get("/export")
async def compliance_export(fmt: str = Query("json", pattern="^(json|csv)$")) -> Response:
    assessment = _assess()
    if fmt == "json":
        import json
        return Response(content=json.dumps(assessment, indent=2, default=str), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="snmk_compliance.json"'})
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["framework", "control_id", "title", "status", "related_count", "open_count"])
    for row in _flatten(assessment):
        writer.writerow([row["framework"], row["control_id"], row["title"], row["status"],
                         row["related_count"], row["open_count"]])
    return Response(content=buffer.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="snmk_compliance.csv"'})
