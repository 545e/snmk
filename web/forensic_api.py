"""
SNMK Forensic Case API (Autopsy-compatible)
===========================================
Case management for imported Autopsy results, recovered-file inventory,
evidence audit and combined forensic metadata reports.

Autopsy is not embedded: the API reports its real installation state and
accepts results through the documented manual import workflow.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.database import db
from core.forensic_cases import (
    analyze_recovered_file,
    build_case_report,
    create_case,
    detect_autopsy,
    import_recovered_files,
    render_case_report_html,
)

router = APIRouter(prefix="/api/forensics", tags=["Forensic Recovery (Autopsy)"])

IMPORT_ROOT = Path(__file__).resolve().parent.parent / "data" / "forensics_import"
MAX_IMPORT_BYTES = 200 * 1024 * 1024


class CaseCreateRequest(BaseModel):
    case_name: str = Field(..., min_length=1, max_length=200)
    examiner: str = "Unassigned"
    assessment_id: str | None = None
    description: str = ""
    source_reference: str | None = None
    source_sha256: str | None = None


async def _save_upload(upload: UploadFile, destination: Path) -> int:
    root = os.path.normpath(os.path.realpath(str(IMPORT_ROOT)))
    resolved = os.path.normpath(os.path.realpath(str(destination)))
    if not resolved.startswith(root + os.sep):
        raise HTTPException(status_code=400, detail="Invalid upload destination.")
    total = 0
    # Use the guarded string itself for every filesystem operation.
    with open(resolved, "wb") as fh:
        while True:
            chunk = await upload.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_IMPORT_BYTES:
                fh.close()
                os.unlink(resolved)
                raise HTTPException(status_code=413, detail="Imported file exceeds the 200 MB limit.")
            fh.write(chunk)
    return total


@router.get("/health")
async def forensic_health() -> dict[str, Any]:
    """Truthful Autopsy + metadata engine state."""
    from core.metadata_engine import engine_info

    autopsy = detect_autopsy()
    metadata = engine_info()
    return {
        "success": True,
        "status": "HEALTHY" if autopsy["installed"] else "MANUAL_IMPORT_ONLY",
        "autopsy": autopsy,
        "metadata_engine": metadata,
        "workflow": (
            "Autopsy performs ingest; import its exported report and recovered files here. "
            "SNMK re-hashes every file and analyzes images with ExifTool."
        ),
    }


@router.post("/cases", dependencies=[Depends(require_role(["admin", "operator"]))])
async def create_forensic_case(req: CaseCreateRequest) -> dict[str, Any]:
    return create_case(**req.model_dump())


@router.get("/cases", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_forensic_cases(limit: int = 100) -> dict[str, Any]:
    cases = db.list_forensic_cases(limit)
    return {"total": len(cases), "cases": cases}


@router.get("/cases/{case_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def get_forensic_case(case_id: str) -> dict[str, Any]:
    case = db.get_forensic_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Forensic case {case_id} not found.")
    files = db.list_recovered_files(case_id=case_id)
    return {**case, "recovered_files": len(files)}


@router.post("/cases/{case_id}/import", dependencies=[Depends(require_role(["admin", "operator"]))])
async def import_autopsy_results(
    case_id: str,
    manifest: str = Form(..., description='JSON: {"files": [{"filename": "...", "original_path": "...", "recovery_type": "...", "provided_sha256": "..."}]}'),
    files: list[UploadFile] = File(...),
    source_tool: str = Form("autopsy", description="autopsy|dumpster|photorec|manual"),
) -> dict[str, Any]:
    """Imports recovered files: a manifest plus the files themselves.

    Works for an Autopsy export and for the manual export of a recovery app
    such as Dumpster (no undocumented API is used).
    """
    if source_tool not in ("autopsy", "dumpster", "photorec", "manual"):
        raise HTTPException(status_code=422, detail="source_tool must be autopsy, dumpster, photorec or manual.")
    if not db.get_forensic_case(case_id):
        raise HTTPException(status_code=404, detail=f"Forensic case {case_id} not found.")
    # Case IDs are generated as fc_<12 hex>; anything else cannot be a real case
    # directory name and must never reach the filesystem.
    if not re.fullmatch(r"fc_[0-9a-f]{12}", case_id):
        raise HTTPException(status_code=404, detail=f"Forensic case {case_id} not found.")
    try:
        parsed = json.loads(manifest or "{}")
        entries = parsed.get("files") if isinstance(parsed, dict) else parsed
        if not isinstance(entries, list):
            raise ValueError("manifest.files must be a list")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid manifest: {exc}") from exc

    import_root = os.path.normpath(os.path.realpath(str(IMPORT_ROOT)))
    upload_dir_str = os.path.normpath(os.path.realpath(
        os.path.join(import_root, case_id, uuid.uuid4().hex[:10])
    ))
    if not upload_dir_str.startswith(import_root + os.sep):
        raise HTTPException(status_code=400, detail="Invalid import directory.")
    os.makedirs(upload_dir_str, exist_ok=True)
    try:
        for upload in files:
            safe_name = os.path.basename(upload.filename or "")
            if not safe_name:
                continue
            await _save_upload(upload, Path(os.path.join(upload_dir_str, safe_name)))
        return import_recovered_files(case_id, Path(upload_dir_str), entries, source_tool=source_tool)
    finally:
        shutil.rmtree(upload_dir_str, ignore_errors=True)


@router.get("/cases/{case_id}/recovered-files", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_recovered_files(
    case_id: str,
    gps_status: str | None = None,
    exif_status: str | None = None,
    recovery_type: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    rows = db.list_recovered_files(
        case_id=case_id, gps_status=gps_status, exif_status=exif_status,
        recovery_type=recovery_type, limit=limit, offset=offset,
    )
    return {"total": len(rows), "limit": limit, "offset": offset, "files": rows}


@router.get("/recovered-files/{file_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def get_recovered_file(file_id: str) -> dict[str, Any]:
    record = db.get_recovered_file(file_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Recovered file {file_id} not found.")
    return record


@router.post("/recovered-files/{file_id}/analyze", dependencies=[Depends(require_role(["admin", "operator"]))])
async def analyze_file(file_id: str) -> dict[str, Any]:
    try:
        return analyze_recovered_file(file_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/cases/{case_id}/audit", dependencies=[Depends(require_role(["admin", "operator"]))])
async def case_audit(case_id: str) -> dict[str, Any]:
    entries = db.list_forensic_audit(case_id)
    return {"case_id": case_id, "total": len(entries), "entries": entries}


@router.get("/cases/{case_id}/report", dependencies=[Depends(require_role(["admin", "operator"]))])
async def case_report(case_id: str, format: str = "json") -> Any:
    try:
        report = build_case_report(case_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if str(format).lower() == "html":
        return HTMLResponse(render_case_report_html(report))
    return report
