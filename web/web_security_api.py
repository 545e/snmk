"""REST API for Web Security Headers analysis and Clickjacking assessment.

Routes live under ``/api/v1`` and require the platform role dependency. Every
scan is authorized explicitly by the caller and audited.
"""

from __future__ import annotations

import os
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.web_security.scan_store import websec_store
from core.web_security.service import (
    AuthorizationRequired,
    RateLimited,
    WebSecError,
    websec_service,
)
from core.web_security.url_guard import SCANNER_VERSION

router = APIRouter(prefix="/api/v1", tags=["Web Security Headers"],
                   dependencies=[Depends(require_role(["admin", "operator"]))])


class ScanRequest(BaseModel):
    target_url: str = Field(min_length=1, max_length=2048)
    authorization_confirmed: bool = False
    lab_mode: bool = False
    profile: Literal["quick", "standard", "deep"] = "standard"
    assessment_id: str | None = Field(default=None, max_length=120)
    idempotency_key: str | None = Field(default=None, max_length=128)
    background: bool = False


class ExplainRequest(BaseModel):
    question: str | None = Field(default=None, max_length=500)


class ManualHeaderImportRequest(BaseModel):
    raw_headers: str = Field(min_length=0, max_length=65536)
    target_url: str = Field(default="https://manual-import.local/", max_length=2048)
    assessment_id: str | None = Field(default=None, max_length=120)
    save_to_history: bool = True


def _handle(exc: Exception) -> HTTPException:
    if isinstance(exc, AuthorizationRequired):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, RateLimited):
        return HTTPException(status_code=429, detail=str(exc))
    if isinstance(exc, WebSecError):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail="The request failed safely.")


async def _create(scan_type: str, body: ScanRequest) -> dict[str, Any]:
    try:
        return await websec_service.create_scan(
            scan_type=scan_type, target_url=body.target_url,
            authorization_confirmed=body.authorization_confirmed,
            lab_mode=body.lab_mode, profile=body.profile,
            assessment_id=body.assessment_id, idempotency_key=body.idempotency_key,
            background=body.background,
        )
    except Exception as exc:
        raise _handle(exc) from exc


@router.post("/security-headers/scans", status_code=201)
async def create_headers_scan(body: ScanRequest) -> dict[str, Any]:
    """Scans an authorized URL and analyzes its security response headers."""
    return await _create("headers", body)


@router.get("/security-headers/scans/{scan_id}")
async def get_headers_scan(scan_id: str) -> dict[str, Any]:
    scan = websec_store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@router.get("/security-headers/scans/{scan_id}/findings")
async def get_headers_findings(scan_id: str, severity: str | None = Query(None)) -> dict[str, Any]:
    scan = websec_store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    findings = scan.get("findings", [])
    if severity:
        findings = [f for f in findings if (f.get("severity") or "").lower() == severity.lower()]
    return {"scan_id": scan_id, "findings": findings, "total": len(findings)}


@router.post("/clickjacking/scans", status_code=201)
async def create_clickjacking_scan(body: ScanRequest) -> dict[str, Any]:
    """Assesses framing protections of an authorized URL (passive headers only)."""
    return await _create("clickjacking", body)


@router.get("/clickjacking/scans/{scan_id}")
async def get_clickjacking_scan(scan_id: str) -> dict[str, Any]:
    scan = websec_store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"scan_id": scan_id, "clickjacking": scan.get("clickjacking"),
            "target_url": scan.get("target_url"), "evidence_sha256": scan.get("evidence_sha256")}


@router.get("/security-scans")
async def list_security_scans(scan_type: str | None = None, target: str | None = None,
                              limit: int = Query(50, ge=1, le=200),
                              offset: int = Query(0, ge=0)) -> dict[str, Any]:
    items, total = websec_store.list_history(scan_type=scan_type, target=target, limit=limit, offset=offset)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/security-scans/{scan_id}/report")
async def get_security_scan_report(scan_id: str,
                                  fmt: str = Query("json", pattern="^(json|csv|html|pdf)$")) -> Response:
    try:
        media_type, body, ext = websec_service.report(scan_id, fmt)
    except WebSecError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(content=body, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="snmk_websec_{scan_id}.{ext}"'})


@router.get("/security-scans/{scan_id}/evidence")
async def get_security_scan_evidence(scan_id: str) -> dict[str, Any]:
    scan = websec_store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"scan_id": scan_id, "evidence_sha256": scan.get("evidence_sha256"),
            "evidence": scan.get("evidence"), "audit": websec_store.list_audit(scan_id=scan_id, limit=50)}


@router.get("/security-scans/{scan_id}/compare")
async def compare_security_scan(scan_id: str) -> dict[str, Any]:
    try:
        return websec_service.compare(scan_id)
    except WebSecError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/security-scans/{scan_id}/explain")
async def explain_security_scan(scan_id: str, body: ExplainRequest) -> dict[str, Any]:
    try:
        return await websec_service.explain(scan_id, body.question)
    except WebSecError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/security-scans/{scan_id}/cancel")
async def cancel_security_scan(scan_id: str) -> dict[str, Any]:
    if not websec_service.cancel(scan_id):
        raise HTTPException(status_code=409, detail="Scan is not running or does not exist.")
    return {"cancelled": True, "scan_id": scan_id}


@router.delete("/security-scans/{scan_id}")
async def delete_security_scan(scan_id: str) -> dict[str, Any]:
    if not websec_store.delete_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True, "scan_id": scan_id}


@router.post("/security-headers/manual-analyze")
async def manual_analyze_security_headers(body: ManualHeaderImportRequest) -> dict[str, Any]:
    """FREE Local Mode: analyze manually pasted HTTP response headers with zero external calls.

    Redacts cookies, credentials, and sensitive header values BEFORE storage or display.
    """
    import uuid
    from core.web_security.manual_import import analyze_manual_headers

    result = analyze_manual_headers(body.raw_headers, target_url=body.target_url)
    scan_id = None
    if body.save_to_history and not result["empty"]:
        scan_id = "wsh_local_" + uuid.uuid4().hex[:10]
        websec_store.create_scan(
            scan_id=scan_id,
            scan_type="headers",
            target_url=result["target_url"],
            assessment_id=(body.assessment_id or "").strip() or None,
            profile="local_manual",
            authorization_scope="manual_import_authorized",
            lab_mode=False,
            idempotency_key=None,
            limits={"scanner_version": SCANNER_VERSION, "mode": "free_local_manual", "external_scan": False},
        )
        websec_store.complete_scan(
            scan_id,
            final_url=result["target_url"],
            method="MANUAL_IMPORT",
            status_code=result.get("status_code"),
            evidence_hash=result["evidence_sha256"],
            observations=result["observations"],
            findings=result["findings"],
            clickjacking=None,
            score=result["score"],
            grade=result["grade"],
        )
        websec_store.add_evidence(
            scan_id,
            "redacted_manual_headers",
            {
                "headers": result["redacted_headers"],
                "set_cookie": result["redacted_set_cookie"],
                "redacted_count": result["redacted_count"],
                "malformed_lines": result["malformed_lines"],
            },
            result["evidence_sha256"],
        )
        websec_store.audit(
            scan_id,
            "manual_headers_analyzed",
            actor="operator",
            detail=f"grade={result['grade']} score={result['score']} redacted={result['redacted_count']}",
        )
    result["scan_id"] = scan_id
    return result


@router.get("/security-headers/health")
async def security_headers_health() -> dict[str, Any]:
    return {
        "status": "HEALTHY",
        "module": "web_security_headers",
        "scanner_version": SCANNER_VERSION,
        "free_local_mode": True,
        "replaces_discontinued_provider": "securityheaders.com",
        "lab_mode_allowed": os.environ.get("WEBSEC_ALLOW_LAB_MODE", "false").lower() in ("1", "true", "yes"),
        "allowed_ports": os.environ.get("WEBSEC_ALLOWED_PORTS", "80,443"),
        "providers_configured": False,  # no external provider is needed for header analysis
        "database": "SQLite (platform database)",
    }
