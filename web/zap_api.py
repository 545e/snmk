"""
SNMK OWASP ZAP API
=================
Exposes the ZAP daemon's documented JSON API with SNMK scope enforcement.
Passive operations are the default; active scanning requires explicit
authorization and a lab-authorized target. Destructive ZAP endpoints are not
exposed.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.error_sanitizer import safe_error
from core.integrations.zap_client import ZapClient, ZapError
from core.scope_policy import ScopeViolation, enforce_tool_scope, scope_policy

router = APIRouter(prefix="/api/zap", tags=["OWASP ZAP"])


class ZapTarget(BaseModel):
    target_url: str = Field(..., min_length=4, max_length=2048)


class ZapActiveScan(ZapTarget):
    authorized: bool = False


def _client() -> ZapClient:
    try:
        return ZapClient.from_environment()
    except ZapError as exc:
        raise HTTPException(status_code=400, detail=safe_error("ZAP is not configured or its credentials are invalid.", exc)) from exc


def _authorize(target: str, tool_id: str = "headers") -> None:
    try:
        enforce_tool_scope(target, tool_id=tool_id)
    except ScopeViolation as exc:
        raise HTTPException(status_code=403, detail=safe_error("The target is outside the authorized scope.", exc)) from exc


@router.get("/status")
async def zap_status() -> dict[str, Any]:
    """Real connectivity state; never claims a connection without a probe."""
    try:
        client = ZapClient.from_environment()
    except ZapError:
        return {
            "tool": "owasp_zap", "configured": False, "connected": False,
            "status": "NOT_CONFIGURED",
            "message": "ZAP is not configured. Set ZAP_API_URL and ZAP_API_KEY or the OWASP ZAP integration.",
        }
    try:
        info = await client.status()
    except ZapError:
        return {
            "tool": "owasp_zap", "configured": True, "connected": False,
            "status": "UNREACHABLE",
            "message": "ZAP could not be reached at the configured API URL.",
        }
    return {"tool": "owasp_zap", "configured": True, "connected": True, "status": "READY", **info}


@router.get("/alerts", dependencies=[Depends(require_role(["admin", "operator"]))])
async def zap_alerts(baseurl: str | None = None, start: int = 0, count: int = 100) -> dict[str, Any]:
    """Returns real alerts from the ZAP session (optionally for one base URL)."""
    client = _client()
    try:
        alerts = await client.alerts(baseurl=baseurl, start=max(0, start), count=max(1, min(count, 500)))
    except ZapError as exc:
        raise HTTPException(status_code=502, detail=safe_error("OWASP ZAP request failed.", exc)) from exc
    return {"total": len(alerts), "alerts": alerts}


@router.post("/spider", dependencies=[Depends(require_role(["admin", "operator"]))])
async def zap_spider(req: ZapTarget) -> dict[str, Any]:
    """Starts the passive spider against an authorized target."""
    _authorize(req.target_url)
    client = _client()
    try:
        return await client.spider(req.target_url)
    except ZapError as exc:
        raise HTTPException(status_code=502, detail=safe_error("OWASP ZAP request failed.", exc)) from exc


@router.get("/spider/{scan_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def zap_spider_status(scan_id: str) -> dict[str, Any]:
    client = _client()
    try:
        return await client.spider_status(scan_id)
    except ZapError as exc:
        raise HTTPException(status_code=502, detail=safe_error("OWASP ZAP request failed.", exc)) from exc


@router.post("/active-scan", dependencies=[Depends(require_role(["admin"]))])
async def zap_active_scan(req: ZapActiveScan) -> dict[str, Any]:
    """Active scanning requires authorization and a lab-authorized target."""
    if req.authorized is not True:
        raise HTTPException(status_code=400, detail="Explicit authorization confirmation is required for active scanning.")
    _authorize(req.target_url, tool_id="nuclei")
    if not scope_policy.is_lab_authorized(req.target_url):
        raise HTTPException(status_code=403, detail="Active scanning is limited to authorized lab targets.")
    client = _client()
    try:
        return await client.active_scan(req.target_url)
    except ZapError as exc:
        raise HTTPException(status_code=502, detail=safe_error("OWASP ZAP request failed.", exc)) from exc
