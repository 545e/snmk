"""
SNMK Web Hardening API
======================
Defensive framing (clickjacking) assessment and security-header analysis.
Only authorized targets can be assessed; the checks are passive.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.clickjacking_assessor import ClickjackingAssessor
from core.scope_policy import ScopeViolation, enforce_tool_scope

router = APIRouter(prefix="/api/hardening", tags=["Web Hardening"])


class TargetRequest(BaseModel):
    target_url: str = Field(..., min_length=4, max_length=2048)
    allow_lab: bool = False


def _authorize(target: str) -> None:
    try:
        enforce_tool_scope(target, tool_id="headers")
    except ScopeViolation as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/clickjacking", dependencies=[Depends(require_role(["admin", "operator"]))])
async def assess_clickjacking(req: TargetRequest) -> dict[str, Any]:
    """Evaluates X-Frame-Options, CSP frame-ancestors and framing cookies."""
    _authorize(req.target_url)
    return await ClickjackingAssessor.assess(req.target_url, allow_lab=req.allow_lab)


@router.post("/security-headers/native", dependencies=[Depends(require_role(["admin", "operator"]))])
async def native_header_analysis(req: TargetRequest) -> dict[str, Any]:
    """Native analyzer (works without any third-party API key)."""
    _authorize(req.target_url)
    from core.cyber_tools import SecurityHeadersTool

    return await SecurityHeadersTool.evaluate(req.target_url, allow_lab=req.allow_lab)
