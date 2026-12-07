"""
SNMK WAF Security API
=====================
Read-only WAF inventory plus static ModSecurity/CRS configuration review.
No production WAF rule is ever changed by these endpoints.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.waf_security import (
    WafChangeRefused,
    analyze_modsecurity_config,
    get_waf_inventory,
    validate_waf_change,
)

router = APIRouter(prefix="/api/waf", tags=["WAF Security"])


class ModSecurityConfigRequest(BaseModel):
    config_text: str = Field(..., min_length=1, max_length=500_000)


class WafChangeRequest(BaseModel):
    approved_by: str | None = None
    backup_path: str | None = None
    diff: str | None = None
    rollback_plan: str | None = None


@router.get("/overview", dependencies=[Depends(require_role(["admin", "operator"]))])
async def waf_overview() -> dict[str, Any]:
    """Provider catalog and truthful configuration status."""
    return get_waf_inventory()


@router.post("/modsecurity/analyze", dependencies=[Depends(require_role(["admin", "operator"]))])
async def analyze_modsecurity(req: ModSecurityConfigRequest) -> dict[str, Any]:
    """Static review of an uploaded ModSecurity/CRS configuration text."""
    return analyze_modsecurity_config(req.config_text)


@router.post("/change/validate", dependencies=[Depends(require_role(["admin"]))])
async def validate_change(req: WafChangeRequest) -> dict[str, Any]:
    """Checks that a proposed WAF change carries the required safety controls."""
    try:
        return validate_waf_change(
            req.approved_by, req.backup_path, req.diff, req.rollback_plan
        )
    except WafChangeRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
