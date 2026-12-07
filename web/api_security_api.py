"""
SNMK API Security Analyzer API
==============================
Static OWASP API Top 10 review of OpenAPI documents and correlation with
crawler results. It never sends a request to the analyzed API.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.api_security_analyzer import (
    OWASP_API_TOP10,
    analyze_openapi_spec,
    correlate_with_crawl,
)
from core.app_security import require_role

router = APIRouter(prefix="/api/api-security", tags=["API Security"])


class OpenApiAnalyzeRequest(BaseModel):
    spec: dict[str, Any] = Field(..., description="Parsed OpenAPI/Swagger document")
    crawl_result: dict[str, Any] | None = Field(
        default=None, description="Optional crawler output to correlate inventory against"
    )


@router.get("/owasp-top10", dependencies=[Depends(require_role(["admin", "operator"]))])
async def owasp_api_top10() -> dict[str, str]:
    """The OWASP API Security Top 10 (2023) checklist used by the analyzer."""
    return OWASP_API_TOP10


@router.post("/openapi/analyze", dependencies=[Depends(require_role(["admin", "operator"]))])
async def analyze_openapi(req: OpenApiAnalyzeRequest) -> dict[str, Any]:
    """Static security review of an API definition."""
    try:
        result = analyze_openapi_spec(req.spec)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if req.crawl_result:
        result["inventory_correlation"] = correlate_with_crawl(req.spec, req.crawl_result)
    return result
