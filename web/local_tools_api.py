"""REST API for SNMK Offline Defensive Local Tools (zero external calls)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.local_tools import (
    LOCAL_TOOLS_CATALOG,
    analyze_security_logs,
    organize_threat_intel_reports,
    review_cloud_config,
)

router = APIRouter(
    prefix="/api/v1/local-tools",
    tags=["SNMK Local Tools (Offline)"],
    dependencies=[Depends(require_role(["admin", "operator"]))],
)


class LogAnalyzeRequest(BaseModel):
    raw_logs: str = Field(default="", max_length=200000)


class CloudReviewRequest(BaseModel):
    raw_config: str = Field(default="", max_length=200000)
    cloud_provider: str = Field(default="auto", max_length=32)


class ThreatIntelOrganizeRequest(BaseModel):
    reports: list[dict[str, Any]] = Field(default_factory=list, max_length=500)


@router.get("/catalog")
async def get_local_tools_catalog() -> dict[str, Any]:
    """Return all offline SNMK local tools and their honest reduced-coverage notices."""
    return {
        "offline": True,
        "requires_api_key": False,
        "total": len(LOCAL_TOOLS_CATALOG),
        "tools": LOCAL_TOOLS_CATALOG,
    }


@router.post("/logs/analyze")
async def local_analyze_logs(body: LogAnalyzeRequest) -> dict[str, Any]:
    return analyze_security_logs(body.raw_logs)


@router.post("/cloud/review")
async def local_review_cloud_config(body: CloudReviewRequest) -> dict[str, Any]:
    return review_cloud_config(body.raw_config, cloud_provider=body.cloud_provider)


@router.post("/threat-intel/organize")
async def local_organize_threat_intel(body: ThreatIntelOrganizeRequest) -> dict[str, Any]:
    return organize_threat_intel_reports(body.reports)
