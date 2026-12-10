"""
SNMK Pipeline Verification API
=============================
Reports whether the tool -> handler -> executable -> API -> persistence chain
is intact, using real runtime data.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request

from core.app_security import require_role
from core.pipeline_verification import PipelineVerifier

router = APIRouter(prefix="/api/verification", tags=["Pipeline Verification"])


@router.get("/pipeline", dependencies=[Depends(require_role(["admin", "operator"]))])
async def verify_pipeline(request: Request) -> dict[str, Any]:
    from core.api_dependency_map import extract_backend_routes

    routes = extract_backend_routes(request.app)
    return PipelineVerifier.verify(routes)


@router.get("/database", dependencies=[Depends(require_role(["admin", "operator"]))])
async def verify_database() -> dict[str, Any]:
    return {
        "roundtrip": PipelineVerifier.verify_database_roundtrip(),
        "persistence_tables": PipelineVerifier.verify_persistence_tables(),
    }
