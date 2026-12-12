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


def _backend_routes(app: Any) -> list[dict[str, Any]]:
    """Extracts method/path pairs from a FastAPI app.

    Implemented locally so this router does not import
    ``core.api_dependency_map`` (which imports ``web.server``, creating a
    cyclic import).
    """
    routes: list[dict[str, Any]] = []
    for route in getattr(app, "routes", []):
        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None) or set()
        if not path:
            continue
        for method in methods:
            if method in ("HEAD", "OPTIONS"):
                continue
            routes.append({"method": method, "path": path})
    return routes


@router.get("/pipeline", dependencies=[Depends(require_role(["admin", "operator"]))])
async def verify_pipeline(request: Request) -> dict[str, Any]:
    return PipelineVerifier.verify(_backend_routes(request.app))


@router.get("/database", dependencies=[Depends(require_role(["admin", "operator"]))])
async def verify_database() -> dict[str, Any]:
    return {
        "roundtrip": PipelineVerifier.verify_database_roundtrip(),
        "persistence_tables": PipelineVerifier.verify_persistence_tables(),
    }
