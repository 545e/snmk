"""
SNMK Software Composition Analysis API
======================================
Dependency inventory, CycloneDX SBOM generation and multi-tool vulnerability
mapping. Paths are confined to the configured SCA roots.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.sca_engine import SCAEngine, SCAError

router = APIRouter(prefix="/api/sca", tags=["Software Composition Analysis"])


def _confine_api_path(raw: str) -> str:
    """Confines an API-supplied path to the SCA roots and returns it resolved.

    The engine confines again internally; doing it here as well keeps the check
    visible at the request boundary and guarantees every downstream call
    receives an already-normalised path inside an allowed root.
    """
    if not raw or "\0" in raw:
        raise HTTPException(status_code=400, detail="A valid path is required.")
    normalized = os.path.normpath(os.path.realpath(raw))
    for root in SCAEngine.allowed_roots():
        root_norm = os.path.normpath(os.path.realpath(root))
        if normalized.startswith(root_norm):
            return normalized
    raise HTTPException(
        status_code=400,
        detail="The path is outside the allowed SCA roots (set SCA_ALLOWED_ROOTS).",
    )


class PathRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=2048, description="Manifest, lockfile or project directory")


class ScanRequest(PathRequest):
    run_external: bool = True
    timeout: int = Field(default=300, ge=10, le=3600)


@router.get("/tools")
async def sca_tools() -> dict[str, Any]:
    tools = SCAEngine.tool_status()
    return {"total": len(tools), "installed": sum(1 for t in tools if t["installed"]), "tools": tools}


@router.post("/inventory", dependencies=[Depends(require_role(["admin", "operator"]))])
async def sca_inventory(req: PathRequest) -> dict[str, Any]:
    path = _confine_api_path(req.path)
    try:
        return SCAEngine.inventory(path)
    except SCAError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/sbom", dependencies=[Depends(require_role(["admin", "operator"]))])
async def sca_sbom(req: PathRequest) -> dict[str, Any]:
    path = _confine_api_path(req.path)
    try:
        return SCAEngine.generate_sbom(path)
    except SCAError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan", dependencies=[Depends(require_role(["admin", "operator"]))])
async def sca_scan(req: ScanRequest) -> dict[str, Any]:
    path = _confine_api_path(req.path)
    try:
        return await SCAEngine.scan(path, run_external=req.run_external, timeout=req.timeout)
    except SCAError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/snyk/status")
async def snyk_status() -> dict[str, Any]:
    """Real CLI/auth state for Snyk (no secrets returned)."""
    return SCAEngine.snyk_status()


@router.post("/snyk/test", dependencies=[Depends(require_role(["admin", "operator"]))])
async def snyk_test(req: PathRequest) -> dict[str, Any]:
    """Runs a real Snyk test when the CLI is installed and authenticated."""
    path = _confine_api_path(req.path)
    try:
        return await SCAEngine.run_snyk_test(path)
    except SCAError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
