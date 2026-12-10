"""
SNMK Software Composition Analysis API
======================================
Dependency inventory, CycloneDX SBOM generation and multi-tool vulnerability
mapping. Paths are confined to the configured SCA roots.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.sca_engine import SCAEngine, SCAError

router = APIRouter(prefix="/api/sca", tags=["Software Composition Analysis"])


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
    try:
        return SCAEngine.inventory(req.path)
    except SCAError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/sbom", dependencies=[Depends(require_role(["admin", "operator"]))])
async def sca_sbom(req: PathRequest) -> dict[str, Any]:
    try:
        return SCAEngine.generate_sbom(req.path)
    except SCAError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan", dependencies=[Depends(require_role(["admin", "operator"]))])
async def sca_scan(req: ScanRequest) -> dict[str, Any]:
    try:
        return await SCAEngine.scan(req.path, run_external=req.run_external, timeout=req.timeout)
    except SCAError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/snyk/status")
async def snyk_status() -> dict[str, Any]:
    """Real CLI/auth state for Snyk (no secrets returned)."""
    return SCAEngine.snyk_status()


@router.post("/snyk/test", dependencies=[Depends(require_role(["admin", "operator"]))])
async def snyk_test(req: PathRequest) -> dict[str, Any]:
    """Runs a real Snyk test when the CLI is installed and authenticated."""
    try:
        return await SCAEngine.run_snyk_test(req.path)
    except SCAError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
