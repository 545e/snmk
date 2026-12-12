"""
SNMK Password Audit API
=======================
Authorized, offline Hashcat audits with masked output only.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.hashcat_engine import HashcatEngine, HashcatError
from core.hydra_engine import HydraEngine, HydraError

router = APIRouter(prefix="/api/hashcat", tags=["Password Audit"])


class IdentifyRequest(BaseModel):
    hash: str = Field(..., min_length=8, max_length=512)


class AuditRequest(BaseModel):
    hash_file: str = Field(..., min_length=1)
    wordlist: str = Field(..., min_length=1)
    hash_mode: int = Field(..., ge=1)
    authorized: bool = Field(default=False)
    runtime_s: int = Field(default=300, ge=10, le=3600)


class HydraPlanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=255)
    service: str = Field(default="ssh")
    username: str = Field(..., min_length=1, max_length=64)
    passwords: list[str] = Field(..., max_length=50)
    port: int | None = Field(default=None, ge=1, le=65535)
    authorized: bool = False
    wait_seconds: int = Field(default=5, ge=3, le=60)
    window_start_hour: int | None = Field(default=None, ge=0, le=23)
    window_end_hour: int | None = Field(default=None, ge=0, le=23)


@router.get("/status")
async def hashcat_status() -> dict[str, Any]:
    return HashcatEngine.detect()


@router.post("/identify", dependencies=[Depends(require_role(["admin", "operator"]))])
async def identify_hash(req: IdentifyRequest) -> dict[str, Any]:
    try:
        return HashcatEngine.identify_hash(req.hash)
    except HashcatError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/audit", dependencies=[Depends(require_role(["admin"]))])
async def run_audit(req: AuditRequest) -> dict[str, Any]:
    """Runs a bounded offline audit. Requires explicit authorization."""
    try:
        return await HashcatEngine.run_audit(
            hash_file=req.hash_file,
            wordlist=req.wordlist,
            hash_mode=req.hash_mode,
            authorized=req.authorized,
            runtime_s=req.runtime_s,
        )
    except HashcatError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/jobs", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_jobs() -> dict[str, Any]:
    jobs = HashcatEngine.list_jobs()
    return {"total": len(jobs), "jobs": jobs}


@router.get("/jobs/{job_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def get_job(job_id: str) -> dict[str, Any]:
    job = HashcatEngine.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Job {job_id} not found.")
    return job


@router.post("/jobs/{job_id}/cancel", dependencies=[Depends(require_role(["admin"]))])
async def cancel_job(job_id: str) -> dict[str, Any]:
    cancelled = HashcatEngine.cancel_job(job_id)
    return {"job_id": job_id, "cancelled": cancelled}


# ---------------------------------------------------------------------------
# Hydra (authorized lab authentication audit)
# ---------------------------------------------------------------------------

hydra_router = APIRouter(prefix="/api/hydra", tags=["Authentication Audit"])


@hydra_router.get("/status")
async def hydra_status() -> dict[str, Any]:
    return HydraEngine.detect()


@hydra_router.post("/plan", dependencies=[Depends(require_role(["admin", "operator"]))])
async def hydra_plan(req: HydraPlanRequest) -> dict[str, Any]:
    """Validates a request and returns the auditable plan without executing."""
    return HydraEngine.build_plan(
        target=req.target, service=req.service, username=req.username,
        passwords=req.passwords, port=req.port, authorized=req.authorized,
        wait_seconds=req.wait_seconds, window_start_hour=req.window_start_hour,
        window_end_hour=req.window_end_hour,
    )


@hydra_router.post("/audit", dependencies=[Depends(require_role(["admin"]))])
async def hydra_audit(req: HydraPlanRequest) -> dict[str, Any]:
    try:
        return await HydraEngine.run_audit(
            target=req.target, service=req.service, username=req.username,
            passwords=req.passwords, port=req.port, authorized=req.authorized,
            wait_seconds=req.wait_seconds, window_start_hour=req.window_start_hour,
            window_end_hour=req.window_end_hour,
        )
    except HydraError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@hydra_router.get("/jobs", dependencies=[Depends(require_role(["admin", "operator"]))])
async def hydra_jobs() -> dict[str, Any]:
    jobs = HydraEngine.list_jobs()
    return {"total": len(jobs), "jobs": jobs}


@hydra_router.post("/jobs/{job_id}/cancel", dependencies=[Depends(require_role(["admin"]))])
async def hydra_cancel(job_id: str) -> dict[str, Any]:
    return {"job_id": job_id, "cancelled": await HydraEngine.cancel_job(job_id)}
