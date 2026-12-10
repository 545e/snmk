"""
SNMK Edge Agent API
===================
Control-plane endpoints for dedicated edge workers. Worker requests
authenticate with a bearer secret; administrative endpoints use RBAC.
No endpoint provides shell access.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.edge_agents import EdgeAgentError, edge_registry

router = APIRouter(prefix="/api/edge", tags=["Edge Agents"])


class EnrollRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    capabilities: list[str] = Field(..., min_length=1, max_length=50)
    enrollment_token: str = Field(..., min_length=1)
    platform: str | None = None
    version: str | None = None


class HeartbeatRequest(BaseModel):
    health: dict[str, Any] | None = None


class JobCreateRequest(BaseModel):
    worker_id: str = Field(..., min_length=1)
    tool_id: str = Field(..., min_length=1, max_length=64)
    parameters: dict[str, Any] = Field(default_factory=dict)


class JobResultRequest(BaseModel):
    result: dict[str, Any]
    signature: str = Field(..., min_length=16)


async def require_worker(
    authorization: str = Header(default=""),
    x_worker_id: str = Header(default=""),
) -> dict[str, Any]:
    """Authenticates an edge worker from its bearer secret."""
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing worker bearer credentials.")
    secret = authorization.split(" ", 1)[1].strip()
    if not x_worker_id:
        raise HTTPException(status_code=401, detail="Missing X-Worker-Id header.")
    try:
        worker = edge_registry.authenticate(x_worker_id, secret)
    except EdgeAgentError as exc:
        message = str(exc)
        raise HTTPException(status_code=403 if "REVOKED" in message else 401, detail=message) from exc
    return {"worker_id": x_worker_id, "secret": secret, "worker": worker}


@router.get("/status")
async def edge_status() -> dict[str, Any]:
    workers = edge_registry.list_workers()
    return {
        "enrollment_configured": edge_registry.enrollment_configured(),
        "total_workers": len(workers),
        "online_workers": sum(1 for w in workers if w["status"] == "ONLINE"),
        "revoked_workers": sum(1 for w in workers if w["status"] == "REVOKED"),
        "heartbeat_ttl_seconds": 120,
        "note": "Enrolment requires SNMK_EDGE_ENROLLMENT_TOKEN on the control plane.",
    }


@router.post("/enroll")
async def edge_enroll(req: EnrollRequest, request: Request) -> dict[str, Any]:
    """Registers a worker and returns its secret exactly once."""
    try:
        result = edge_registry.enroll(
            name=req.name,
            capabilities=req.capabilities,
            enrollment_token=req.enrollment_token,
            platform=req.platform,
            version=req.version,
        )
    except EdgeAgentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    client = request.client.host if request.client else None
    result["client_ip"] = client
    return result


@router.post("/heartbeat")
async def edge_heartbeat(
    req: HeartbeatRequest,
    request: Request,
    worker: dict[str, Any] = Depends(require_worker),
) -> dict[str, Any]:
    client = request.client.host if request.client else None
    try:
        return edge_registry.heartbeat(worker["worker_id"], worker["secret"], health=req.health, ip=client)
    except EdgeAgentError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@router.get("/jobs/next")
async def edge_next_job(worker: dict[str, Any] = Depends(require_worker)) -> dict[str, Any]:
    """Claims the next queued job and returns its signed envelope."""
    try:
        envelope = edge_registry.claim_next(worker["worker_id"], worker["secret"])
    except EdgeAgentError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    if envelope is None:
        return {"job": None, "message": "No queued jobs."}
    return {"job": envelope}


@router.post("/jobs/{job_id}/result")
async def edge_job_result(
    job_id: str,
    req: JobResultRequest,
    worker: dict[str, Any] = Depends(require_worker),
) -> dict[str, Any]:
    """Stores a worker-signed result."""
    try:
        return edge_registry.submit_result(
            worker_id=worker["worker_id"],
            secret=worker["secret"],
            job_id=job_id,
            result=req.result,
            signature=req.signature,
        )
    except EdgeAgentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Administrative control plane
# ---------------------------------------------------------------------------

@router.get("/workers", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_workers() -> dict[str, Any]:
    workers = edge_registry.list_workers()
    return {"total": len(workers), "workers": workers}


@router.post("/workers/{worker_id}/revoke", dependencies=[Depends(require_role(["admin"]))])
async def revoke_worker(worker_id: str) -> dict[str, Any]:
    return {"worker_id": worker_id, "revoked": edge_registry.revoke_worker(worker_id)}


@router.post("/jobs", dependencies=[Depends(require_role(["admin"]))])
async def create_job(req: JobCreateRequest) -> dict[str, Any]:
    try:
        return edge_registry.create_job(
            worker_id=req.worker_id, tool_id=req.tool_id, parameters=req.parameters
        )
    except EdgeAgentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/jobs", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_jobs(worker_id: str | None = None, limit: int = 100) -> dict[str, Any]:
    jobs = edge_registry.list_jobs(worker_id=worker_id, limit=limit)
    return {"total": len(jobs), "jobs": jobs}


@router.post("/jobs/{job_id}/cancel", dependencies=[Depends(require_role(["admin"]))])
async def cancel_job(job_id: str) -> dict[str, Any]:
    return {"job_id": job_id, "cancelled": edge_registry.cancel_job(job_id)}


@router.get("/audit-logs", dependencies=[Depends(require_role(["admin", "operator"]))])
async def edge_audit_logs(limit: int = 100) -> dict[str, Any]:
    logs = edge_registry.audit_logs(limit=limit)
    return {"total": len(logs), "logs": logs}
