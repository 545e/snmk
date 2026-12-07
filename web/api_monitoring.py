"""
SNMK API Monitoring & Failure Replay API
========================================
Lists sanitized API failures captured by the server and replays them against
an isolated environment. Replay is scope-checked and refuses state-changing
methods unless explicitly enabled against loopback.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.failure_replay import ReplayRefused, failure_store, replay_failure

router = APIRouter(prefix="/api/api-monitoring", tags=["API Monitoring"])
logger = logging.getLogger("snmk.api_monitoring")


class ReplayRequest(BaseModel):
    base_url: str = Field(..., description="Isolated replay environment, e.g. http://127.0.0.1:8001")
    headers: dict[str, str] | None = Field(default=None, description="Test credentials only")
    body: Any = None
    expected_status: int | None = None
    allow_state_change: bool = False


@router.get("/failures", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_api_failures(limit: int = 50) -> dict[str, Any]:
    """Returns the most recent sanitized API failures."""
    failures = failure_store.list_recent(limit=max(1, min(limit, 200)))
    return {"total": len(failures), "failures": failures}


@router.get("/failures/{failure_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def get_api_failure(failure_id: str) -> dict[str, Any]:
    failure = failure_store.get(failure_id)
    if failure is None:
        raise HTTPException(status_code=404, detail=f"Failure {failure_id} not found.")
    return failure


@router.post("/failures/{failure_id}/replay", dependencies=[Depends(require_role(["admin"]))])
async def replay_api_failure(failure_id: str, req: ReplayRequest) -> dict[str, Any]:
    """Replays a captured request against an isolated environment."""
    failure = failure_store.get(failure_id)
    if failure is None:
        raise HTTPException(status_code=404, detail=f"Failure {failure_id} not found.")
    try:
        return replay_failure(
            failure,
            req.base_url,
            headers=req.headers,
            body=req.body,
            expected_status=req.expected_status,
            allow_state_change=req.allow_state_change,
        )
    except ReplayRefused as exc:
        # Log the reason; never echo exception text to the client.
        logger.warning("API replay refused: %s", exc)
        raise HTTPException(
            status_code=400,
            detail="Replay refused: the target or method is not allowed for isolated replay.",
        ) from None
