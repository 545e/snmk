"""
SNMK AI Auto-Fix API
====================
Creates patch proposals for findings, exposes their diffs/tests and records
human approval or rollback. Nothing is merged or pushed automatically.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.auto_fix_engine import AutoFixError, auto_fix_engine

router = APIRouter(prefix="/api", tags=["AI Auto-Fix"])


class ProposalRequest(BaseModel):
    finding_id: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1, description="Repository-relative file")
    rule_id: str | None = None
    test_command: str | None = Field(
        default=None, description="Command run inside the isolated branch before review"
    )


class ApprovalRequest(BaseModel):
    approved_by: str = "Security_Operator"


@router.post("/auto-fix/proposals", dependencies=[Depends(require_role(["admin", "operator"]))])
async def create_proposal(req: ProposalRequest, background_tasks: BackgroundTasks) -> dict[str, Any]:
    """Create and test a patch proposal on an isolated git branch."""
    proposal_id = f"pending_{req.finding_id[:24]}"
    background_tasks.add_task(
        auto_fix_engine.propose,
        req.finding_id,
        req.file_path,
        req.rule_id,
        req.test_command,
    )
    return {"status": "QUEUED", "finding_id": req.finding_id, "token": proposal_id}


@router.get("/auto-fix/proposals")
async def list_proposals() -> list[dict[str, Any]]:
    """List proposals created by this process."""
    return auto_fix_engine.list_proposals()


@router.get("/auto-fix/proposals/{proposal_id}")
async def get_proposal(proposal_id: str) -> dict[str, Any]:
    proposal = auto_fix_engine.get_proposal(proposal_id)
    if proposal is None:
        raise HTTPException(status_code=404, detail=f"Proposal {proposal_id} not found.")
    return proposal


@router.post("/auto-fix/proposals/{proposal_id}/approve", dependencies=[Depends(require_role(["admin"]))])
async def approve_proposal(proposal_id: str, req: ApprovalRequest) -> dict[str, Any]:
    """Record human approval (does not merge or push)."""
    try:
        proposal = auto_fix_engine.approve(proposal_id, req.approved_by)
    except AutoFixError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if proposal is None:
        raise HTTPException(status_code=404, detail=f"Proposal {proposal_id} not found.")
    return proposal


@router.post("/auto-fix/proposals/{proposal_id}/rollback", dependencies=[Depends(require_role(["admin"]))])
async def rollback_proposal(proposal_id: str) -> dict[str, Any]:
    """Restore the original branch and delete the isolated patch branch."""
    proposal = auto_fix_engine.rollback(proposal_id)
    if proposal is None:
        raise HTTPException(status_code=404, detail=f"Proposal {proposal_id} not found.")
    return proposal
