"""
SNMK OSINT API
==============
Authorized Google-dork query building for a domain the operator owns or is
authorized to assess. Queries are returned for human review; nothing is
scraped or downloaded.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.osint_dork_builder import DorkError, dork_builder

router = APIRouter(prefix="/api/osint", tags=["OSINT"])


class DorkRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253, description="Authorized domain")
    template_id: str | None = Field(default=None, description="Predefined dork template id")
    exact_phrase: str | None = None
    filetype: str | None = None
    inurl: str | None = None
    intitle: str | None = None
    intext: str | None = None
    extra_operator: str | None = None


@router.get("/dork/templates")
async def list_dork_templates() -> dict[str, Any]:
    return {"templates": dork_builder.list_templates()}


@router.post("/dork/build", dependencies=[Depends(require_role(["admin", "operator"]))])
async def build_dork(req: DorkRequest) -> dict[str, Any]:
    """Builds a reviewable search query. Nothing is sent to Google."""
    try:
        return dork_builder.build(
            req.domain,
            exact_phrase=req.exact_phrase,
            filetype=req.filetype,
            inurl=req.inurl,
            intitle=req.intitle,
            intext=req.intext,
            template_id=req.template_id,
            extra_operator=req.extra_operator,
        )
    except DorkError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dork/history", dependencies=[Depends(require_role(["admin", "operator"]))])
async def dork_history(limit: int = 20) -> dict[str, Any]:
    entries = dork_builder.history(limit=limit)
    return {"total": len(entries), "history": entries}
