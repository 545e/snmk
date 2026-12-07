"""
SNMK HTTP Transaction API
=========================
Read access to every observed HTTP request/response (or transport failure).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from core.app_security import require_role
from core.database import db

router = APIRouter(prefix="/api/http-transactions", tags=["HTTP Transactions"])


@router.get("", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_http_transactions(
    scan_id: str | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    status_code: int | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """Lists HTTP observations with optional filters (newest first)."""
    rows = db.list_http_transactions(
        scan_id=scan_id,
        endpoint=endpoint,
        method=method,
        status_code=status_code,
        limit=limit,
        offset=offset,
    )
    return {"total": len(rows), "limit": limit, "offset": offset, "transactions": rows}


@router.get("/{transaction_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def get_http_transaction(transaction_id: str) -> dict[str, Any]:
    """Returns one HTTP observation by id."""
    row = db.get_http_transaction(transaction_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"HTTP transaction {transaction_id} not found.")
    return row
