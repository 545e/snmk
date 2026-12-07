"""
SNMK Infrastructure Security API
================================
Read-only host inventory/exposure checks plus a persisted drift snapshot.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from core.app_security import require_role
from core.infrastructure_security import (
    capture_infrastructure_snapshot,
    collect_infrastructure_inventory,
)

router = APIRouter(prefix="/api/infrastructure", tags=["Infrastructure Security"])


@router.get("/inventory", dependencies=[Depends(require_role(["admin", "operator"]))])
async def infrastructure_inventory() -> dict[str, Any]:
    """Host inventory: OS, interfaces, listening services, firewall state."""
    return await collect_infrastructure_inventory()


@router.get("/security", dependencies=[Depends(require_role(["admin", "operator"]))])
async def infrastructure_security() -> dict[str, Any]:
    """Inventory plus exposure findings (risky ports, wildcard binds, firewall)."""
    return await collect_infrastructure_inventory()


@router.post("/snapshot", dependencies=[Depends(require_role(["admin", "operator"]))])
async def infrastructure_snapshot() -> dict[str, Any]:
    """Capture a snapshot and report drift against the previous one."""
    return await capture_infrastructure_snapshot()
