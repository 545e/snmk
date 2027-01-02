"""SNMK V7.6 — Centralized API + MCP Integration Manager FastAPI Router."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.integrations.mcp_client import mcp_client_manager
from core.integrations.v76_manager import v76_manager

integrations_v76_router = APIRouter(prefix="/api/integrations/v76", tags=["Integrations V7.6"])


def _ws(x_workspace_id: str | None = Header(default="ws_default", alias="X-Workspace-Id")) -> str:
    val = (x_workspace_id or "ws_default").strip()
    return val[:64] or "ws_default"


class FallbackPolicyRequest(BaseModel):
    fallback_enabled: bool = False
    preferred_method: str = Field(default="api_first", pattern="^(api_first|keyless|oauth|mcp|local)$")


class ExpiryPolicyRequest(BaseModel):
    expires_at: str | None = None
    reminder_days: int = Field(default=14)
    mark_rotated: bool = False
    revoked: bool = False


class BudgetPolicyRequest(BaseModel):
    monthly_budget_usd: float | None = Field(default=None, ge=0.0)
    billable_tests_enabled: bool = False


class MCPConnectRequest(BaseModel):
    custom_endpoint: str = ""
    allowed_tools: list[str] | None = None


class MCPPermissionsRequest(BaseModel):
    allowed_tools: list[str] = Field(default_factory=list)
    read_only_only: bool = True


class OAuthStartRequest(BaseModel):
    client_id: str = ""
    redirect_uri: str = ""


@integrations_v76_router.get("/overview")
async def get_v76_overview(ws: str = Depends(_ws)) -> dict[str, Any]:
    return v76_manager.get_overview(workspace_id=ws)


@integrations_v76_router.get("/health-summary")
async def get_v76_health_summary(ws: str = Depends(_ws)) -> dict[str, Any]:
    return v76_manager.get_health_summary(workspace_id=ws)


@integrations_v76_router.get("/approval-queue")
async def get_v77_approval_queue(ws: str = Depends(_ws)) -> dict[str, Any]:
    return v76_manager.get_approval_queue(workspace_id=ws)


@integrations_v76_router.post("/test-safe-all", dependencies=[Depends(require_role(["admin", "operator"]))])
async def run_v77_safe_tests(ws: str = Depends(_ws)) -> dict[str, Any]:
    return await v76_manager.test_safe_connections(workspace_id=ws, max_concurrency=3)


@integrations_v76_router.get("/mcp/servers")
async def list_v76_mcp_servers() -> dict[str, Any]:
    return {"servers": mcp_client_manager.list_approved_servers()}


@integrations_v76_router.get("/audit")
async def list_v76_audit(limit: int = Query(default=100, ge=1, le=500), ws: str = Depends(_ws)) -> dict[str, Any]:
    return {"workspace_id": ws, "events": v76_manager.list_audit(workspace_id=ws, limit=limit)}


@integrations_v76_router.get("/providers/{provider_id}")
async def get_v76_provider_detail(provider_id: str, ws: str = Depends(_ws)) -> dict[str, Any]:
    detail = v76_manager.get_provider_detail(provider_id, workspace_id=ws)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Provider '{provider_id}' not found.")
    return detail


@integrations_v76_router.post("/providers/{provider_id}/fallback", dependencies=[Depends(require_role(["admin", "operator"]))])
async def update_v76_fallback(provider_id: str, req: FallbackPolicyRequest, ws: str = Depends(_ws)) -> dict[str, Any]:
    return {"policy": v76_manager.update_fallback_policy(ws, provider_id, fallback_enabled=req.fallback_enabled, preferred_method=req.preferred_method)}


@integrations_v76_router.post("/providers/{provider_id}/expiry", dependencies=[Depends(require_role(["admin", "operator"]))])
async def update_v76_expiry(provider_id: str, req: ExpiryPolicyRequest, ws: str = Depends(_ws)) -> dict[str, Any]:
    pol = v76_manager.update_expiry(ws, provider_id, expires_at=req.expires_at, reminder_days=req.reminder_days, mark_rotated=req.mark_rotated, revoked=req.revoked)
    return {"policy": pol, "expiry": v76_manager.evaluate_expiry_state(pol)}


@integrations_v76_router.post("/providers/{provider_id}/budget", dependencies=[Depends(require_role(["admin", "operator"]))])
async def update_v76_budget(provider_id: str, req: BudgetPolicyRequest, ws: str = Depends(_ws)) -> dict[str, Any]:
    return {"policy": v76_manager.update_budget(ws, provider_id, monthly_budget_usd=req.monthly_budget_usd, billable_tests_enabled=req.billable_tests_enabled)}


@integrations_v76_router.post("/mcp/{provider_id}/connect", dependencies=[Depends(require_role(["admin", "operator"]))])
async def connect_v76_mcp(provider_id: str, req: MCPConnectRequest, ws: str = Depends(_ws)) -> dict[str, Any]:
    try:
        return await v76_manager.connect_mcp(ws, provider_id, custom_endpoint=req.custom_endpoint, allowed_tools=req.allowed_tools)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@integrations_v76_router.post("/mcp/{provider_id}/test", dependencies=[Depends(require_role(["admin", "operator"]))])
async def test_v76_mcp(provider_id: str, req: MCPConnectRequest, ws: str = Depends(_ws)) -> dict[str, Any]:
    try:
        return await v76_manager.connect_mcp(ws, provider_id, custom_endpoint=req.custom_endpoint, allowed_tools=req.allowed_tools)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@integrations_v76_router.post("/mcp/{provider_id}/permissions", dependencies=[Depends(require_role(["admin", "operator"]))])
async def update_v76_mcp_permissions(provider_id: str, req: MCPPermissionsRequest, ws: str = Depends(_ws)) -> dict[str, Any]:
    try:
        return {"mcp": v76_manager.update_mcp_permissions(ws, provider_id, allowed_tools=req.allowed_tools, read_only_only=req.read_only_only)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@integrations_v76_router.post("/mcp/{provider_id}/disconnect", dependencies=[Depends(require_role(["admin", "operator"]))])
async def disconnect_v76_mcp(provider_id: str, ws: str = Depends(_ws)) -> dict[str, Any]:
    return {"mcp": v76_manager.disconnect_mcp(ws, provider_id)}


@integrations_v76_router.post("/oauth/{provider_id}/authorize", dependencies=[Depends(require_role(["admin", "operator"]))])
async def start_v76_oauth(provider_id: str, req: OAuthStartRequest, ws: str = Depends(_ws)) -> dict[str, Any]:
    try:
        return v76_manager.start_oauth_pkce(ws, provider_id, client_id=req.client_id, redirect_uri=req.redirect_uri)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@integrations_v76_router.get("/oauth/{provider_id}/callback")
async def v76_oauth_callback(
    provider_id: str,
    state: str = Query(...),
    code: str = Query(...),
    ws: str = Depends(_ws),
) -> dict[str, Any]:
    try:
        return {"oauth": v76_manager.validate_oauth_callback(ws, provider_id, state=state, code=code)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@integrations_v76_router.post("/oauth/{provider_id}/revoke", dependencies=[Depends(require_role(["admin", "operator"]))])
async def revoke_v76_oauth(provider_id: str, ws: str = Depends(_ws)) -> dict[str, Any]:
    return {"oauth": v76_manager.revoke_oauth(ws, provider_id)}
