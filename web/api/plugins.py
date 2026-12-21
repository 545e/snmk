"""
SNMK Plugin Management REST API Router
Exposes discovery, manifest validation, package registration, configuration
with encrypted secret masking, lifecycle controls, isolated execution, health
checks, execution logs, and historical persistence.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from core.app_security import SecurityContext, require_role
from core.error_sanitizer import safe_error
from core.scope_policy import scope_policy
from plugins.security import (
    PluginPermissionError,
    PluginSecurityError,
    PluginValidationError,
)
from plugins.store import plugin_store

logger = logging.getLogger("snmk.api.plugins")
router = APIRouter(prefix="/plugins", tags=["plugins"])


class _LazyPluginManager:
    """Import the (heavy) plugin manager on first use, not at app import."""

    _real = None

    def __getattr__(self, item):
        if _LazyPluginManager._real is None:
            from plugins.plugin_manager import plugin_manager as real

            _LazyPluginManager._real = real
        return getattr(_LazyPluginManager._real, item)


plugin_manager = _LazyPluginManager()


class PluginPackageRequest(BaseModel):
    manifest: dict[str, Any]
    script_code: str | None = None
    approved: bool = False
    install: bool = True


class PluginValidateRequest(BaseModel):
    manifest: dict[str, Any]
    source: str = "third_party"


class PluginConfigureRequest(BaseModel):
    config: dict[str, Any] = Field(default_factory=dict)


class PluginExecuteRequest(BaseModel):
    request: dict[str, Any] = Field(default_factory=dict)
    target: str | None = None


class PluginInstallRequest(BaseModel):
    approved: bool = False


class PluginUpdateRequest(BaseModel):
    manifest: dict[str, Any] = Field(default_factory=dict)


def _actor_name(ctx: SecurityContext | None) -> str:
    return ctx.identity if ctx else "local_admin"


def _map_plugin_exception(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc).strip("'\""))
    if isinstance(exc, (PluginPermissionError, PluginSecurityError)):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, PluginValidationError):
        msg = str(exc)
        code = 409 if "duplicate" in msg.lower() or "already registered" in msg.lower() else 400
        return HTTPException(status_code=code, detail=msg)
    return HTTPException(status_code=500, detail=safe_error("Plugin operation failed.", exc))


@router.get("", operation_id="plugins_list_catalog")
async def list_plugins(
    include_all: bool = Query(default=False),
    category: str | None = Query(default=None),
    state: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    """List OWASP plugins (default legacy contract) or full multi-category plugin catalog."""
    if not include_all and not any((category, state, search)):
        return plugin_manager.list_plugins()
    return plugin_manager.list_managed_plugins(category=category, state=state, search=search)


@router.get("/overview", operation_id="plugins_get_overview")
async def get_plugins_overview() -> dict[str, Any]:
    """Return live aggregate plugin lifecycle counters and recent events from DB."""
    return plugin_manager.get_overview()


@router.get("/owasp-matrix", operation_id="plugins_get_owasp_matrix")
async def get_owasp_matrix() -> list[dict[str, Any]]:
    """Retrieve full OWASP Top 10 coverage matrix."""
    return plugin_manager.get_owasp_matrix()


@router.post(
    "/discover",
    dependencies=[Depends(require_role(["admin", "operator"]))],
    operation_id="plugins_discover_packages",
)
async def discover_plugins_endpoint() -> dict[str, Any]:
    """Scan plugin package manifests and refresh database registry & dependencies."""
    items = plugin_manager.discover_plugins()
    return {"discovered_count": len(items), "overview": plugin_manager.get_overview()}


@router.post(
    "/validate",
    dependencies=[Depends(require_role(["admin", "operator", "auditor"]))],
    operation_id="plugins_validate_manifest",
)
async def validate_plugin_manifest(body: PluginValidateRequest) -> dict[str, Any]:
    """Validate a plugin manifest without installing or mutating database state."""
    try:
        return plugin_manager.validate_package(body.manifest, source=body.source, check_duplicate=False)
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.post(
    "/packages",
    operation_id="plugins_register_package",
)
async def register_plugin_package(
    body: PluginPackageRequest,
    ctx: SecurityContext = Depends(require_role(["admin"])),
) -> dict[str, Any]:
    """Validate and register an isolated third-party plugin package with explicit approval."""
    try:
        return await plugin_manager.register_package(
            body.manifest,
            script_code=body.script_code,
            actor=_actor_name(ctx),
            approved=body.approved,
            install=body.install,
        )
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.post(
    "/run",
    dependencies=[Depends(require_role(["admin", "operator", "auditor"]))],
    operation_id="plugins_run_all_owasp",
)
async def run_all_plugins_endpoint(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute all enabled OWASP Top 10 security plugins against an authorized target."""
    payload = payload or {}
    target = str(payload.get("target") or "127.0.0.1:8000")
    is_lab = payload.get("lab_mode", False) or scope_policy.is_lab_target(target)
    scope_res = scope_policy.validate_target(target, explicit_lab_authorization=is_lab, auto_authorize=True)
    if not scope_res.is_allowed:
        raise HTTPException(status_code=403, detail=f"Scope Policy Refusal: {scope_res.reason}")
    return await plugin_manager.run_all_enabled_plugins(target=target)


@router.get("/{plugin_id}", operation_id="plugins_get_detail")
async def get_plugin_detail(plugin_id: str) -> dict[str, Any]:
    """Return complete metadata, dependencies, permissions, logs, and masked configuration."""
    item = plugin_manager.get_managed_plugin(plugin_id, include_details=True)
    if not item:
        raise HTTPException(status_code=404, detail=f"Plugin '{plugin_id}' not found")
    return item


@router.post(
    "/{plugin_id}/install",
    operation_id="plugins_install_by_id",
)
async def install_plugin_endpoint(
    plugin_id: str,
    body: PluginInstallRequest | None = None,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    try:
        return await plugin_manager.install_plugin(
            plugin_id,
            actor=_actor_name(ctx),
            approved=bool(body.approved) if body else False,
        )
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.post("/{plugin_id}/enable", operation_id="plugins_enable_by_id")
async def enable_plugin_endpoint(
    plugin_id: str,
    body: PluginInstallRequest | None = None,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    try:
        return await plugin_manager.enable_plugin(
            plugin_id,
            actor=_actor_name(ctx),
            approved=bool(body.approved) if body else False,
        )
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.post("/{plugin_id}/disable", operation_id="plugins_disable_by_id")
async def disable_plugin_endpoint(
    plugin_id: str,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    try:
        return await plugin_manager.disable_plugin(plugin_id, actor=_actor_name(ctx))
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.post(
    "/{plugin_id}/toggle",
    dependencies=[Depends(require_role(["admin", "operator"]))],
    operation_id="plugins_toggle_legacy",
)
async def toggle_plugin(plugin_id: str, enabled: bool | None = None) -> dict[str, Any]:
    """Enable or disable a specific security plugin (legacy modal contract preserved)."""
    detail = plugin_manager.get_managed_plugin(plugin_id, include_details=False)
    if not detail:
        raise HTTPException(status_code=404, detail="Plugin not found")
    new_state = plugin_manager.toggle_plugin(plugin_id, enabled)
    return {"plugin_id": plugin_id, "enabled": new_state}


@router.delete("/{plugin_id}", operation_id="plugins_uninstall_by_id")
async def uninstall_plugin_endpoint(
    plugin_id: str,
    remove_files: bool = Query(default=False),
    ctx: SecurityContext = Depends(require_role(["admin"])),
) -> dict[str, Any]:
    try:
        return await plugin_manager.uninstall_plugin(plugin_id, actor=_actor_name(ctx), remove_files=remove_files)
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.post("/{plugin_id}/configure", operation_id="plugins_configure_by_id")
async def configure_plugin_endpoint(
    plugin_id: str,
    body: PluginConfigureRequest,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    try:
        return await plugin_manager.configure_plugin(plugin_id, body.config, actor=_actor_name(ctx))
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.post(
    "/{plugin_id}/test",
    dependencies=[Depends(require_role(["admin", "operator", "auditor"]))],
    operation_id="plugins_test_by_id",
)
async def test_plugin_endpoint(plugin_id: str) -> dict[str, Any]:
    item = plugin_manager.get_managed_plugin(plugin_id, include_details=False)
    if not item:
        raise HTTPException(status_code=404, detail=f"Plugin '{plugin_id}' not found")
    hc = plugin_manager.check_health(plugin_id)
    return {
        "plugin_id": plugin_id,
        "health": hc.model_dump(),
        "dependencies": plugin_store.get_plugin_dependencies(plugin_id),
    }


@router.post("/{plugin_id}/execute", operation_id="plugins_execute_by_id")
async def execute_plugin_endpoint(
    plugin_id: str,
    body: PluginExecuteRequest | None = None,
    ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    req_data = dict(body.request) if body else {}
    if body and body.target and "target" not in req_data:
        req_data["target"] = body.target
    try:
        res = await plugin_manager.execute_plugin(plugin_id, request=req_data, actor=_actor_name(ctx), trigger_type="api")
        if res.status == "DENIED":
            raise HTTPException(status_code=403, detail=res.error or res.summary or "Plugin execution denied")
        return res.model_dump()
    except HTTPException:
        raise
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.post(
    "/{plugin_id}/run",
    dependencies=[Depends(require_role(["admin", "operator", "auditor"]))],
    operation_id="plugins_run_single_legacy",
)
async def run_single_plugin_endpoint(plugin_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute a single specified OWASP Top 10 security plugin against target (legacy route)."""
    payload = payload or {}
    target = str(payload.get("target") or "127.0.0.1:8000")
    is_lab = payload.get("lab_mode", False) or scope_policy.is_lab_target(target)
    scope_res = scope_policy.validate_target(target, explicit_lab_authorization=is_lab, auto_authorize=True)
    if not scope_res.is_allowed:
        raise HTTPException(status_code=403, detail=f"Scope Policy Refusal: {scope_res.reason}")

    res = await plugin_manager.run_single_plugin(plugin_id=plugin_id, target=target)
    if res.get("status") == "ERROR" and "not found" in str(res.get("error", "")).lower():
        raise HTTPException(status_code=404, detail=res.get("error"))
    return res


@router.post("/{plugin_id}/update", operation_id="plugins_update_by_id")
async def update_plugin_endpoint(
    plugin_id: str,
    body: PluginUpdateRequest,
    ctx: SecurityContext = Depends(require_role(["admin"])),
) -> dict[str, Any]:
    try:
        return await plugin_manager.update_plugin(plugin_id, body.manifest, actor=_actor_name(ctx))
    except Exception as exc:
        raise _map_plugin_exception(exc) from exc


@router.get("/{plugin_id}/health", operation_id="plugins_get_health")
async def get_plugin_health(plugin_id: str) -> dict[str, Any]:
    if not plugin_manager.get_managed_plugin(plugin_id, include_details=False):
        raise HTTPException(status_code=404, detail=f"Plugin '{plugin_id}' not found")
    return plugin_manager.check_health(plugin_id).model_dump()


@router.get("/{plugin_id}/logs", operation_id="plugins_get_logs")
async def get_plugin_logs(plugin_id: str, limit: int = Query(default=50, ge=1, le=500)) -> dict[str, Any]:
    if not plugin_manager.get_managed_plugin(plugin_id, include_details=False):
        raise HTTPException(status_code=404, detail=f"Plugin '{plugin_id}' not found")
    return {"plugin_id": plugin_id, "logs": plugin_store.get_execution_logs(plugin_id, limit=limit)}


@router.get("/{plugin_id}/history", operation_id="plugins_get_history")
async def get_plugin_history(plugin_id: str, limit: int = Query(default=25, ge=1, le=200)) -> dict[str, Any]:
    if not plugin_manager.get_managed_plugin(plugin_id, include_details=False):
        raise HTTPException(status_code=404, detail=f"Plugin '{plugin_id}' not found")
    return {
        "plugin_id": plugin_id,
        "executions": plugin_store.get_execution_history(plugin_id, limit=limit),
        "installation_history": plugin_store.get_install_history(plugin_id, limit=limit),
        "versions": plugin_store.get_versions(plugin_id),
    }
