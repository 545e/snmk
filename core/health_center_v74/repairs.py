"""Restricted allowlisted safe repair framework for SNMK V7.4 Health Center.

ZERO arbitrary shell command execution. Every repair:
1. Must be explicitly allowlisted.
2. Requires preview with a short-lived signed/bound confirmation token.
3. Captures before-state, executes controlled non-destructive action, captures after-state.
4. Automatically runs a diagnostic recheck on the target check(s).
5. Is marked ``succeeded`` ONLY when the post-repair recheck passes.
"""

from __future__ import annotations

import asyncio
import datetime
import secrets
import threading
import time
from typing import Any, Callable

from core.health_center_v74.models import (
    RepairActionMeta,
    RepairExecutionRecord,
    RepairPreview,
    redact_dict,
    utc_now_iso,
)

RepairFn = Callable[[dict[str, Any]], dict[str, Any]]


def _repair_refresh_tool_inventory(ctx: dict[str, Any]) -> dict[str, Any]:
    from core.scanner_integrations import ScannerIntegrations
    before_ts = getattr(ScannerIntegrations, "_inventory_cache_ts", 0.0)
    before_cnt = len(getattr(ScannerIntegrations, "_inventory_cache", {}) or {})
    ScannerIntegrations.invalidate_inventory_cache()
    inv = ScannerIntegrations.get_tool_inventory()
    after_cnt = len(inv)
    installed = sum(1 for v in inv.values() if v.get("installed"))
    return {
        "before": {"cached_tools": before_cnt, "cache_ts": before_ts},
        "after": {"cached_tools": after_cnt, "installed_tools": installed},
        "summary": f"Tool inventory cache refreshed ({installed}/{after_cnt} installed).",
    }


def _repair_refresh_provider_registry(ctx: dict[str, Any]) -> dict[str, Any]:
    from core.integrations.registry import integration_registry
    before_gen = integration_registry.get_config_generation()
    integration_registry._invalidate_provider_cache()
    supported = integration_registry.list_supported_providers()
    configured = integration_registry.list_configured_integrations()
    after_gen = integration_registry.get_config_generation()
    return {
        "before": {"config_generation": before_gen},
        "after": {"config_generation": after_gen, "supported_providers": len(supported), "configured_profiles": len(configured)},
        "summary": f"Provider registry metadata cache refreshed ({len(supported)} supported, {len(configured)} configured; zero credentials altered).",
    }


def _repair_refresh_api_dep_map(ctx: dict[str, Any]) -> dict[str, Any]:
    from core.api_dependency_map import analyze
    result = analyze()
    summary = result.get("summary", {})
    return {
        "before": {"action": "recompute_live_dependency_map"},
        "after": summary,
        "summary": f"API dependency map recomputed ({summary.get('matched_calls', 0)}/{summary.get('frontend_calls', 0)} matched, {summary.get('broken_calls', 0)} unmatched).",
    }


def _repair_refresh_tool_health_cache(ctx: dict[str, Any]) -> dict[str, Any]:
    from core.tool_dependency_manager import tool_dependency_manager
    loop = asyncio.new_event_loop()
    try:
        summary = loop.run_until_complete(tool_dependency_manager.get_health_summary(force_refresh=True))
    finally:
        loop.close()
    data = summary.model_dump() if hasattr(summary, "model_dump") else dict(summary)
    return {
        "before": {"action": "refresh_tool_health_summary"},
        "after": {"nav_text": data.get("nav_text"), "overall_status": data.get("overall_status")},
        "summary": f"Tool dependency health summary refreshed: {data.get('nav_text', 'done')}.",
    }


def _repair_reinit_hc_tables(ctx: dict[str, Any]) -> dict[str, Any]:
    store = ctx["store"]
    res = store.ensure_tables()
    return {
        "before": {"action": "ensure_additive_hc_tables"},
        "after": {"tables_ready": bool(res.get("tables_ready"))},
        "summary": "Verified/initialized additive hc_* Health Center SQLite tables (existing tables untouched).",
    }


def _repair_recheck_local_ai(ctx: dict[str, Any]) -> dict[str, Any]:
    import httpx
    try:
        r = httpx.get("http://127.0.0.1:11434/api/tags", timeout=1.5)
        cnt = len((r.json() or {}).get("models") or []) if r.status_code == 200 else 0
        return {
            "before": {"probe": "ollama_loopback"},
            "after": {"reachable": r.status_code == 200, "status_code": r.status_code, "model_count": cnt},
            "summary": f"Local Ollama discovery rechecked (HTTP {r.status_code}, {cnt} model(s)).",
        }
    except Exception:
        return {
            "before": {"probe": "ollama_loopback"},
            "after": {"reachable": False},
            "summary": "Local Ollama is not currently running on 127.0.0.1:11434.",
        }


ALLOWLISTED_REPAIRS: list[tuple[RepairActionMeta, RepairFn]] = [
    (
        RepairActionMeta(
            repair_id="refresh_tool_inventory_cache",
            title="Refresh Tool Inventory Cache",
            description="Clears the in-memory binary discovery cache and re-detects installed local security tools.",
            category="cache_refresh",
            risk_level="low",
            impact_explanation="Non-destructive. Briefly runs safe --version presence probes; no scans or installs executed.",
            rollback_guidance="No rollback needed; cache rebuilds automatically on next lookup.",
            target_checks=["tools.inventory"],
        ),
        _repair_refresh_tool_inventory,
    ),
    (
        RepairActionMeta(
            repair_id="refresh_provider_registry_metadata",
            title="Refresh Provider Registry Metadata",
            description="Invalidates cached provider metadata and re-hydrates registry entries from SQLite.",
            category="cache_refresh",
            risk_level="low",
            impact_explanation="Non-destructive. Does NOT modify API keys, tokens, credentials, or enabled flags.",
            rollback_guidance="No rollback needed; read-only cache refresh.",
            target_checks=["providers.registry", "providers.status"],
        ),
        _repair_refresh_provider_registry,
    ),
    (
        RepairActionMeta(
            repair_id="refresh_api_dependency_map",
            title="Recompute API Dependency Map",
            description="Re-analyzes live FastAPI routes against frontend apiFetch/swaFetch calls.",
            category="metadata_refresh",
            risk_level="low",
            impact_explanation="Read-only analysis of source files and mounted routes; modifies zero code.",
            rollback_guidance="No rollback needed.",
            target_checks=["api.dependency_map"],
        ),
        _repair_refresh_api_dep_map,
    ),
    (
        RepairActionMeta(
            repair_id="refresh_tool_health_cache",
            title="Refresh Tool Dependency Health Cache",
            description="Triggers a safe forced refresh of the cached Tool Dependency Manager summary.",
            category="cache_refresh",
            risk_level="low",
            impact_explanation="Non-destructive readiness probe refresh; does not install or remove any tools.",
            rollback_guidance="No rollback needed.",
            target_checks=["tools.dep_manager"],
        ),
        _repair_refresh_tool_health_cache,
    ),
    (
        RepairActionMeta(
            repair_id="reinitialize_hc_db_tables",
            title="Ensure Health Center Tables",
            description="Runs idempotent CREATE TABLE IF NOT EXISTS for additive hc_* SQLite tables only.",
            category="schema_ensure",
            risk_level="low",
            impact_explanation="Additive only. Never drops, resets, or alters existing SNMK tables or records.",
            rollback_guidance="Additive tables contain only diagnostic history and never alter core data.",
            target_checks=["db.schema_tables"],
        ),
        _repair_reinit_hc_tables,
    ),
    (
        RepairActionMeta(
            repair_id="recheck_local_ai_discovery",
            title="Recheck Local Ollama Discovery",
            description="Performs a bounded read-only loopback probe to http://127.0.0.1:11434/api/tags.",
            category="local_probe",
            risk_level="low",
            impact_explanation="Read-only loopback check. Never starts processes or sends billable inference requests.",
            rollback_guidance="No rollback needed.",
            target_checks=["ai.ollama_local"],
        ),
        _repair_recheck_local_ai,
    ),
]


class SafeRepairManager:
    """Manages allowlisted repair previews, confirmation tokens, execution, and recheck verification."""

    def __init__(self, preview_ttl_sec: float = 300.0) -> None:
        self._meta: dict[str, RepairActionMeta] = {m.repair_id: m for m, _ in ALLOWLISTED_REPAIRS}
        self._fns: dict[str, RepairFn] = {m.repair_id: fn for m, fn in ALLOWLISTED_REPAIRS}
        self._previews: dict[str, dict[str, Any]] = {}
        self._ttl = preview_ttl_sec
        self._lock = threading.Lock()

    def list_repairs(self) -> list[RepairActionMeta]:
        return list(self._meta.values())

    def get_repair(self, repair_id: str) -> RepairActionMeta | None:
        return self._meta.get(repair_id)

    def create_preview(
        self,
        *,
        repair_id: str,
        check_id: str,
        actor: str,
        workspace_id: str,
        before_state: dict[str, Any],
    ) -> RepairPreview:
        meta = self._meta.get(repair_id)
        if meta is None:
            raise KeyError(f"Repair '{repair_id}' is not allowlisted.")
        preview_id = f"prv-{secrets.token_hex(6)}"
        token = f"cnf-{secrets.token_urlsafe(18)}"
        expires_at_ts = time.time() + self._ttl
        expires_iso = datetime.datetime.fromtimestamp(expires_at_ts, tz=datetime.timezone.utc).isoformat(timespec="seconds")
        clean_before = redact_dict(before_state)
        with self._lock:
            # Prune expired previews
            now = time.time()
            self._previews = {k: v for k, v in self._previews.items() if v["expires_ts"] > now}
            self._previews[token] = {
                "preview_id": preview_id,
                "repair_id": repair_id,
                "check_id": check_id,
                "actor": actor,
                "workspace_id": workspace_id,
                "before_state": clean_before,
                "expires_ts": expires_at_ts,
                "consumed": False,
            }
        return RepairPreview(
            preview_id=preview_id,
            confirm_token=token,
            repair_id=repair_id,
            check_id=check_id,
            title=meta.title,
            description=meta.description,
            impact_explanation=meta.impact_explanation,
            rollback_guidance=meta.rollback_guidance,
            before_state=clean_before,
            eligible=True,
            expires_at=expires_iso,
        )

    def execute_confirmed(
        self,
        *,
        confirm_token: str,
        actor: str,
        workspace_id: str,
        store: Any,
    ) -> tuple[RepairExecutionRecord, str]:
        """Validate token, execute allowlisted action, and return (record, check_id_to_recheck)."""
        with self._lock:
            entry = self._previews.get(confirm_token)
            if not entry:
                raise PermissionError("Invalid or expired repair confirmation token.")
            if entry["consumed"]:
                raise PermissionError("Repair confirmation token was already used.")
            if time.time() > entry["expires_ts"]:
                raise PermissionError("Repair confirmation token has expired.")
            if entry["workspace_id"] != workspace_id:
                raise PermissionError("Workspace mismatch for repair confirmation token.")
            if entry["actor"] != actor:
                raise PermissionError("Actor mismatch for repair confirmation token.")
            entry["consumed"] = True

        repair_id = entry["repair_id"]
        check_id = entry["check_id"]
        fn = self._fns[repair_id]
        started_at = utc_now_iso()
        t0 = time.perf_counter()
        try:
            outcome = fn({"store": store, "workspace_id": workspace_id, "actor": actor, "check_id": check_id})
            before = redact_dict(outcome.get("before") or entry["before_state"])
            after = redact_dict(outcome.get("after") or {})
            summary = str(outcome.get("summary") or "Repair action executed.")
            exec_status = "pending_recheck"
        except Exception as exc:
            before = entry["before_state"]
            after = {"error_type": type(exc).__name__}
            summary = f"Repair execution failed ({type(exc).__name__})."
            exec_status = "failed"
        finished_at = utc_now_iso()
        rec = RepairExecutionRecord(
            repair_exec_id=f"rep-{secrets.token_hex(6)}",
            workspace_id=workspace_id,
            repair_id=repair_id,
            check_id=check_id,
            actor=actor,
            status=exec_status,
            before_state=before,
            after_state=after,
            summary=summary,
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
        return rec, check_id
