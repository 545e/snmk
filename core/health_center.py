"""
SNMK Integration Health Center
==============================
Aggregates the real health of every integration into one truthful view.

A component is only HEALTHY when its evidence supports it. Each entry records
the five independent conditions the platform cares about:

    configured -> reachable -> authenticated -> executable -> valid_output

Unknown conditions are reported as ``None`` (NOT TESTED), never guessed.
"""

from __future__ import annotations

import asyncio
import datetime
from collections import Counter
from typing import Any, Callable

from core.error_sanitizer import safe_error

HEALTHY = "HEALTHY"
DEGRADED = "DEGRADED"
FAILED = "FAILED"
NOT_CONFIGURED = "NOT CONFIGURED"
NOT_INSTALLED = "NOT INSTALLED"
AUTHENTICATION_FAILED = "AUTHENTICATION FAILED"
BLOCKED = "BLOCKED"
NOT_TESTED = "NOT TESTED"


def _component(
    name: str,
    category: str,
    status: str,
    *,
    configured: bool | None = None,
    reachable: bool | None = None,
    authenticated: bool | None = None,
    executable: bool | None = None,
    valid_output: bool | None = None,
    detail: str = "",
    version: str | None = None,
    last_success: str | None = None,
    last_tested: str | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "category": category,
        "status": status,
        "configured": configured,
        "reachable": reachable,
        "authenticated": authenticated,
        "executable": executable,
        "valid_output": valid_output,
        "detail": detail,
        "version": version,
        "last_success": last_success,
        "last_tested": last_tested,
    }


def _tool_components(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    components = []
    for tool_id, meta in (inventory or {}).items():
        installed = bool(meta.get("installed"))
        components.append(_component(
            meta.get("name") or tool_id,
            "security_tool",
            NOT_TESTED if installed else NOT_INSTALLED,
            configured=installed,
            reachable=None,
            authenticated=None,
            executable=None if installed else False,
            valid_output=None,  # a present binary is not proof it runs correctly
            detail=(
                "Binary present; successful execution and result validation have not been verified here."
                if installed else "Binary not found on PATH or tools/bin."
            ),
            version=meta.get("version"),
        ))
    return components


def _provider_health(raw: str, enabled: Any) -> tuple[str, bool | None, bool | None, str]:
    """Interpret known probe states without making claims about unknown stages."""
    if enabled is False or enabled == 0:
        return NOT_TESTED, None, None, "Disabled by configuration."
    if raw == "CONNECTED":
        return HEALTHY, True, True, "Last connection check succeeded; output not tested here."
    if raw in ("AUTHENTICATION_FAILED", "AUTHENTICATION FAILED", "INVALID_KEY"):
        return AUTHENTICATION_FAILED, None, False, "Authentication check failed."
    if raw == "UNREACHABLE":
        return FAILED, False, None, "Provider was unreachable during the last check."
    if raw in ("FAILED", "ERROR"):
        return FAILED, None, None, "Provider check failed. Review the integration configuration."
    if raw == "DEGRADED":
        # The provider answered the check but reported a degraded/vendor
        # incident state: reachable, but not fully healthy.
        return DEGRADED, True, None, "Provider responded but reported degradation during the last check."
    if raw == "DISCONNECTED":
        return DEGRADED, None, None, "No successful connection has been verified."
    return NOT_TESTED, None, None, "No verified connection check is recorded."


def _provider_component(item: dict[str, Any], *, ai: bool = False) -> dict[str, Any]:
    raw = str(item.get("connection_status" if ai else "status") or "").upper()
    status, reachable, authenticated, detail = _provider_health(raw, item.get("enabled"))
    tested = item.get("last_tested_at")
    if ai:
        name = item.get("name") or item.get("provider") or "AI provider"
        category = "ai_provider"
    else:
        name = item.get("display_name") or item.get("provider_id") or "integration"
        category = f"integration:{item.get('category') or 'external'}"
    return _component(
        name, category, status, configured=True,
        reachable=reachable, authenticated=authenticated,
        executable=None, valid_output=None,
        # Stored provider exceptions can contain credentials or response bodies.
        detail=detail,
        last_success=tested if status == HEALTHY else None,
        last_tested=tested,
    )


def _integration_components(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [_provider_component(item) for item in items or []]


def _ai_provider_components(agents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [_provider_component(agent, ai=True) for agent in agents or []]


async def collect_integration_health(
    tool_inventory: Callable[[], dict[str, Any]] | None = None,
    configured_integrations: Callable[[], list[dict[str, Any]]] | None = None,
    ai_agents: Callable[[], list[dict[str, Any]]] | None = None,
    database_health: Callable[[], dict[str, Any]] | None = None,
    agent_summary: Callable[[], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Collects the health of every integration. Dependencies are injectable for tests."""
    if tool_inventory is None:
        from core.scanner_integrations import ScannerIntegrations

        tool_inventory = ScannerIntegrations.get_tool_inventory
    if configured_integrations is None:
        from core.integrations.registry import integration_registry

        configured_integrations = integration_registry.list_configured_integrations
    if ai_agents is None:
        from core.database import db

        ai_agents = db.list_ai_agents
    if database_health is None:
        from core.database import db

        database_health = db.check_health
    if agent_summary is None:
        from core.agent_registry import agent_registry

        agent_summary = agent_registry.get_summary

    components: list[dict[str, Any]] = []

    try:
        components += _tool_components(await asyncio.to_thread(tool_inventory))
    except Exception as exc:  # noqa: BLE001
        components.append(_component("Tool inventory", "security_tool", FAILED,
                                     detail=safe_error("Tool inventory failed", exc)))

    try:
        components += _integration_components(await asyncio.to_thread(configured_integrations))
    except Exception as exc:  # noqa: BLE001
        components.append(_component("Integration registry", "integration", FAILED,
                                     detail=safe_error("Integration registry failed", exc)))

    try:
        components += _ai_provider_components(await asyncio.to_thread(ai_agents))
    except Exception as exc:  # noqa: BLE001
        components.append(_component("AI provider registry", "ai_provider", FAILED,
                                     detail=safe_error("AI provider registry failed", exc)))

    try:
        db_state = await asyncio.to_thread(database_health)
        healthy = str(db_state.get("status", "")).lower() == "healthy"
        integrity_checked = db_state.get("integrity_checked") is True
        components.append(_component(
            "SQLite database", "database", HEALTHY if healthy else FAILED,
            configured=True, reachable=True,
            authenticated=None, executable=True,
            valid_output=healthy if not healthy or integrity_checked else None,
            detail=("Database liveness check passed; full integrity check not run."
                    if healthy and not integrity_checked else
                    "Database integrity check passed." if healthy else "Database check failed."),
        ))
    except Exception as exc:  # noqa: BLE001
        components.append(_component("SQLite database", "database", FAILED,
                                     detail=safe_error("Database health failed", exc)))

    try:
        summary = await asyncio.to_thread(agent_summary)
        total = int(summary.get("total_discovered") or 0)
        components.append(_component(
            "AI agent workforce", "agent_runtime",
            NOT_TESTED if total else FAILED,
            configured=True, reachable=True, authenticated=None, executable=None,
            valid_output=None,
            detail=f"{total} registered agents; individual execution not verified here.",
        ))
    except Exception as exc:  # noqa: BLE001
        components.append(_component("AI agent workforce", "agent_runtime", FAILED,
                                     detail=safe_error("Agent summary failed", exc)))

    if not any(c["category"].startswith("integration:waf") for c in components):
        components.append(_component(
            "WAF provider", "waf", NOT_CONFIGURED,
            detail="No WAF integration is configured (Cloudflare/AWS/Azure/GCP/ModSecurity).",
        ))

    counts = Counter(c["status"] for c in components)
    return {
        "success": True,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "summary": {
            "total": len(components),
            "by_status": dict(counts),
            "healthy": counts.get(HEALTHY, 0),
            "needs_attention": sum(
                counts.get(status, 0)
                for status in (DEGRADED, FAILED, AUTHENTICATION_FAILED, BLOCKED)
            ),
            "not_configured": counts.get(NOT_CONFIGURED, 0),
            "not_installed": counts.get(NOT_INSTALLED, 0),
        },
        "components": components,
    }
