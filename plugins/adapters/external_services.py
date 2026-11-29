"""
Category E: API and External Service Plugins
Connects Threat Intelligence feeds and configurable REST monitoring endpoints
with strict SSRF protection, endpoint validation, and response verification.
"""

from __future__ import annotations

import time
import urllib.parse
from typing import Any

import httpx

from core.error_sanitizer import safe_error
from core.integrations.registry import integration_registry
from core.scope_policy import scope_policy
from core.time_utils import elapsed_seconds, utc_iso
from core.tls_policy import client_kwargs
from plugins.sdk import BasePlugin, PluginContext, PluginExecutionResult, PluginHealthStatus


class ThreatIntelPlugin(BasePlugin):
    """Wraps SNMK threat-intelligence adapters (VirusTotal, OTX, AbuseIPDB, CISA KEV)."""

    def health_check(self) -> PluginHealthStatus:
        adapters = [p for p in integration_registry.list_supported_providers() if p.get("category") == "threat_intel"]
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=len(adapters) > 0,
            status="HEALTHY" if adapters else "UNAVAILABLE",
            message=f"{len(adapters)} threat-intelligence provider adapters loaded",
            details={"providers": [p.get("provider_id") for p in adapters]},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        cfg = (context.config if context else {}) or {}
        provider_id = str(request.get("provider_id") or cfg.get("provider_id") or "cisa_kev").strip()
        adapter = integration_registry.get_adapter(provider_id)
        if not adapter:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=False,
                error=f"Unknown threat intel provider: {provider_id!r}",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        creds = integration_registry.get_active_credential(provider_id) or {}
        if cfg.get("api_key"):
            creds = {**creds, "api_key": cfg["api_key"]}
        res = await adapter.test_connection(creds, endpoint_url=cfg.get("endpoint_url"))
        ok = bool(res.get("success"))
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED" if ok else ("UNAVAILABLE" if res.get("status") == "NOT_CONFIGURED" else "FAILED"),
            success=ok,
            executed=True,
            summary=f"Threat Intel '{provider_id}' check: {res.get('status')}",
            data=res,
            error=None if ok else str(res.get("message") or res.get("status")),
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class RestServiceMonitorPlugin(BasePlugin):
    """SSRF-guarded external REST API / health monitoring connector."""

    def health_check(self) -> PluginHealthStatus:
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message="REST monitoring plugin operational (SSRF-enforced HTTP/JSON validator)",
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        cfg = (context.config if context else {}) or {}
        url = str(request.get("endpoint_url") or cfg.get("endpoint_url") or "").strip()
        if not url:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=False,
                error="Missing endpoint_url configuration",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="DENIED",
                success=False,
                executed=False,
                error="Only valid http/https URLs are permitted",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        is_restr, reason = scope_policy.is_private_or_restricted(parsed.hostname)
        if is_restr:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="DENIED",
                success=False,
                executed=False,
                error=f"SSRF Guard blocked target: {reason}",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        headers: dict[str, str] = {"Accept": "application/json"}
        if cfg.get("bearer_token"):
            headers["Authorization"] = f"Bearer {cfg['bearer_token']}"

        try:
            async with httpx.AsyncClient(timeout=8.0, **client_kwargs(follow_redirects=False)) as client:
                resp = await client.get(url, headers=headers, timeout=8.0)
            is_json = False
            try:
                resp.json()
                is_json = True
            except Exception:
                is_json = False
            ok = 200 <= resp.status_code < 400
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED" if ok else "FAILED",
                success=ok,
                executed=True,
                summary=f"REST check HTTP {resp.status_code} (json={is_json})",
                data={"status_code": resp.status_code, "json_valid": is_json, "bytes": len(resp.content)},
                error=None if ok else f"Unexpected HTTP {resp.status_code}",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        except Exception as exc:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=True,
                error=safe_error("REST endpoint probe failed.", exc),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
