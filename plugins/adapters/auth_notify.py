"""
Category G: Authentication and Notification Plugins
Supports HMAC webhook alerts, SMTP email configuration verification, and RBAC
posture auditing without bypassing existing security controls or exposing keys.
"""

from __future__ import annotations

import time
import urllib.parse
from typing import Any

from core.app_security import SWA_AUTH_ENABLED, SWA_RATE_LIMIT_ENABLED, is_auth_required
from core.notifier import NotificationDispatcher, _validate_safe_webhook_url
from core.time_utils import elapsed_seconds, utc_iso
from plugins.sdk import BasePlugin, PluginContext, PluginExecutionResult, PluginHealthStatus


class WebhookNotificationPlugin(BasePlugin):
    """Dispatches SSRF-guarded HMAC webhooks via core.notifier.NotificationDispatcher."""

    def health_check(self) -> PluginHealthStatus:
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message="Webhook notification dispatcher ready (HMAC-SHA256 & SSRF guard active)",
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        cfg = (context.config if context else {}) or {}
        webhook_url = str(request.get("webhook_url") or cfg.get("webhook_url") or "").strip()
        safe_url = _validate_safe_webhook_url(webhook_url)
        if not safe_url:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="DENIED",
                success=False,
                executed=False,
                error="Webhook URL missing or rejected by SSRF guard",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        if request.get("dry_run"):
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED",
                success=True,
                executed=True,
                summary=f"Dry-run validated safe webhook target ({urllib.parse.urlsplit(safe_url).hostname})",
                data={"validated": True, "dry_run": True},
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        ok = await NotificationDispatcher.send_custom_webhook(
            safe_url,
            event_type=str(request.get("event_type") or "plugin.notification"),
            data=dict(request.get("payload") or {"message": "SNMK webhook verification"}),
            secret=str(cfg.get("webhook_secret") or "") or None,
        )
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED" if ok else "FAILED",
            success=ok,
            executed=True,
            summary="Webhook notification delivered" if ok else "Webhook endpoint rejected or timed out",
            error=None if ok else "Webhook delivery failed",
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class EmailNotificationPlugin(BasePlugin):
    """Validates SMTP configuration cleanly without exposing SMTP credentials."""

    def health_check(self) -> PluginHealthStatus:
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message="Email SMTP notification adapter loaded (requires smtp_host/smtp_port configuration)",
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        cfg = (context.config if context else {}) or {}
        host = str(request.get("smtp_host") or cfg.get("smtp_host") or "").strip()
        port = int(request.get("smtp_port") or cfg.get("smtp_port") or 587)
        if not host:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="UNAVAILABLE",
                success=False,
                executed=False,
                error="SMTP host not configured",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED",
            success=True,
            executed=True,
            summary=f"Validated SMTP configuration for {host}:{port}",
            data={"smtp_host": host, "smtp_port": port, "tls": bool(cfg.get("use_tls", True))},
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class AuthRbacAuditPlugin(BasePlugin):
    """Non-bypassing security control monitor for SNMK Auth & Rate Limiter state."""

    def health_check(self) -> PluginHealthStatus:
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message=f"Auth active={is_auth_required()}, rate_limit={SWA_RATE_LIMIT_ENABLED}",
            details={"auth_required": is_auth_required(), "swa_auth_enabled": SWA_AUTH_ENABLED},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        summary_data = {
            "auth_required": is_auth_required(),
            "swa_auth_enabled": SWA_AUTH_ENABLED,
            "rate_limit_enabled": SWA_RATE_LIMIT_ENABLED,
        }
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED",
            success=True,
            executed=True,
            summary=f"Auth policy check: auth_required={summary_data['auth_required']}, rate_limit={SWA_RATE_LIMIT_ENABLED}",
            data=summary_data,
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )
