"""
SNMK - Notification rules
=========================

Configurable event rules on top of the existing Slack notifier and the Slack
integration adapter.

Guarantees:

* only a fixed set of event types can be configured;
* every outgoing message is redacted: credentials, cookies, evidence bodies
  and image GPS coordinates are dropped before dispatch;
* dispatch reports honestly when Slack is not configured -- it never pretends
  a notification was sent;
* every dispatch attempt is recorded.
"""

from __future__ import annotations

import datetime
import json
import logging
import os
import re
import sqlite3
import uuid
from typing import Any

from core.app_security import redact_sensitive_evidence
from core.database import db

__all__ = ["NotificationRulesEngine", "NotificationRuleError", "notification_rules", "SUPPORTED_EVENTS"]

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SUPPORTED_EVENTS: dict[str, dict[str, str]] = {
    "critical_finding": {"label": "Critical finding discovered", "default_severity": "CRITICAL"},
    "high_finding": {"label": "High-risk finding", "default_severity": "HIGH"},
    "snort_alert": {"label": "Snort intrusion alert", "default_severity": "HIGH"},
    "scan_completed": {"label": "Scan completed", "default_severity": "INFO"},
    "scan_failed": {"label": "Scan failed", "default_severity": "HIGH"},
    "forensic_completed": {"label": "Forensic processing completed", "default_severity": "INFO"},
    "tool_unavailable": {"label": "Tool unavailable", "default_severity": "MEDIUM"},
    "worker_offline": {"label": "Edge worker offline", "default_severity": "HIGH"},
    "integration_auth_failure": {"label": "Integration authentication failure", "default_severity": "HIGH"},
    "remediation_overdue": {"label": "Remediation overdue", "default_severity": "MEDIUM"},
    "report_generated": {"label": "Report generated", "default_severity": "INFO"},
}

_DROP_KEYS = re.compile(
    r"^(password|passwd|secret|token|api[_-]?key|authorization|cookie|set-cookie|webhook|"
    r"evidence|request|response|body|gps|latitude|longitude|coords|coordinates)$",
    re.IGNORECASE,
)


class NotificationRuleError(ValueError):
    """Raised for an invalid notification rule or event."""


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _redact_context(value: Any, depth: int = 0) -> Any:
    """Recursively drops sensitive keys and redacts string values."""
    if depth > 6:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {k: _redact_context(v, depth + 1) for k, v in value.items() if not _DROP_KEYS.match(str(k))}
    if isinstance(value, (list, tuple)):
        return [_redact_context(item, depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return redact_sensitive_evidence(value[:1000]) or ""
    return value


class NotificationRulesEngine:
    def __init__(self) -> None:
        self._tables_ready = False

    def _ensure_tables(self) -> None:
        if self._tables_ready:
            return
        with db.get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    min_severity TEXT NOT NULL DEFAULT 'INFO',
                    channel TEXT NOT NULL DEFAULT 'slack',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_log (
                    id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    rule_id TEXT,
                    channel TEXT NOT NULL,
                    status TEXT NOT NULL,
                    message TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        self._tables_ready = True

    # ------------------------------------------------------------------
    # Rule CRUD
    # ------------------------------------------------------------------
    def create_rule(self, *, name: str, event_type: str, min_severity: str = "INFO", channel: str = "slack", enabled: bool = True) -> dict[str, Any]:
        self._ensure_tables()
        if event_type not in SUPPORTED_EVENTS:
            raise NotificationRuleError(f"Unsupported event type '{event_type}'.")
        if min_severity.upper() not in SEVERITY_ORDER:
            raise NotificationRuleError("min_severity must be INFO, LOW, MEDIUM, HIGH or CRITICAL.")
        if channel != "slack":
            raise NotificationRuleError("Only the Slack channel is supported.")
        clean_name = (name or "").strip()[:80]
        if not clean_name:
            raise NotificationRuleError("A rule name is required.")
        rule_id = f"nrule_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with db.get_connection() as conn:
            conn.execute(
                "INSERT INTO notification_rules (id, name, event_type, min_severity, channel, enabled, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (rule_id, clean_name, event_type, min_severity.upper(), channel, 1 if enabled else 0, now, now),
            )
            conn.commit()
        return self.get_rule(rule_id) or {}

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        self._ensure_tables()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM notification_rules WHERE id = ?", (rule_id,)).fetchone()
        return dict(row) if row else None

    def list_rules(self) -> list[dict[str, Any]]:
        self._ensure_tables()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM notification_rules ORDER BY created_at DESC").fetchall()
        return [dict(row) for row in rows]

    def update_rule(self, rule_id: str, *, enabled: bool | None = None, min_severity: str | None = None) -> dict[str, Any] | None:
        self._ensure_tables()
        if min_severity is not None and min_severity.upper() not in SEVERITY_ORDER:
            raise NotificationRuleError("min_severity must be INFO, LOW, MEDIUM, HIGH or CRITICAL.")
        sets, params = [], []
        if enabled is not None:
            sets.append("enabled")
            params.append(1 if enabled else 0)
        if min_severity is not None:
            sets.append("min_severity")
            params.append(min_severity.upper())
        if not sets:
            return self.get_rule(rule_id)
        now = _utc_now()
        with db.get_connection() as conn:
            if sets == ["enabled"]:
                conn.execute("UPDATE notification_rules SET enabled = ?, updated_at = ? WHERE id = ?", (params[0], now, rule_id))
            elif sets == ["min_severity"]:
                conn.execute("UPDATE notification_rules SET min_severity = ?, updated_at = ? WHERE id = ?", (params[0], now, rule_id))
            else:
                conn.execute(
                    "UPDATE notification_rules SET enabled = ?, min_severity = ?, updated_at = ? WHERE id = ?",
                    (params[0], params[1], now, rule_id),
                )
            conn.commit()
        return self.get_rule(rule_id)

    def delete_rule(self, rule_id: str) -> bool:
        self._ensure_tables()
        with db.get_connection() as conn:
            result = conn.execute("DELETE FROM notification_rules WHERE id = ?", (rule_id,))
            conn.commit()
        return bool(result.rowcount)

    # ------------------------------------------------------------------
    # Matching & dispatch
    # ------------------------------------------------------------------
    def matching_rules(self, event_type: str, severity: str) -> list[dict[str, Any]]:
        if event_type not in SUPPORTED_EVENTS:
            raise NotificationRuleError(f"Unsupported event type '{event_type}'.")
        rank = SEVERITY_ORDER.get((severity or "INFO").upper(), 0)
        matches = []
        for rule in self.list_rules():
            if not rule["enabled"] or rule["event_type"] != event_type:
                continue
            if rank >= SEVERITY_ORDER.get(rule["min_severity"], 0):
                matches.append(rule)
        return matches

    @staticmethod
    def slack_credentials() -> dict[str, str] | None:
        webhook = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
        bot = os.environ.get("SLACK_BOT_TOKEN", "").strip()
        if webhook or bot:
            return {"webhook_url": webhook, "bot_token": bot}
        try:
            from core.integrations.registry import integration_registry

            creds = integration_registry.get_active_credential("slack")
            if creds and (creds.get("webhook_url") or creds.get("bot_token")):
                return creds
        except Exception as exc:  # noqa: BLE001 - the integration registry is optional
            logging.getLogger(__name__).debug("Slack integration lookup failed: %s", exc)
            creds = {}
        return None

    async def dispatch(
        self,
        *,
        event_type: str,
        severity: str,
        title: str,
        summary: str = "",
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Sends a redacted notification to every matching Slack rule."""
        rules = self.matching_rules(event_type, severity)
        safe_title = redact_sensitive_evidence(title[:200]) or ""
        safe_summary = redact_sensitive_evidence(summary[:500]) or ""
        safe_context = _redact_context(context or {})
        payload_text = safe_summary
        if safe_context:
            payload_text = f"{safe_summary}\n```{json.dumps(safe_context, default=str)[:1200]}```".strip()

        if not rules:
            return {"dispatched": 0, "configured": bool(self.slack_credentials()), "reason": "No matching enabled rule."}

        credentials = self.slack_credentials()
        if not credentials:
            self._log(event_type, severity, rules[0]["id"], "slack", "NOT_CONFIGURED", "Slack credentials are not configured.")
            return {"dispatched": 0, "configured": False, "reason": "Slack is not configured (webhook or bot token)."}

        sent = 0
        failures: list[str] = []
        for rule in rules:
            status, message = await self._send(credentials, safe_title, severity, safe_summary, payload_text)
            self._log(event_type, severity, rule["id"], "slack", status, message)
            if status == "SENT":
                sent += 1
            else:
                failures.append(message)
        return {"dispatched": sent, "configured": True, "failed": len(failures), "errors": failures[:5]}

    @staticmethod
    async def _send(credentials: dict[str, str], title: str, severity: str, summary: str, payload_text: str) -> tuple[str, str]:
        if credentials.get("bot_token"):
            from core.integrations.security_tooling import SlackAdapter

            ok = await SlackAdapter().send(
                credentials,
                text=f"[{severity}] {title}",
                blocks=[{"type": "section", "text": {"type": "mrkdwn", "text": f"*[{severity}] {title}*\n{payload_text[:2500]}"}}],
            )
            return ("SENT", "Sent via Slack bot token.") if ok else ("FAILED", "Slack bot API rejected the message.")
        from core.notifier import NotificationDispatcher

        ok = await NotificationDispatcher.send_slack_alert(
            credentials.get("webhook_url", ""), title, severity, "SNMK", summary or payload_text
        )
        return ("SENT", "Sent via Slack webhook.") if ok else ("FAILED", "Slack webhook rejected the message.")

    def _log(self, event_type: str, severity: str, rule_id: str | None, channel: str, status: str, message: str) -> None:
        try:
            with db.get_connection() as conn:
                conn.execute(
                    "INSERT INTO notification_log (id, event_type, severity, rule_id, channel, status, message, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (f"nlog_{uuid.uuid4().hex[:10]}", event_type, severity, rule_id, channel, status, message[:500], _utc_now()),
                )
                conn.commit()
        except Exception as exc:  # noqa: BLE001 - logging is best-effort
            logging.getLogger(__name__).debug("Could not persist the notification log entry: %s", exc)

    def recent_log(self, limit: int = 50) -> list[dict[str, Any]]:
        self._ensure_tables()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM notification_log ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
        return [dict(row) for row in rows]


notification_rules = NotificationRulesEngine()
