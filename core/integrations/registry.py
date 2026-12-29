"""
SWA AI — Central Integrations Registry & Orchestrator
Provides unified registration, encrypted persistence, secret redaction, and connection testing
for all third-party security, cloud, threat intel, and AI providers.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import uuid
from datetime import datetime, timezone
UTC = getattr(datetime, "UTC", timezone.utc)
from typing import Any

from core.credentials import credentials_vault, mask_secret
from core.database import db
from core.integrations.ai_providers import (
    AnthropicAdapter,
    GoogleGeminiAdapter,
    OllamaLocalAdapter,
    OpenAIAdapter,
    OpenRouterAdapter,
)
from core.integrations.base import BaseIntegrationAdapter, normalize_health_result
from core.integrations.cloud_providers import AWSAdapter, AzureCloudAdapter, GCPAdapter
from core.integrations.security_platforms import (
    CrowdStrikeAdapter,
    DefectDojoAdapter,
    ElasticSecurityAdapter,
    MicrosoftSentinelAdapter,
    SplunkAdapter,
    TenableAdapter,
    WazuhAdapter,
)
from core.integrations.hibp import HIBPAdapter
from core.integrations.service_status import CloudflareStatusAdapter, GitHubStatusAdapter
from core.integrations.threat_intel import (
    AbuseIPDBAdapter,
    AlienVaultOTXAdapter,
    CensysAdapter,
    CisaKevAdapter,
    FirstEpssAdapter,
    ShodanAdapter,
    URLhausAdapter,
    VirusTotalAdapter,
)
from core.integrations.security_tooling import (
    BettercapAdapter,
    IP2LocationAdapter,
    IPInfoDBAdapter,
    SecurityHeadersAdapter,
    SlackAdapter,
    SnykAdapter,
    ZapAdapter,
)
from core.error_sanitizer import safe_error

logger = logging.getLogger("swa.integrations")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _secret_input(value: str) -> bool:
    """Blank fields and visual placeholders are never replacement secrets."""
    return bool(value and value.strip() and "•••" not in value and "***" not in value)


# Audited low-impact checks only. Other adapters may submit paid requests.
READINESS_PROVIDERS = frozenset({"github_status", "cloudflare_status", "openai", "openrouter", "ollama"})


class IntegrationRegistry:
    """Singleton registry holding all active integration adapters and handling database persistence."""

    def __init__(self):
        self._adapters: dict[str, BaseIntegrationAdapter] = {}
        self._register_defaults()
        self._ensure_tables()

    def _register_defaults(self):
        adapters = [
            # AI
            OpenAIAdapter(),
            AnthropicAdapter(),
            GoogleGeminiAdapter(),
            OpenRouterAdapter(),
            OllamaLocalAdapter(),
            # Threat Intel
            VirusTotalAdapter(),
            HIBPAdapter(),
            GitHubStatusAdapter(),
            CloudflareStatusAdapter(),
            AbuseIPDBAdapter(),
            ShodanAdapter(),
            CensysAdapter(),
            AlienVaultOTXAdapter(),
            URLhausAdapter(),
            CisaKevAdapter(),
            FirstEpssAdapter(),
            # Security tooling & services
            IP2LocationAdapter(),
            IPInfoDBAdapter(),
            SlackAdapter(),
            BettercapAdapter(),
            SecurityHeadersAdapter(),
            SnykAdapter(),
            ZapAdapter(),
            # SIEM / EDR / Vuln Mgmt
            WazuhAdapter(),
            SplunkAdapter(),
            ElasticSecurityAdapter(),
            MicrosoftSentinelAdapter(),
            CrowdStrikeAdapter(),
            DefectDojoAdapter(),
            TenableAdapter(),
            # Cloud
            AWSAdapter(),
            AzureCloudAdapter(),
            GCPAdapter(),
        ]
        for a in adapters:
            self._adapters[a.provider_id] = a

    def _ensure_tables(self):
        """Creates integration tables additively in the SQLite database."""
        with db.get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS integrations (
                    id TEXT PRIMARY KEY,
                    provider_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    endpoint_url TEXT,
                    enabled INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'NOT_CONFIGURED',
                    last_tested_at TEXT,
                    last_error TEXT,
                    config_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS encrypted_credentials (
                    integration_id TEXT NOT NULL,
                    field_key TEXT NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    salt_b64 TEXT NOT NULL,
                    masked_value TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (integration_id, field_key)
                )
                """
            )
            conn.execute("""
                CREATE TABLE IF NOT EXISTS integration_verification (
                    profile_id TEXT PRIMARY KEY, last_success_at TEXT,
                    latency_ms INTEGER, last_rotation_at TEXT
                )
            """)
            conn.commit()

    def get_adapter(self, provider_id: str) -> BaseIntegrationAdapter | None:
        return self._adapters.get(provider_id.lower())

    def list_supported_providers(self) -> list[dict[str, Any]]:
        """Returns metadata for all available integrations with setup guides and required fields."""
        out = []
        for p_id, adapter in sorted(self._adapters.items(), key=lambda x: (x[1].category, x[1].display_name)):
            out.append({
                "provider_id": adapter.provider_id,
                "display_name": adapter.display_name,
                "category": adapter.category,
                "description": adapter.description,
                "documentation_url": adapter.documentation_url,
                "required_permissions": adapter.required_permissions,
                "setup_instructions": adapter.setup_instructions,
                "credential_fields": adapter.get_credential_fields(),
                "safe_readiness": adapter.provider_id in READINESS_PROVIDERS,
            })
        return out

    def list_configured_integrations(self) -> list[dict[str, Any]]:
        """Returns list of all configured integrations with masked secrets."""
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT i.*, v.last_success_at, v.last_rotation_at, v.latency_ms FROM integrations i LEFT JOIN integration_verification v ON v.profile_id=i.id ORDER BY i.category, i.display_name").fetchall()
            # Single grouped lookup instead of N+1 per-integration credential queries
            cred_rows = conn.execute(
                "SELECT integration_id, field_key, masked_value FROM encrypted_credentials"
            ).fetchall()
            cred_index: dict[str, dict[str, str]] = {}
            for c in cred_rows:
                cred_index.setdefault(c["integration_id"], {})[c["field_key"]] = c["masked_value"]
            results = []
            for r in rows:
                row_dict = dict(r)
                row_dict["masked_credentials"] = cred_index.get(row_dict["id"], {})
                try:
                    row_dict["config"] = json.loads(row_dict.get("config_json") or "{}")
                except Exception:
                    row_dict["config"] = {}
                results.append(row_dict)
            return results

    def get_integration(self, integration_id: str) -> dict[str, Any] | None:
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            r = conn.execute("SELECT i.*, v.last_success_at, v.last_rotation_at, v.latency_ms FROM integrations i LEFT JOIN integration_verification v ON v.profile_id=i.id WHERE i.id = ?", (integration_id,)).fetchone()
            if not r:
                return None
            row_dict = dict(r)
            cred_rows = conn.execute(
                "SELECT field_key, masked_value FROM encrypted_credentials WHERE integration_id = ?",
                (integration_id,)
            ).fetchall()
            row_dict["masked_credentials"] = {c["field_key"]: c["masked_value"] for c in cred_rows}
            try:
                row_dict["config"] = json.loads(row_dict.get("config_json") or "{}")
            except Exception:
                row_dict["config"] = {}
            return row_dict

    def save_integration(
        self,
        provider_id: str,
        display_name: str | None = None,
        credentials: dict[str, str] | None = None,
        endpoint_url: str | None = None,
        config: dict[str, Any] | None = None,
        integration_id: str | None = None,
        enabled: bool = True,
        actor: str = "operator"
    ) -> dict[str, Any]:
        """Saves or updates an integration with encrypted credentials at rest."""
        adapter = self.get_adapter(provider_id)
        if not adapter:
            raise ValueError(f"Unknown integration provider '{provider_id}'")

        display_name = (display_name or "").strip() or adapter.display_name
        credentials = credentials or {}
        iid = integration_id or f"int_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        if any(v and v.strip() and not _secret_input(v) for v in credentials.values()):
            raise ValueError("Masked credentials are not valid replacement values")
        config_obj = config or {}

        config_json = json.dumps(config_obj)

        with db.get_connection() as conn:
            # Defaults and encrypted field changes must commit together.
            existing_provider = conn.execute(
                "SELECT provider_id FROM integrations WHERE id=?", (iid,)
            ).fetchone()
            if existing_provider and existing_provider[0] != adapter.provider_id:
                raise ValueError("A profile cannot change providers")
            # If marked as default AI provider, reset others in the same category
            if config_obj.get("is_default") and adapter.category == "ai_provider":
                conn.row_factory = sqlite3.Row
                all_ai = conn.execute("SELECT id, config_json FROM integrations WHERE category = 'ai_provider'").fetchall()
                for ai_row in all_ai:
                    if ai_row["id"] != iid:
                        try:
                            c = json.loads(ai_row["config_json"] or "{}")
                            if c.get("is_default"):
                                c["is_default"] = False
                                conn.execute("UPDATE integrations SET config_json = ?, updated_at = ? WHERE id = ?", (json.dumps(c), now, ai_row["id"]))
                        except Exception:
                            logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)


            # Check if exists
            existing = conn.execute("SELECT id FROM integrations WHERE id = ?", (iid,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE integrations
                    SET display_name = ?, endpoint_url = ?, enabled = ?, config_json = ?, updated_at = ?,
                        status = 'CONFIGURED', last_tested_at = NULL, last_error = NULL
                    WHERE id = ?
                    """,
                    (display_name, endpoint_url, 1 if enabled else 0, config_json, now, iid)
                )
            else:
                conn.execute(
                    """
                    INSERT INTO integrations (
                        id, provider_id, category, display_name, endpoint_url,
                        enabled, status, config_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'CONFIGURED', ?, ?, ?)
                    """,
                    (iid, adapter.provider_id, adapter.category, display_name, endpoint_url, 1 if enabled else 0, config_json, now, now)
                )

            if existing:
                conn.execute("UPDATE integration_verification SET latency_ms=NULL WHERE profile_id=?", (iid,))
            # Store credentials encrypted
            for k, val in credentials.items():
                if not _secret_input(val):
                    continue  # preserve existing if empty during edit
                cipher_b64, salt_b64 = credentials_vault.encrypt(val)
                masked = mask_secret(val)
                conn.execute(
                    """
                    INSERT INTO encrypted_credentials (integration_id, field_key, ciphertext_b64, salt_b64, masked_value, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(integration_id, field_key) DO UPDATE SET
                        ciphertext_b64 = excluded.ciphertext_b64,
                        salt_b64 = excluded.salt_b64,
                        masked_value = excluded.masked_value,
                        updated_at = excluded.updated_at
                    """,
                    (iid, k, cipher_b64, salt_b64, masked, now)
                )
            conn.commit()

        try:
            from core.audit import AuditLog
            audit = AuditLog()
            audit.record("integration.save", iid, "SUCCESS", f"Configured {adapter.display_name} ({adapter.provider_id})", actor=actor)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

        return self.get_integration(iid)

    def rotate_credential(
        self,
        integration_id: str,
        new_credentials: dict[str, str],
        actor: str = "operator"
    ) -> dict[str, Any]:
        """Rotates secrets for an existing integration without destroying previous metadata."""
        integ = self.get_integration(integration_id)
        if not integ:
            raise ValueError(f"Integration {integration_id} not found")

        if not new_credentials or not all(_secret_input(value) for value in new_credentials.values()):
            raise ValueError("A new secret is required")
        now = _utc_now()
        with db.get_connection() as conn:
            changed = conn.execute(
                """UPDATE integrations SET updated_at=?, status='CONFIGURED',
                   last_tested_at=NULL, last_error=NULL WHERE id=? AND updated_at=?""",
                (now, integration_id, integ["updated_at"])
            )
            if changed.rowcount != 1:
                raise ValueError("Profile changed. Refresh and try again.")
            for k, val in new_credentials.items():
                if not _secret_input(val):
                    continue
                cipher_b64, salt_b64 = credentials_vault.encrypt(val)
                masked = mask_secret(val)
                conn.execute(
                    """
                    INSERT INTO encrypted_credentials (integration_id, field_key, ciphertext_b64, salt_b64, masked_value, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(integration_id, field_key) DO UPDATE SET
                        ciphertext_b64 = excluded.ciphertext_b64,
                        salt_b64 = excluded.salt_b64,
                        masked_value = excluded.masked_value,
                        updated_at = excluded.updated_at
                    """,
                    (integration_id, k, cipher_b64, salt_b64, masked, now)
                )
            conn.execute(
                """INSERT INTO integration_verification(profile_id,last_rotation_at)
                   VALUES (?,?) ON CONFLICT(profile_id) DO UPDATE SET
                   last_rotation_at=excluded.last_rotation_at, latency_ms=NULL""",
                (integration_id, now)
            )
            conn.commit()

        try:
            from core.audit import AuditLog
            audit = AuditLog()
            audit.record("integration.rotate", integration_id, "SUCCESS", f"Rotated credentials for {integ.get('display_name')}", actor=actor)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

        return self.get_integration(integration_id)

    def get_active_credential(self, provider_id: str) -> dict[str, str] | None:
        """Returns decrypted credentials for the active/enabled integration of provider_id.
        Never exposed over API responses. Strictly for internal authorized engine dispatch.
        """
        p_id = provider_id.lower().strip()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, config_json FROM integrations WHERE lower(provider_id) = ? AND enabled = 1",
                (p_id,)
            ).fetchall()
            if not rows:
                return None
            
            chosen_id = rows[0]["id"]
            # If multiple exist, pick the one marked is_default
            for r in rows:
                try:
                    c = json.loads(r["config_json"] or "{}")
                    if c.get("is_default"):
                        chosen_id = r["id"]
                        break
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            
            return self._get_decrypted_credentials(chosen_id)

    # Alias for backwards compatibility
    get_decrypted_credentials = get_active_credential

    def get_default_ai_provider(self) -> dict[str, Any] | None:
        """Finds the designated or first active AI provider with decrypted credentials and configuration."""
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM integrations WHERE category = 'ai_provider' AND enabled = 1 ORDER BY updated_at DESC"
            ).fetchall()
            if not rows:
                return None

            chosen = rows[0]
            for r in rows:
                try:
                    c = json.loads(r["config_json"] or "{}")
                    if c.get("is_default"):
                        chosen = r
                        break
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

            row_dict = dict(chosen)
            creds = self._get_decrypted_credentials(row_dict["id"])
            try:
                config_obj = json.loads(row_dict.get("config_json") or "{}")
            except Exception:
                config_obj = {}

            return {
                "id": row_dict["id"],
                "provider_id": row_dict["provider_id"],
                "display_name": row_dict["display_name"],
                "endpoint_url": row_dict.get("endpoint_url"),
                "credentials": creds,
                "config": config_obj,
                "model": config_obj.get("default_model") or config_obj.get("model")
            }

    def get_integrations_summary(self) -> dict[str, Any]:
        """Calculates real-time health and configuration metrics for all third-party integrations."""
        configured = self.list_configured_integrations()
        total_supported = len(self._adapters)
        total_configured = len(configured)
        connected = sum(1 for i in configured if i.get("status") == "CONNECTED" and i.get("enabled"))
        rate_limited = sum(1 for i in configured if i.get("status") == "RATE_LIMITED" and i.get("enabled"))
        auth_failures = sum(1 for i in configured if i.get("status") == "AUTHENTICATION_FAILED" and i.get("enabled"))
        unavailable = sum(1 for i in configured if i.get("status") in ("UNREACHABLE", "ERROR", "FAILED") and i.get("enabled"))
        disabled = sum(1 for i in configured if not i.get("enabled"))
        attention = auth_failures + rate_limited + unavailable
        unconfigured = max(0, total_supported - total_configured)

        # Count configured credential fields (one per field_key row in encrypted_credentials).
        # A provider with multiple credentials counts once toward total_configured but each
        # credential field is counted here so the supported-provider count is never inflated.
        configured_credentials = 0
        try:
            with db.get_connection() as conn:
                configured_credentials = conn.execute(
                    "SELECT COUNT(*) FROM encrypted_credentials"
                ).fetchone()[0]
        except Exception:
            configured_credentials = 0

        cat_counts: dict[str, int] = {}
        for i in configured:
            cat = i.get("category", "other")
            cat_counts[cat] = cat_counts.get(cat, 0) + 1

        return {
            "total_supported": total_supported,
            "total_configured": total_configured,
            "configured_credentials": configured_credentials,
            "connected": connected,
            "rate_limited": rate_limited,
            "auth_failures": auth_failures,
            "unavailable": unavailable,
            "attention_required": attention,
            "disabled": disabled,
            "unconfigured": unconfigured,
            "by_category": cat_counts
        }

    def delete_integration(self, integration_id: str) -> bool:
        with db.get_connection() as conn:
            conn.execute("DELETE FROM encrypted_credentials WHERE integration_id = ?", (integration_id,))
            conn.execute("DELETE FROM integration_verification WHERE profile_id = ?", (integration_id,))
            res = conn.execute("DELETE FROM integrations WHERE id = ?", (integration_id,))
            conn.commit()
            return res.rowcount > 0

    def toggle_integration(self, integration_id: str, enabled: bool) -> dict[str, Any] | None:
        now = _utc_now()
        with db.get_connection() as conn:
            conn.execute(
                "UPDATE integrations SET enabled = ?, updated_at = ?, status='CONFIGURED', last_tested_at=NULL, last_error=NULL WHERE id = ?",
                (1 if enabled else 0, now, integration_id)
            )
            conn.commit()
        return self.get_integration(integration_id)

    def _get_decrypted_credentials(self, integration_id: str) -> dict[str, str]:
        """Internal only: Decrypts secrets in memory for authorized network dispatch. Never log or leak."""
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT field_key, ciphertext_b64, salt_b64 FROM encrypted_credentials WHERE integration_id = ?",
                (integration_id,)
            ).fetchall()
            out = {}
            for r in rows:
                plaintext = credentials_vault.decrypt(r["ciphertext_b64"], r["salt_b64"])
                if plaintext:
                    out[r["field_key"]] = plaintext
            return out

    async def test_integration(self, integration_id: str) -> dict[str, Any]:
        """Performs a live connection test using decrypted credentials and updates status in SQLite."""
        integ = self.get_integration(integration_id)
        if not integ:
            return {"success": False, "status": "NOT_FOUND", "message": f"Integration {integration_id} not found."}

        if not integ["enabled"]:
            return {"success": False, "status": "DISABLED", "message": "Profile disabled"}
        adapter = self.get_adapter(integ["provider_id"])
        if not adapter:
            return {"success": False, "status": "ERROR", "message": f"No adapter for provider {integ['provider_id']}"}

        creds = self._get_decrypted_credentials(integration_id)
        latest = self.get_integration(integration_id)
        if not latest or latest["updated_at"] != integ["updated_at"] or not latest["enabled"]:
            return {"success": False, "status": "STALE", "message": "Profile changed"}
        endpoint = integ.get("endpoint_url")

        if integ["provider_id"] == "ollama":
            configured_model = (integ.get("config") or {}).get("default_model")
            raw_res = await adapter.test_connection(creds, endpoint_url=endpoint, configured_model=configured_model)
        else:
            raw_res = await adapter.test_connection(creds, endpoint_url=endpoint)
        res = normalize_health_result(raw_res)
        now = _utc_now()
        new_status = res.get("status", "CONNECTED" if res.get("success") else "FAILED")
        # Do not persist arbitrary provider payloads or authentication errors.
        last_error = "" if res["success"] else new_status

        with db.get_connection() as conn:
            changed = conn.execute(
                """UPDATE integrations SET status=?, last_tested_at=?, last_error=?, updated_at=?
                   WHERE id=? AND enabled=1 AND updated_at=?""",
                (new_status, now, last_error, now, integration_id, integ["updated_at"])
            )
            if changed.rowcount != 1:
                return {"success": False, "status": "STALE", "message": "Profile changed"}
            conn.execute(
                """INSERT INTO integration_verification(profile_id,last_success_at,latency_ms)
                   VALUES (?,?,?) ON CONFLICT(profile_id) DO UPDATE SET
                   last_success_at=COALESCE(excluded.last_success_at,last_success_at),
                   latency_ms=excluded.latency_ms""",
                (integration_id, now if res["success"] else None, res["latency_ms"])
            )
            conn.commit()

        res["integration_id"] = integration_id
        res["checked_at"] = now
        return res



    async def test_all_integrations(self, max_concurrency: int = 5) -> dict[str, Any]:
        """Runs live connection tests on all configured integrations with bounded concurrency."""
        configured = self.list_configured_integrations()
        if not configured:
            return {"total": 0, "passed": 0, "failed": 0, "skipped": 0, "results": []}

        sem = asyncio.Semaphore(max(1, min(5, max_concurrency)))

        async def _test_one(item: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                integ_id = item.get("id")
                if not item.get("enabled") or item.get("provider_id") not in READINESS_PROVIDERS:
                    return {
                        "integration_id": integ_id, "provider_id": item.get("provider_id"),
                        "display_name": item.get("display_name"), "category": item.get("category"),
                        "success": False, "status": "SKIPPED", "latency_ms": None,
                        "message": "Disabled or no approved readiness probe", "tested_at": None
                    }
                try:
                    res = await asyncio.wait_for(self.test_integration(integ_id), timeout=15)
                    return {
                        "integration_id": integ_id,
                        "provider_id": item.get("provider_id"),
                        "display_name": item.get("display_name"),
                        "category": item.get("category"),
                        "success": bool(res.get("success")),
                        "status": res.get("status", "FAILED"),
                        "latency_ms": res.get("latency_ms"),
                        "message": res.get("message", ""),
                        "tested_at": res.get("checked_at") or _utc_now()
                    }
                except Exception as exc:
                    return {
                        "integration_id": integ_id,
                        "provider_id": item.get("provider_id"),
                        "display_name": item.get("display_name"),
                        "category": item.get("category"),
                        "success": False,
                        "status": "ERROR",
                        "latency_ms": None,
                        "message": safe_error("Integration check failed.", exc),
                        "tested_at": _utc_now()
                    }

        tasks = [_test_one(item) for item in configured]
        results = await asyncio.gather(*tasks)

        passed = sum(1 for r in results if r.get("success"))
        skipped = sum(1 for r in results if r["status"] == "SKIPPED")
        failed = len(results) - passed - skipped

        return {
            "total": len(results),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "results": results
        }


integration_registry = IntegrationRegistry()
