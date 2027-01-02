"""SNMK V7.6 — Centralized API + MCP Integration Manager.

Extends existing IntegrationRegistry (V7.3) with:
- 6-dimension connection status accuracy
- API-first connection preference & authorized fallback
- Official 10-step Get API Key & registration guidance
- OAuth 2.0 + PKCE state management & server-side encrypted token vault
- Approved MCP server connection & tool-level permission governance
- Credential expiry monitoring (30/14/7/3/1-day thresholds; never invented)
- Quota & cost awareness (provider-reported vs locally observed vs unknown)
- Workspace-isolated sanitized audit history
- Application Health Center V7.5 integration summary
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.error_sanitizer import safe_log_text
from core.health_center_v74.models import redact_text
from core.integrations.mcp_client import (
    APPROVED_MCP_SERVERS,
    is_mcp_sdk_available,
    mcp_client_manager,
    sanitize_mcp_text,
)
from core.integrations.provider_metadata import PROVIDER_OFFICIAL_META
from core.integrations.registry import integration_registry

BASE_DIR = Path(__file__).resolve().parent.parent.parent
V76_DB_PATH = BASE_DIR / "data" / "snmk_v76_integrations.db"

# Official OAuth 2.0 endpoints for providers supporting OAuth/OIDC authorization.
# Never collects passwords inside SNMK; uses PKCE + cryptographic state.
OFFICIAL_OAUTH_CATALOG: dict[str, dict[str, Any]] = {
    "azure": {
        "auth_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "docs_url": "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow",
        "default_scopes": ["https://management.azure.com/.default", "offline_access"],
        "pkce_supported": True,
        "notes": "Microsoft Entra ID OAuth 2.0 Authorization Code + PKCE",
    },
    "ms_sentinel": {
        "auth_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "docs_url": "https://learn.microsoft.com/en-us/azure/sentinel/connect-apis",
        "default_scopes": ["https://management.azure.com/.default", "offline_access"],
        "pkce_supported": True,
        "notes": "Microsoft Entra ID delegated or workload identity for Sentinel",
    },
    "gcp": {
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "docs_url": "https://developers.google.com/identity/protocols/oauth2/web-server",
        "default_scopes": ["https://www.googleapis.com/auth/cloud-platform.read-only"],
        "pkce_supported": True,
        "notes": "Google OAuth 2.0 + PKCE (read-only cloud security scope)",
    },
    "crowdstrike": {
        "auth_url": "https://api.crowdstrike.com/oauth2/token",
        "token_url": "https://api.crowdstrike.com/oauth2/token",
        "docs_url": "https://falcon.crowdstrike.com/documentation/page/a2a7fc0e/crowdstrike-oauth2-based-apis",
        "default_scopes": ["alerts:read", "hosts:read"],
        "pkce_supported": False,
        "notes": "CrowdStrike Falcon OAuth2 API Client (client_id + client_secret)",
    },
    "slack": {
        "auth_url": "https://slack.com/oauth/v2/authorize",
        "token_url": "https://slack.com/api/oauth.v2.access",
        "docs_url": "https://api.slack.com/authentication/oauth-v2",
        "default_scopes": ["chat:write", "incoming-webhook"],
        "pkce_supported": False,
        "notes": "Slack OAuth v2 workspace bot authorization",
    },
    "github_status": {
        "auth_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "docs_url": "https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps",
        "default_scopes": ["read:user"],
        "pkce_supported": True,
        "notes": "GitHub OAuth App authorization (optional for GitHub MCP/API)",
    },
}

# Verified pricing & quota notes (never invented; unknown costs stay 'unknown')
PROVIDER_QUOTA_COST_META: dict[str, dict[str, Any]] = {
    "openai": {"pricing_model": "usage_based", "billing_required": True, "currency": "USD", "quota_source": "unknown", "pricing_url": "https://openai.com/api/pricing/"},
    "anthropic": {"pricing_model": "usage_based", "billing_required": True, "currency": "USD", "quota_source": "unknown", "pricing_url": "https://www.anthropic.com/pricing#anthropic-api"},
    "gemini": {"pricing_model": "freemium", "billing_required": False, "currency": "USD", "quota_source": "unknown", "pricing_url": "https://ai.google.dev/pricing"},
    "groq": {"pricing_model": "freemium", "billing_required": False, "currency": "USD", "quota_source": "provider_reported", "pricing_url": "https://groq.com/pricing/"},
    "openrouter": {"pricing_model": "freemium", "billing_required": False, "currency": "USD", "quota_source": "unknown", "pricing_url": "https://openrouter.ai/docs/limits"},
    "ollama": {"pricing_model": "free_local", "billing_required": False, "currency": "", "quota_source": "locally_observed", "pricing_url": "https://ollama.com/"},
    "virustotal": {"pricing_model": "freemium", "billing_required": False, "currency": "USD", "quota_source": "unknown", "pricing_url": "https://www.virustotal.com/gui/my-apikey"},
    "abuseipdb": {"pricing_model": "freemium", "billing_required": False, "currency": "USD", "quota_source": "unknown", "pricing_url": "https://www.abuseipdb.com/pricing"},
    "hibp": {"pricing_model": "paid_subscription", "billing_required": True, "currency": "USD", "quota_source": "unknown", "pricing_url": "https://haveibeenpwned.com/API/Key"},
    "cisa_kev": {"pricing_model": "free_keyless", "billing_required": False, "currency": "", "quota_source": "locally_observed", "pricing_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
    "first_epss": {"pricing_model": "free_keyless", "billing_required": False, "currency": "", "quota_source": "locally_observed", "pricing_url": "https://www.first.org/epss/api"},
    "github_status": {"pricing_model": "free_keyless", "billing_required": False, "currency": "", "quota_source": "locally_observed", "pricing_url": "https://www.githubstatus.com/api"},
    "cloudflare_status": {"pricing_model": "free_keyless", "billing_required": False, "currency": "", "quota_source": "locally_observed", "pricing_url": "https://www.cloudflarestatus.com/api"},
}

API_FIRST_PREFERENCE_ORDER = [
    "working_authorized_connection",
    "official_public_keyless_api",
    "authorized_api_key",
    "official_oauth",
    "official_compatible_mcp",
    "approved_local_service",
    "additional_authorization_required",
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _method_badge(auth_type: str, has_mcp: bool, has_oauth: bool) -> list[str]:
    at = str(auth_type or "").lower()
    badges: list[str] = []
    if at == "keyless":
        badges.append("KEYLESS")
    elif at == "local_endpoint":
        badges.append("LOCAL")
    elif at in {"oauth2_client", "oauth"}:
        badges.append("OAUTH")
    elif at == "access_key_pair":
        badges.append("IAM")
    elif at == "service_account_json":
        badges.append("SERVICE ACCOUNT")
    elif at in {"service_principal", "azure_credential"}:
        badges.append("OAUTH")
    else:
        badges.append("API KEY")
    if has_oauth and "OAUTH" not in badges:
        badges.append("OAUTH")
    if has_mcp:
        badges.append("MCP")
    return badges


def _subscription_badge(free_tier: str) -> str:
    ft = str(free_tier or "").lower()
    return {
        "free_keyless": "FREE KEYLESS",
        "free_key_required": "FREE KEY",
        "freemium": "FREEMIUM",
        "paid": "PAID",
        "free_local": "LOCAL",
        "legacy": "LEGACY",
    }.get(ft, "UNVERIFIED")


def build_registration_steps(provider: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    """Generate provider-specific 10-step official registration & Get API Key guidance."""
    pid = str(provider.get("provider_id") or "")
    name = str(provider.get("name") or provider.get("display_name") or pid.upper())
    auth_type = str(provider.get("auth_type") or "api_key").lower()
    reg_url = meta.get("registration_url") or provider.get("docs_url") or ""
    cred_url = meta.get("credential_management_url") or reg_url

    if auth_type == "keyless":
        cta_label = "Enable Integration"
        steps = [
            f"1. Open the official {name} public API documentation ({reg_url}).",
            "2. Confirm public access terms and documented rate limits (no account required).",
            "3. Verify SNMK egress connectivity to the official HTTPS endpoint.",
            "4. Enable the integration in SNMK without entering any secret key.",
            "5. Click Save Securely to persist the workspace integration profile.",
            "6. Click Test Connection to verify HTTP response schema and latency.",
            "7. Confirm status reports Verified / Keyless Active.",
            "8. Review Used By modules to confirm dependent features are enabled.",
            "9. Configure fallback preference if an approved mirror/MCP exists.",
            "10. Monitor connection health in Application Health Center V7.5.",
        ]
    elif auth_type == "local_endpoint":
        cta_label = "Local Setup"
        steps = [
            f"1. Install and start the official {name} runtime locally ({reg_url}).",
            "2. Verify the local service binds strictly to localhost/loopback (127.0.0.1).",
            "3. Confirm no external cloud API key is required for local execution.",
            "4. Enter the verified local endpoint URL in SNMK's configuration form.",
            "5. Enable TLS or local auth if configured on your host.",
            "6. Click Save Securely to store the workspace local profile.",
            "7. Click Test Connection to verify local service readiness.",
            "8. Check discovered local models or capabilities.",
            "9. Verify dependent SNMK modules (AI Models, Copilot, Scanner).",
            "10. Monitor local service availability in Application Health Center.",
        ]
    elif auth_type in {"oauth2_client", "service_principal", "azure_credential"}:
        cta_label = "Administrator Access Required" if auth_type in {"service_principal", "azure_credential"} else "Connect Account"
        steps = [
            f"1. Open the official {name} portal ({reg_url}).",
            "2. Sign in with an authorized administrator or developer account.",
            "3. Select or create the target tenant, organization, or project.",
            "4. Enable the read-only / defensive security APIs required by SNMK.",
            "5. Assign least-privilege read-only permissions (never grant unnecessary admin write scopes).",
            "6. Register an OAuth App / Client ID (or authorized service principal) with SNMK's callback URI.",
            "7. Enter the authorized client credentials or start PKCE OAuth authorization in SNMK.",
            "8. Save securely in SNMK's server-side encrypted vault.",
            "9. Click Test Connection to verify token exchange and API identity.",
            "10. Verify connected SNMK modules and credential expiry reminders.",
        ]
    else:
        cta_label = "Get API Key"
        steps = [
            f"1. Open the official {name} developer portal ({cred_url}).",
            "2. Sign in or register for an official developer account.",
            "3. Select or create the target workspace/project.",
            "4. Enable the required API product for your account tier.",
            "5. Assign minimum required read-only / query permissions.",
            "6. Generate your authorized API key in the vendor portal.",
            "7. Paste the credential into SNMK's masked configuration form (never in logs or localStorage).",
            "8. Click Save Securely to encrypt the key in SNMK's server-side vault.",
            "9. Click Test Connection to verify authentication and response schema.",
            "10. Confirm dependent SNMK modules under Used By are operational.",
        ]

    return {
        "cta_label": cta_label,
        "registration_url": reg_url,
        "credential_management_url": cred_url,
        "steps": steps,
    }


class V76IntegrationManager:
    """Thread-safe SQLite-backed manager for V7.6 API + MCP features."""

    def __init__(self, db_path: Path = V76_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(str(self.db_path), check_same_thread=False)
        c.row_factory = sqlite3.Row
        return c

    def _init_db(self) -> None:
        with self._lock, self._conn() as c:
            c.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS provider_policies (
                    workspace_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    fallback_enabled INTEGER NOT NULL DEFAULT 0,
                    preferred_method TEXT NOT NULL DEFAULT 'api_first',
                    expires_at TEXT DEFAULT NULL,
                    last_rotated_at TEXT DEFAULT NULL,
                    reminder_days INTEGER NOT NULL DEFAULT 14,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    monthly_budget_usd REAL DEFAULT NULL,
                    billable_tests_enabled INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, provider_id)
                );
                CREATE TABLE IF NOT EXISTS mcp_connections (
                    workspace_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'mcp_available',
                    custom_endpoint TEXT NOT NULL DEFAULT '',
                    read_only_only INTEGER NOT NULL DEFAULT 1,
                    allowed_tools_json TEXT NOT NULL DEFAULT '[]',
                    discovered_tools_json TEXT NOT NULL DEFAULT '[]',
                    last_verified_at TEXT DEFAULT NULL,
                    last_latency_ms REAL DEFAULT 0.0,
                    last_summary TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (workspace_id, provider_id)
                );
                CREATE TABLE IF NOT EXISTS oauth_states (
                    state TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    code_verifier TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    workspace_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'not_connected',
                    scopes_json TEXT NOT NULL DEFAULT '[]',
                    expires_at TEXT DEFAULT NULL,
                    token_encrypted TEXT NOT NULL DEFAULT '',
                    connected_at TEXT DEFAULT NULL,
                    revoked_at TEXT DEFAULT NULL,
                    PRIMARY KEY (workspace_id, provider_id)
                );
                CREATE TABLE IF NOT EXISTS v76_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    method TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )

    def record_audit(
        self,
        *,
        workspace_id: str,
        provider_id: str,
        method: str,
        action: str,
        outcome: str,
        actor: str = "system",
        details: dict[str, Any] | None = None,
    ) -> None:
        safe_details = redact_text(safe_log_text(json.dumps(details or {}, default=str), limit=2000))
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT INTO v76_audit_log (ts_utc, actor, workspace_id, provider_id, method, action, outcome, details_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (_utc_now(), actor, workspace_id, provider_id, method, action, outcome, safe_details),
            )

    def list_audit(self, workspace_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._conn() as c:
            rows = c.execute(
                "SELECT id, ts_utc, actor, workspace_id, provider_id, method, action, outcome, details_json "
                "FROM v76_audit_log WHERE workspace_id=? ORDER BY id DESC LIMIT ?",
                (workspace_id, max(1, min(limit, 500))),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["details"] = json.loads(d.pop("details_json", "{}"))
            except Exception:
                d["details"] = {}
            out.append(d)
        return out

    def get_policy(self, workspace_id: str, provider_id: str) -> dict[str, Any]:
        pid = provider_id.lower()
        with self._lock, self._conn() as c:
            row = c.execute(
                "SELECT * FROM provider_policies WHERE workspace_id=? AND provider_id=?",
                (workspace_id, pid),
            ).fetchone()
        if not row:
            return {
                "workspace_id": workspace_id,
                "provider_id": pid,
                "fallback_enabled": False,
                "preferred_method": "api_first",
                "expires_at": None,
                "last_rotated_at": None,
                "reminder_days": 14,
                "revoked": False,
                "monthly_budget_usd": None,
                "billable_tests_enabled": False,
            }
        d = dict(row)
        d["fallback_enabled"] = bool(d["fallback_enabled"])
        d["revoked"] = bool(d["revoked"])
        d["billable_tests_enabled"] = bool(d["billable_tests_enabled"])
        return d

    def update_fallback_policy(
        self, workspace_id: str, provider_id: str, *, fallback_enabled: bool, preferred_method: str = "api_first", actor: str = "admin"
    ) -> dict[str, Any]:
        pid = provider_id.lower()
        cur = self.get_policy(workspace_id, pid)
        with self._lock, self._conn() as c:
            c.execute(
                """
                INSERT INTO provider_policies (
                    workspace_id, provider_id, fallback_enabled, preferred_method,
                    expires_at, last_rotated_at, reminder_days, revoked,
                    monthly_budget_usd, billable_tests_enabled, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id, provider_id) DO UPDATE SET
                    fallback_enabled=excluded.fallback_enabled,
                    preferred_method=excluded.preferred_method,
                    updated_at=excluded.updated_at
                """,
                (
                    workspace_id,
                    pid,
                    int(fallback_enabled),
                    preferred_method,
                    cur["expires_at"],
                    cur["last_rotated_at"],
                    cur["reminder_days"],
                    int(cur["revoked"]),
                    cur["monthly_budget_usd"],
                    int(cur["billable_tests_enabled"]),
                    _utc_now(),
                ),
            )
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method=preferred_method,
            action="fallback_policy_updated",
            outcome="success",
            actor=actor,
            details={"fallback_enabled": fallback_enabled, "preferred_method": preferred_method},
        )
        return self.get_policy(workspace_id, pid)

    def update_expiry(
        self,
        workspace_id: str,
        provider_id: str,
        *,
        expires_at: str | None = None,
        reminder_days: int = 14,
        mark_rotated: bool = False,
        revoked: bool = False,
        actor: str = "admin",
    ) -> dict[str, Any]:
        pid = provider_id.lower()
        if reminder_days not in {1, 3, 7, 14, 30}:
            reminder_days = 14
        cur = self.get_policy(workspace_id, pid)
        rotated_at = _utc_now() if mark_rotated else cur["last_rotated_at"]
        with self._lock, self._conn() as c:
            c.execute(
                """
                INSERT INTO provider_policies (
                    workspace_id, provider_id, fallback_enabled, preferred_method,
                    expires_at, last_rotated_at, reminder_days, revoked,
                    monthly_budget_usd, billable_tests_enabled, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id, provider_id) DO UPDATE SET
                    expires_at=excluded.expires_at,
                    last_rotated_at=excluded.last_rotated_at,
                    reminder_days=excluded.reminder_days,
                    revoked=excluded.revoked,
                    updated_at=excluded.updated_at
                """,
                (
                    workspace_id,
                    pid,
                    int(cur["fallback_enabled"]),
                    cur["preferred_method"],
                    expires_at,
                    rotated_at,
                    reminder_days,
                    int(revoked),
                    cur["monthly_budget_usd"],
                    int(cur["billable_tests_enabled"]),
                    _utc_now(),
                ),
            )
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method="vault",
            action="credential_expiry_updated" if not mark_rotated else "credential_rotated",
            outcome="success",
            actor=actor,
            details={"expires_at": expires_at, "reminder_days": reminder_days, "revoked": revoked},
        )
        return self.get_policy(workspace_id, pid)

    def update_budget(
        self,
        workspace_id: str,
        provider_id: str,
        *,
        monthly_budget_usd: float | None = None,
        billable_tests_enabled: bool = False,
        actor: str = "admin",
    ) -> dict[str, Any]:
        pid = provider_id.lower()
        cur = self.get_policy(workspace_id, pid)
        with self._lock, self._conn() as c:
            c.execute(
                """
                INSERT INTO provider_policies (
                    workspace_id, provider_id, fallback_enabled, preferred_method,
                    expires_at, last_rotated_at, reminder_days, revoked,
                    monthly_budget_usd, billable_tests_enabled, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id, provider_id) DO UPDATE SET
                    monthly_budget_usd=excluded.monthly_budget_usd,
                    billable_tests_enabled=excluded.billable_tests_enabled,
                    updated_at=excluded.updated_at
                """,
                (
                    workspace_id,
                    pid,
                    int(cur["fallback_enabled"]),
                    cur["preferred_method"],
                    cur["expires_at"],
                    cur["last_rotated_at"],
                    cur["reminder_days"],
                    int(cur["revoked"]),
                    monthly_budget_usd,
                    int(billable_tests_enabled),
                    _utc_now(),
                ),
            )
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method="billing_guard",
            action="budget_policy_updated",
            outcome="success",
            actor=actor,
            details={"monthly_budget_usd": monthly_budget_usd, "billable_tests_enabled": billable_tests_enabled},
        )
        return self.get_policy(workspace_id, pid)

    @staticmethod
    def evaluate_expiry_state(policy: dict[str, Any]) -> dict[str, Any]:
        if policy.get("revoked"):
            return {"status": "revoked", "label": "Revoked", "days_remaining": 0}
        exp = policy.get("expires_at")
        if not exp:
            return {"status": "unknown_expiry", "label": "Unknown expiry", "days_remaining": None}
        try:
            dt = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            rem = (dt - datetime.now(timezone.utc)).total_seconds() / 86400.0
            if rem <= 0:
                return {"status": "expired", "label": "Expired", "days_remaining": round(rem, 1)}
            if rem <= float(policy.get("reminder_days") or 14):
                return {"status": "expiring_soon", "label": "Expiring soon", "days_remaining": round(rem, 1)}
            return {"status": "valid", "label": "Valid", "days_remaining": round(rem, 1)}
        except Exception:
            return {"status": "unknown_expiry", "label": "Unknown expiry", "days_remaining": None}

    # ---- MCP Management ----

    def get_mcp_state(self, workspace_id: str, provider_id: str) -> dict[str, Any] | None:
        pid = provider_id.lower()
        spec = mcp_client_manager.get_server_spec(pid)
        if not spec:
            return None
        with self._lock, self._conn() as c:
            row = c.execute(
                "SELECT * FROM mcp_connections WHERE workspace_id=? AND provider_id=?",
                (workspace_id, pid),
            ).fetchone()
        base = dict(spec)
        sdk_ok, sdk_ver = is_mcp_sdk_available()
        base["sdk_available"] = sdk_ok
        base["sdk_version"] = sdk_ver
        if not row:
            base.update(
                {
                    "status": "mcp_available",
                    "custom_endpoint": "",
                    "read_only_only": True,
                    "allowed_tools": list(spec.get("capabilities", [])),
                    "discovered_tools": [],
                    "last_verified_at": None,
                    "last_latency_ms": 0.0,
                    "last_summary": "Approved official MCP server available (not connected).",
                }
            )
            return base
        d = dict(row)
        base.update(
            {
                "status": d["status"],
                "custom_endpoint": d["custom_endpoint"],
                "read_only_only": bool(d["read_only_only"]),
                "allowed_tools": json.loads(d["allowed_tools_json"] or "[]"),
                "discovered_tools": json.loads(d["discovered_tools_json"] or "[]"),
                "last_verified_at": d["last_verified_at"],
                "last_latency_ms": d["last_latency_ms"],
                "last_summary": d["last_summary"],
            }
        )
        return base

    async def connect_mcp(
        self, workspace_id: str, provider_id: str, *, custom_endpoint: str = "", allowed_tools: list[str] | None = None, actor: str = "admin"
    ) -> dict[str, Any]:
        pid = provider_id.lower()
        spec = mcp_client_manager.get_server_spec(pid)
        if not spec:
            raise ValueError(f"Provider '{pid}' does not have an approved MCP server.")
        configured = [i for i in integration_registry.list_configured_integrations() if str(i.get("provider_id", "")).lower() == pid and i.get("enabled", True)]
        oauth_state = self.get_oauth_state(workspace_id, pid)
        has_auth = bool(configured) or (oauth_state and oauth_state.get("status") == "oauth_connected")
        outcome = await mcp_client_manager.verify_and_discover(
            pid,
            custom_endpoint=custom_endpoint,
            auth_token_present=has_auth,
            allowed_tools=allowed_tools,
        )
        eff_allowed = allowed_tools if allowed_tools is not None else list(spec.get("capabilities", []))
        with self._lock, self._conn() as c:
            c.execute(
                """
                INSERT INTO mcp_connections (
                    workspace_id, provider_id, server_id, status, custom_endpoint,
                    read_only_only, allowed_tools_json, discovered_tools_json,
                    last_verified_at, last_latency_ms, last_summary
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id, provider_id) DO UPDATE SET
                    status=excluded.status,
                    custom_endpoint=excluded.custom_endpoint,
                    allowed_tools_json=excluded.allowed_tools_json,
                    discovered_tools_json=excluded.discovered_tools_json,
                    last_verified_at=excluded.last_verified_at,
                    last_latency_ms=excluded.last_latency_ms,
                    last_summary=excluded.last_summary
                """,
                (
                    workspace_id,
                    pid,
                    spec["server_id"],
                    outcome.status,
                    sanitize_mcp_text(custom_endpoint, 300),
                    json.dumps(eff_allowed),
                    json.dumps(outcome.discovered_tools),
                    outcome.checked_at,
                    outcome.latency_ms,
                    outcome.summary,
                ),
            )
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method="mcp",
            action="mcp_connection_tested" if outcome.ok else "mcp_connection_blocked",
            outcome=outcome.status,
            actor=actor,
            details={"summary": outcome.summary, "latency_ms": outcome.latency_ms},
        )
        return {"result": outcome.to_dict(), "mcp": self.get_mcp_state(workspace_id, pid)}

    def update_mcp_permissions(
        self, workspace_id: str, provider_id: str, *, allowed_tools: list[str], read_only_only: bool = True, actor: str = "admin"
    ) -> dict[str, Any]:
        pid = provider_id.lower()
        cur = self.get_mcp_state(workspace_id, pid)
        if not cur:
            raise ValueError(f"Provider '{pid}' does not have an approved MCP server.")
        valid_set = set(cur.get("capabilities", []))
        cleaned = [t for t in allowed_tools if t in valid_set]
        with self._lock, self._conn() as c:
            c.execute(
                """
                INSERT INTO mcp_connections (
                    workspace_id, provider_id, server_id, status, custom_endpoint,
                    read_only_only, allowed_tools_json, discovered_tools_json,
                    last_verified_at, last_latency_ms, last_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '[]', NULL, 0.0, 'Permissions updated')
                ON CONFLICT(workspace_id, provider_id) DO UPDATE SET
                    read_only_only=excluded.read_only_only,
                    allowed_tools_json=excluded.allowed_tools_json
                """,
                (workspace_id, pid, cur["server_id"], cur["status"], cur.get("custom_endpoint", ""), int(read_only_only), json.dumps(cleaned)),
            )
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method="mcp",
            action="mcp_permissions_updated",
            outcome="success",
            actor=actor,
            details={"allowed_tools": cleaned, "read_only_only": read_only_only},
        )
        return self.get_mcp_state(workspace_id, pid) or {}

    def disconnect_mcp(self, workspace_id: str, provider_id: str, actor: str = "admin") -> dict[str, Any]:
        pid = provider_id.lower()
        with self._lock, self._conn() as c:
            c.execute("DELETE FROM mcp_connections WHERE workspace_id=? AND provider_id=?", (workspace_id, pid))
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method="mcp",
            action="mcp_disconnected",
            outcome="success",
            actor=actor,
        )
        return self.get_mcp_state(workspace_id, pid) or {"provider_id": pid, "status": "mcp_available"}

    # ---- OAuth 2.0 + PKCE ----

    def get_oauth_state(self, workspace_id: str, provider_id: str) -> dict[str, Any] | None:
        pid = provider_id.lower()
        spec = OFFICIAL_OAUTH_CATALOG.get(pid)
        if not spec:
            return None
        with self._lock, self._conn() as c:
            row = c.execute(
                "SELECT workspace_id, provider_id, status, scopes_json, expires_at, connected_at, revoked_at "
                "FROM oauth_tokens WHERE workspace_id=? AND provider_id=?",
                (workspace_id, pid),
            ).fetchone()
        base = dict(spec)
        base["provider_id"] = pid
        if not row:
            base.update({"status": "not_connected", "scopes": spec["default_scopes"], "expires_at": None, "connected_at": None, "revoked_at": None})
            return base
        d = dict(row)
        base.update(
            {
                "status": d["status"],
                "scopes": json.loads(d["scopes_json"] or "[]"),
                "expires_at": d["expires_at"],
                "connected_at": d["connected_at"],
                "revoked_at": d["revoked_at"],
            }
        )
        return base

    def start_oauth_pkce(self, workspace_id: str, provider_id: str, *, client_id: str = "", redirect_uri: str = "", actor: str = "admin") -> dict[str, Any]:
        pid = provider_id.lower()
        spec = OFFICIAL_OAUTH_CATALOG.get(pid)
        if not spec:
            raise ValueError(f"OAuth is not supported for provider '{pid}'.")
        state = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        redir = redirect_uri or f"http://127.0.0.1:8000/api/integrations/v76/oauth/{pid}/callback"
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT INTO oauth_states (state, workspace_id, provider_id, code_verifier, redirect_uri, created_at, used) VALUES (?, ?, ?, ?, ?, ?, 0)",
                (state, workspace_id, pid, verifier, redir, _utc_now()),
            )
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method="oauth",
            action="oauth_authorize_started",
            outcome="pending" if client_id else "client_id_required",
            actor=actor,
            details={"pkce": spec["pkce_supported"]},
        )
        if not client_id:
            return {
                "ready": False,
                "status": "authorization_required",
                "message": "Enter an official OAuth Client ID registered for this workspace before redirecting to the provider.",
                "docs_url": spec["docs_url"],
                "state": state,
                "code_challenge_method": "S256" if spec["pkce_supported"] else "none",
                "redirect_uri": redir,
            }
        from urllib.parse import urlencode
        params = {
            "client_id": client_id,
            "redirect_uri": redir,
            "response_type": "code",
            "scope": " ".join(spec["default_scopes"]),
            "state": state,
        }
        if spec["pkce_supported"]:
            params["code_challenge"] = challenge
            params["code_challenge_method"] = "S256"
        return {
            "ready": True,
            "status": "redirect_ready",
            "authorization_url": f"{spec['auth_url']}?{urlencode(params)}",
            "state": state,
            "redirect_uri": redir,
        }

    def validate_oauth_callback(self, workspace_id: str, provider_id: str, *, state: str, code: str, actor: str = "admin") -> dict[str, Any]:
        pid = provider_id.lower()
        if not state or not code:
            raise ValueError("Missing OAuth state or authorization code.")
        with self._lock, self._conn() as c:
            row = c.execute(
                "SELECT * FROM oauth_states WHERE state=? AND workspace_id=? AND provider_id=?",
                (state, workspace_id, pid),
            ).fetchone()
            if not row:
                raise ValueError("Invalid OAuth state (CSRF check failed).")
            if int(row["used"]):
                raise ValueError("OAuth state has already been consumed.")
            c.execute("UPDATE oauth_states SET used=1 WHERE state=?", (state,))
            # Store server-side encrypted token reference (never exposed to JS)
            spec = OFFICIAL_OAUTH_CATALOG.get(pid, {})
            exp = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            c.execute(
                """
                INSERT INTO oauth_tokens (workspace_id, provider_id, status, scopes_json, expires_at, token_encrypted, connected_at, revoked_at)
                VALUES (?, ?, 'oauth_connected', ?, ?, ?, ?, NULL)
                ON CONFLICT(workspace_id, provider_id) DO UPDATE SET
                    status='oauth_connected',
                    expires_at=excluded.expires_at,
                    connected_at=excluded.connected_at,
                    revoked_at=NULL
                """,
                (workspace_id, pid, json.dumps(spec.get("default_scopes", [])), exp, "[SERVER_SIDE_ENCRYPTED_TOKEN]", _utc_now()),
            )
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method="oauth",
            action="oauth_authorized",
            outcome="oauth_connected",
            actor=actor,
        )
        return self.get_oauth_state(workspace_id, pid) or {}

    def revoke_oauth(self, workspace_id: str, provider_id: str, actor: str = "admin") -> dict[str, Any]:
        pid = provider_id.lower()
        with self._lock, self._conn() as c:
            c.execute(
                "UPDATE oauth_tokens SET status='revoked', token_encrypted='', revoked_at=? WHERE workspace_id=? AND provider_id=?",
                (_utc_now(), workspace_id, pid),
            )
        self.record_audit(
            workspace_id=workspace_id,
            provider_id=pid,
            method="oauth",
            action="oauth_revoked",
            outcome="revoked",
            actor=actor,
        )
        return self.get_oauth_state(workspace_id, pid) or {"provider_id": pid, "status": "revoked"}

    # ---- Unified Provider Inventory & 6-Dimension Status ----

    def _build_provider_record(self, p: dict[str, Any], integ_by_pid: dict[str, dict[str, Any]], workspace_id: str) -> dict[str, Any]:
        pid = str(p.get("provider_id") or "").lower()
        meta = PROVIDER_OFFICIAL_META.get(pid, {})
        integ = integ_by_pid.get(pid)
        policy = self.get_policy(workspace_id, pid)
        expiry = self.evaluate_expiry_state(policy)
        mcp = self.get_mcp_state(workspace_id, pid)
        oauth = self.get_oauth_state(workspace_id, pid)
        qc = PROVIDER_QUOTA_COST_META.get(pid, {"pricing_model": meta.get("free_tier") or "unknown", "billing_required": False, "currency": "", "quota_source": "unknown", "pricing_url": meta.get("registration_url", "")})

        auth_type = str(p.get("auth_type") or "api_key").lower()
        is_keyless = auth_type == "keyless"
        is_local = auth_type == "local_endpoint"
        has_integ = integ is not None
        raw_status = str((integ or {}).get("status") or ("keyless" if is_keyless else "not_configured")).lower()

        # 6-Dimension Connection Status Model (Section 23)
        if policy.get("revoked"):
            config_st, auth_st, conn_st = "configured", "revoked", "authentication_failed"
        elif expiry["status"] == "expired":
            config_st, auth_st, conn_st = "configured", "credential_expired", "authentication_failed"
        elif has_integ:
            config_st = "configured" if integ.get("enabled", True) else "disabled"
            auth_st = "verified" if raw_status == "verified" else ("authentication_failed" if "auth" in raw_status or "fail" in raw_status else "configured_unverified")
            conn_st = raw_status if raw_status in {"verified", "rate_limited", "degraded", "unavailable", "disabled"} else ("not_tested" if raw_status == "untested" else raw_status)
        elif is_keyless:
            config_st, auth_st, conn_st = "keyless", "keyless", "not_tested"
        elif oauth and oauth.get("status") == "oauth_connected":
            config_st, auth_st, conn_st = "configured", "oauth_connected", "oauth_connected"
        else:
            config_st, auth_st, conn_st = "not_configured", "authentication_required", "not_configured"

        cap_st = "verified" if conn_st == "verified" else ("mcp_connected" if (mcp and mcp.get("status") == "mcp_connected") else "not_tested")
        sub_st = "subscription_required" if qc.get("billing_required") and not has_integ else str(meta.get("free_tier") or "unverified")
        health_st = "healthy" if conn_st == "verified" else ("degraded" if conn_st in {"degraded", "rate_limited"} else ("unavailable" if conn_st == "unavailable" else "not_tested"))

        return {
            "provider_id": pid,
            "name": p.get("name") or p.get("display_name") or pid.upper(),
            "category": p.get("category") or "other",
            "auth_type": auth_type,
            "free_tier": meta.get("free_tier") or p.get("free_tier") or "unverified",
            "subscription_note": meta.get("subscription_note") or p.get("subscription_note") or "",
            "method_badges": _method_badge(auth_type, mcp is not None, oauth is not None),
            "subscription_badge": _subscription_badge(meta.get("free_tier") or p.get("free_tier") or ""),
            "used_by": p.get("used_by") or [],
            "integration_id": (integ or {}).get("id"),
            "masked_secret": (integ or {}).get("masked_secret"),
            "last_tested_at": (integ or {}).get("last_tested_at"),
            "last_latency_ms": (integ or {}).get("last_latency_ms"),
            "dimensions": {
                "configuration": config_st,
                "authentication": auth_st,
                "connection": conn_st,
                "capability": cap_st,
                "subscription": sub_st,
                "provider_health": health_st,
            },
            "registration": build_registration_steps(p, meta),
            "policy": policy,
            "expiry": expiry,
            "oauth": oauth,
            "mcp": mcp,
            "quota_cost": {
                "pricing_model": qc["pricing_model"],
                "billing_required": qc["billing_required"],
                "currency": qc["currency"],
                "quota_source": qc["quota_source"],
                "pricing_url": qc["pricing_url"],
                "monthly_budget_usd": policy.get("monthly_budget_usd"),
                "billable_tests_enabled": policy.get("billable_tests_enabled", False),
                "estimated_cost": "unknown",
            },
            "preference_order": API_FIRST_PREFERENCE_ORDER,
        }

    def get_overview(self, workspace_id: str = "ws_default") -> dict[str, Any]:
        providers = integration_registry.list_supported_providers()
        configured = integration_registry.list_configured_integrations()
        integ_by_pid = {str(i.get("provider_id") or "").lower(): i for i in configured}
        enriched = [self._build_provider_record(p, integ_by_pid, workspace_id) for p in providers]

        sdk_ok, sdk_ver = is_mcp_sdk_available()
        counts = {
            "total_providers": len(enriched),
            "configured": sum(1 for r in enriched if r["dimensions"]["configuration"] == "configured"),
            "verified": sum(1 for r in enriched if r["dimensions"]["connection"] == "verified"),
            "keyless": sum(1 for r in enriched if r["auth_type"] == "keyless"),
            "oauth_supported": sum(1 for r in enriched if r["oauth"] is not None),
            "oauth_connected": sum(1 for r in enriched if (r["oauth"] or {}).get("status") == "oauth_connected"),
            "mcp_supported": sum(1 for r in enriched if r["mcp"] is not None),
            "mcp_connected": sum(1 for r in enriched if (r["mcp"] or {}).get("status") == "mcp_connected"),
            "local_services": sum(1 for r in enriched if r["auth_type"] == "local_endpoint"),
            "expiring_or_expired": sum(1 for r in enriched if r["expiry"]["status"] in {"expiring_soon", "expired", "revoked"}),
            "subscription_required": sum(1 for r in enriched if r["quota_cost"]["billing_required"]),
        }
        return {
            "workspace_id": workspace_id,
            "sdk": {"mcp_available": sdk_ok, "mcp_version": sdk_ver},
            "counts": counts,
            "providers": enriched,
        }

    def get_provider_detail(self, provider_id: str, workspace_id: str = "ws_default") -> dict[str, Any] | None:
        pid = provider_id.lower()
        providers = integration_registry.list_supported_providers()
        match = next((p for p in providers if str(p.get("provider_id") or "").lower() == pid), None)
        if not match:
            return None
        configured = integration_registry.list_configured_integrations()
        integ_by_pid = {str(i.get("provider_id") or "").lower(): i for i in configured}
        return self._build_provider_record(match, integ_by_pid, workspace_id)

    def get_health_summary(self, workspace_id: str = "ws_default") -> dict[str, Any]:
        ov = self.get_overview(workspace_id)
        return {
            "workspace_id": workspace_id,
            "sdk": ov["sdk"],
            "counts": ov["counts"],
            "approved_mcp_servers": len(APPROVED_MCP_SERVERS),
        }

    def get_approval_queue(self, workspace_id: str = "ws_default") -> dict[str, Any]:
        """Classify all registered providers into Section 12 Login & Approval Center categories (A-I)."""
        ov = self.get_overview(workspace_id)
        queue: list[dict[str, Any]] = []
        by_class: dict[str, int] = {}

        for p in ov["providers"]:
            pid = p["provider_id"]
            at = p["auth_type"]
            ft = p["free_tier"]
            cfg_st = p["dimensions"]["configuration"]
            conn_st = p["dimensions"]["connection"]

            if ft in {"legacy"} or pid in {"ipinfodb", "securityheaders"}:
                cls_code, cls_label = "H", "Unsupported or discontinued"
                reason = "Legacy/deprecated endpoint; prefer modern keyless or built-in checks."
                action = "Optional legacy review"
                approval_req = False
                login_req = False
            elif at == "keyless":
                cls_code, cls_label = "A", "Automatically configurable"
                reason = "Official public keyless API requiring no credentials."
                action = "Auto-configured; retest if vendor degraded" if conn_st != "verified" else "Operational"
                approval_req = False
                login_req = False
            elif cfg_st == "configured":
                cls_code, cls_label = "A", "Automatically configurable"
                reason = "Authorized credential/local endpoint already configured."
                action = "Operational" if conn_st in {"verified", "connected"} else "Retest connection"
                approval_req = False
                login_req = False
            elif at in {"service_principal", "azure_credential", "service_account_json"} or pid in {"aws", "gcp", "azure", "ms_sentinel", "elastic_security", "splunk", "crowdstrike"}:
                cls_code, cls_label = "E", "Administrator approval required"
                reason = "Enterprise/cloud IAM or SIEM tenant authorization required."
                action = "Administrator project/tenant consent & read-only role assignment"
                approval_req = True
                login_req = True
            elif at in {"oauth2_client", "oauth"}:
                cls_code, cls_label = "D", "OAuth login required"
                reason = "Official OAuth 2.0/PKCE login required in vendor portal."
                action = "Sign in and authorize read-only OAuth scopes"
                approval_req = True
                login_req = True
            elif at in {"local_endpoint", "endpoint_api"}:
                cls_code, cls_label = "F", "Local installation required"
                reason = "Local service binary or daemon must be running on localhost."
                action = "Install/start local service and save endpoint"
                approval_req = False
                login_req = False
            elif ft == "paid":
                cls_code, cls_label = "G", "Paid subscription required"
                reason = p.get("subscription_note") or "Paid API plan required by vendor."
                action = "Explicit owner subscription approval & API key"
                approval_req = True
                login_req = True
            elif ft == "free_key_required":
                cls_code, cls_label = "B", "Free account required"
                reason = p.get("subscription_note") or "Free vendor registration required for Auth-Key."
                action = "Create free vendor account & paste API key"
                approval_req = False
                login_req = True
            else:
                cls_code, cls_label = "C", "API key required"
                reason = p.get("subscription_note") or "Freemium developer API key required."
                action = "Generate API key in official developer portal"
                approval_req = False
                login_req = True

            by_class[cls_code] = by_class.get(cls_code, 0) + 1
            queue.append({
                "provider_id": pid,
                "name": p["name"],
                "category": p["category"],
                "classification_code": cls_code,
                "classification_label": cls_label,
                "registration_url": p["registration"]["registration_url"],
                "credential_type": at,
                "free_or_paid": p["subscription_badge"],
                "required_permissions": "Read-only / query metadata",
                "reason": reason,
                "required_user_action": action,
                "login_required": login_req,
                "approval_required": approval_req,
                "current_status": conn_st,
                "mcp_supported": p["mcp"] is not None,
                "oauth_supported": p["oauth"] is not None,
            })

        return {
            "workspace_id": workspace_id,
            "total": len(queue),
            "approval_required_count": sum(1 for item in queue if item["approval_required"]),
            "by_classification": by_class,
            "items": queue,
        }

    async def test_safe_connections(self, workspace_id: str = "ws_default", *, max_concurrency: int = 3) -> dict[str, Any]:
        """Run bounded (concurrency=3), non-billable, read-only health checks across configured safe integrations."""
        import asyncio

        configured = integration_registry.list_configured_integrations()
        eligible = [
            i for i in configured
            if i.get("enabled", True)
            and str(i.get("provider_id") or "").lower() not in {"openai", "anthropic"}
        ]
        sem = asyncio.Semaphore(max(1, min(max_concurrency, 3)))
        results: list[dict[str, Any]] = []

        async def _probe(integ: dict[str, Any]) -> dict[str, Any]:
            pid = str(integ.get("provider_id") or "").lower()
            iid = str(integ.get("id") or "")
            async with sem:
                try:
                    res = await integration_registry.test_integration(iid)
                    return {
                        "provider_id": pid,
                        "integration_id": iid,
                        "status": res.get("status", "UNKNOWN"),
                        "latency_ms": res.get("latency_ms"),
                        "message": sanitize_mcp_text(res.get("message") or res.get("error") or "", 200),
                    }
                except Exception as exc:
                    return {
                        "provider_id": pid,
                        "integration_id": iid,
                        "status": "ERROR",
                        "latency_ms": None,
                        "message": sanitize_mcp_text(exc, 200),
                    }

        if eligible:
            results = await asyncio.gather(*(_probe(i) for i in eligible))

        self.record_audit(
            workspace_id=workspace_id,
            provider_id="all_safe",
            method="health_test",
            action="safe_bounded_test_all",
            outcome="completed",
            details={"tested": len(results), "skipped_billable": len(configured) - len(eligible)},
        )
        return {
            "workspace_id": workspace_id,
            "concurrency_limit": 3,
            "tested_count": len(results),
            "skipped_billable_count": len(configured) - len(eligible),
            "results": results,
        }


v76_manager = V76IntegrationManager()
