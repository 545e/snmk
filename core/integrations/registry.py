"""
SWA AI — Central Integrations Registry & Orchestrator
Provides unified registration, encrypted persistence, secret redaction, and connection testing
for all third-party security, cloud, threat intel, and AI providers.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
UTC = getattr(datetime, "UTC", timezone.utc)
from typing import Any

from core.integrations.provider_catalog import (
    PROVIDER_ALIASES,
    canonical_provider_id,
    get_provider_capability_metadata,
    get_provider_used_by,
)

from core.credentials import credentials_vault, mask_secret
from core.database import db
from core.integrations.ai_providers import (
    AnthropicAdapter,
    GoogleGeminiAdapter,
    GroqCloudAdapter,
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
from core.integrations.public_intel import (
    NVDAdapter,
    OSVAdapter,
    CVEOrgAdapter,
    RIPEstatAdapter,
    RDAPAdapter,
)
from core.integrations.threat_intel import (
    AbuseIPDBAdapter,
    AlienVaultOTXAdapter,
    CensysAdapter,
    CisaKevAdapter,
    FirstEpssAdapter,
    GoogleSafeBrowsingAdapter,
    HybridAnalysisAdapter,
    IPinfoAdapter,
    MetaDefenderAdapter,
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

# Providers whose live test endpoint succeeds with zero credentials
# (verified against the public endpoints). URLhaus (401 without an
# Auth-Key) and Slack (needs a webhook URL or bot token) are deliberately
# excluded even though all their credential fields are optional.
KEYLESS_PROVIDER_IDS = frozenset({
    "github_status",
    "cloudflare_status",
    "hibp",
    "first_epss",
    "cisa_kev",
    "nvd",
    "osv",
    "cve_org",
    "ripestat",
    "rdap",
})


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _secret_input(value: str) -> bool:
    """Blank fields and visual placeholders are never replacement secrets."""
    return bool(value and value.strip() and "•••" not in value and "***" not in value)


# Audited low-impact checks only. Other adapters may submit paid requests.
READINESS_PROVIDERS = frozenset({"github_status", "cloudflare_status", "openai", "openrouter", "ollama", "groq"})


class CircuitBreaker:
    """Bounded circuit breaker for provider connection tests.

    States:
      closed  - requests flow normally; failures increment the counter.
      open    - requests are short-circuited without calling the adapter.
      half-open - a single trial request is allowed to probe recovery.
    """

    def __init__(self, failure_threshold: int = 3, reset_timeout: float = 30.0):
        self.failure_threshold = max(1, int(failure_threshold))
        self.reset_timeout = max(1.0, float(reset_timeout))
        self._failures = 0
        self._state = "closed"
        self._opened_at: float | None = None
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            if self._state == "open" and self._opened_at is not None:
                if time.monotonic() - self._opened_at >= self.reset_timeout:
                    self._state = "half-open"
            return self._state

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._state = "closed"
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._state != "open" and self._failures >= self.failure_threshold:
                self._state = "open"
                self._opened_at = time.monotonic()

    def allow_request(self) -> bool:
        """Return True if a request may be attempted right now."""
        state = self.state
        if state == "closed":
            return True
        if state == "half-open":
            return True
        return False


@dataclass
class ProviderConfig:
    """Typed representation of a provider configuration profile."""

    provider_id: str
    display_name: str
    category: str
    profile_id: str
    workspace_id: str
    scope: str
    config_version: int
    management_source: str
    enabled: bool
    status: str
    effective_status: str
    credential_source: str
    capabilities: list[str] = field(default_factory=list)
    supported_modules: list[str] = field(default_factory=list)
    used_by: list[str] = field(default_factory=list)
    env_vars_configured: list[str] = field(default_factory=list)
    last_success_at: str | None = None
    last_failure_at: str | None = None
    last_latency_ms: int | None = None


@dataclass
class MigrationPlan:
    """Dry-run result describing what a migration would change."""

    alias_map: dict[str, str] = field(default_factory=dict)
    canonicalizations: list[dict[str, str]] = field(default_factory=list)
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    schema_columns_added: list[str] = field(default_factory=list)
    would_change_count: int = 0


@dataclass
class MigrationResult:
    """Outcome of an applied migration."""

    applied: bool = False
    alias_map: dict[str, str] = field(default_factory=dict)
    canonicalized: list[dict[str, str]] = field(default_factory=list)
    conflicts_preserved: list[dict[str, Any]] = field(default_factory=list)
    schema_columns_added: list[str] = field(default_factory=list)
    message: str = ""


class CircuitBreaker:
    """Bounded circuit breaker for provider connection tests.

    States:
      closed  - requests flow normally; failures increment the counter.
      open    - requests are short-circuited without calling the adapter.
      half-open - a single trial request is allowed to probe recovery.
    """

    def __init__(self, failure_threshold: int = 3, reset_timeout: float = 30.0):
        self.failure_threshold = max(1, int(failure_threshold))
        self.reset_timeout = max(1.0, float(reset_timeout))
        self._failures = 0
        self._state = "closed"
        self._opened_at: float | None = None
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            if self._state == "open" and self._opened_at is not None:
                if time.monotonic() - self._opened_at >= self.reset_timeout:
                    self._state = "half-open"
            return self._state

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._state = "closed"
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._state != "open" and self._failures >= self.failure_threshold:
                self._state = "open"
                self._opened_at = time.monotonic()

    def allow_request(self) -> bool:
        """Return True if a request may be attempted right now."""
        state = self.state
        if state == "closed":
            return True
        if state == "half-open":
            return True
        return False


@dataclass
class ProviderConfig:
    """Typed representation of a provider configuration profile."""

    provider_id: str
    display_name: str
    category: str
    profile_id: str
    workspace_id: str
    scope: str
    config_version: int
    management_source: str
    enabled: bool
    status: str
    effective_status: str
    credential_source: str
    capabilities: list[str] = field(default_factory=list)
    supported_modules: list[str] = field(default_factory=list)
    used_by: list[str] = field(default_factory=list)
    env_vars_configured: list[str] = field(default_factory=list)
    last_success_at: str | None = None
    last_failure_at: str | None = None
    last_latency_ms: int | None = None


@dataclass
class MigrationPlan:
    """Dry-run result describing what a migration would change."""

    alias_map: dict[str, str] = field(default_factory=dict)
    canonicalizations: list[dict[str, str]] = field(default_factory=list)
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    schema_columns_added: list[str] = field(default_factory=list)
    would_change_count: int = 0


@dataclass
class MigrationResult:
    """Outcome of an applied migration."""

    applied: bool = False
    alias_map: dict[str, str] = field(default_factory=dict)
    canonicalized: list[dict[str, str]] = field(default_factory=list)
    conflicts_preserved: list[dict[str, Any]] = field(default_factory=list)
    schema_columns_added: list[str] = field(default_factory=list)
    message: str = ""


class IntegrationRegistry:
    """Singleton registry holding all active integration adapters and handling database persistence."""

    def __init__(self):
        self._adapters: dict[str, BaseIntegrationAdapter] = {}
        self._test_runs: dict[str, dict[str, Any]] = {}
        self._config_generation: int = 0
        self._provider_config_generation: dict[str, int] = {}
        self._circuit_breakers: dict[str, CircuitBreaker] = {}
        self._register_defaults()
        self._ensure_tables()
        self.ensure_keyless_integrations()

    def ensure_keyless_integrations(self) -> list[str]:
        """Idempotently enable keyless providers (no credentials to store).

        Creates a CONFIGURED integration row for every keyless provider
        that has none yet, so keyless APIs show as configured/testable
        instead of 'available but not set up'. Returns provider ids
        created on this call.
        """
        created: list[str] = []
        now = _utc_now()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            existing = {
                str(r["provider_id"]).lower()
                for r in conn.execute("SELECT provider_id FROM integrations").fetchall()
            }
            for pid in sorted(KEYLESS_PROVIDER_IDS):
                if pid in existing:
                    continue
                adapter = self._adapters.get(pid)
                if not adapter:
                    continue
                conn.execute(
                    """
                    INSERT INTO integrations (
                        id, provider_id, category, display_name, endpoint_url,
                        enabled, status, config_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 1, 'CONFIGURED', ?, ?, ?)
                    """,
                    (f"int_{uuid.uuid4().hex[:12]}", adapter.provider_id, adapter.category,
                     adapter.display_name, None, json.dumps({"keyless": True}), now, now),
                )
                created.append(pid)
            conn.commit()
        return created

    def _register_defaults(self):
        adapters = [
            # AI
            OpenAIAdapter(),
            AnthropicAdapter(),
            GoogleGeminiAdapter(),
            OpenRouterAdapter(),
            GroqCloudAdapter(),
            OllamaLocalAdapter(),
            # Threat Intel
            VirusTotalAdapter(),
            HIBPAdapter(),
            GitHubStatusAdapter(),
            CloudflareStatusAdapter(),
            NVDAdapter(),
            OSVAdapter(),
            CVEOrgAdapter(),
            RIPEstatAdapter(),
            RDAPAdapter(),
            AbuseIPDBAdapter(),
            ShodanAdapter(),
            CensysAdapter(),
            AlienVaultOTXAdapter(),
            URLhausAdapter(),
            CisaKevAdapter(),
            FirstEpssAdapter(),
            GoogleSafeBrowsingAdapter(),
            HybridAnalysisAdapter(),
            MetaDefenderAdapter(),
            IPinfoAdapter(),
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
            # V6.1 additive columns: credential profiles, workspace/scope,
            # optimistic config generations and last-success/failure history.
            existing = {row[1] for row in conn.execute("PRAGMA table_info(integrations)").fetchall()}
            for column, ddl in (
                ("profile_id", "TEXT"),
                ("workspace_id", "TEXT NOT NULL DEFAULT 'default'"),
                ("scope", "TEXT NOT NULL DEFAULT 'global'"),
                ("config_version", "INTEGER NOT NULL DEFAULT 1"),
                ("management_source", "TEXT NOT NULL DEFAULT 'vault'"),
                ("capabilities_json", "TEXT"),
                ("last_success_at", "TEXT"),
                ("last_failure_at", "TEXT"),
                ("last_latency_ms", "INTEGER"),
            ):
                if column not in existing:
                    conn.execute(f"ALTER TABLE integrations ADD COLUMN {column} {ddl}")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS provider_usage_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider_id TEXT NOT NULL,
                    integration_id TEXT,
                    workspace_id TEXT NOT NULL DEFAULT 'default',
                    operation TEXT NOT NULL,
                    success INTEGER NOT NULL DEFAULT 0,
                    status TEXT,
                    latency_ms INTEGER,
                    config_version INTEGER,
                    occurred_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_provider_usage_provider_time ON provider_usage_events (provider_id, occurred_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_provider_usage_integration ON provider_usage_events (integration_id)")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS integration_verification (
                    profile_id TEXT PRIMARY KEY, last_success_at TEXT,
                    latency_ms INTEGER, last_rotation_at TEXT
                )
            """)
            conn.commit()

    def get_adapter(self, provider_id: str) -> BaseIntegrationAdapter | None:
        return self._adapters.get(canonical_provider_id(provider_id))

    def _invalidate_provider_cache(self, provider_id: str | None = None) -> None:
        """Drop any adapter-local caches so a rotation/removal cannot reuse stale clients."""
        self._config_generation += 1
        if provider_id:
            pid = canonical_provider_id(provider_id)
            self._provider_config_generation[pid] = self._provider_config_generation.get(pid, 0) + 1
            adapter = self._adapters.get(pid)
        else:
            adapter = None
        adapters = [adapter] if adapter is not None else list(self._adapters.values())
        for a in adapters:
            cache = getattr(a, "_models_cache", None)
            if isinstance(cache, dict):
                try:
                    cache.update({"at": 0.0, "data": None, "base": None})
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed cache invalidation exception", exc_info=True)
            invalidator = getattr(a, "invalidate_cache", None)
            if callable(invalidator):
                try:
                    invalidator()
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed adapter cache invalidation exception", exc_info=True)

    def get_config_generation(self, provider_id: str | None = None) -> int:
        if provider_id:
            return self._provider_config_generation.get(canonical_provider_id(provider_id), 0)
        return self._config_generation

    def _circuit_breaker_for(self, provider_id: str) -> CircuitBreaker:
        pid = canonical_provider_id(provider_id)
        cb = self._circuit_breakers.get(pid)
        if cb is None:
            cb = CircuitBreaker()
            self._circuit_breakers[pid] = cb
        return cb

    # ------------------------------------------------------------------
    # V6.1 migration: dry-run plan, conflict detection, transactional apply.
    # All changes are idempotent and additive. Conflicting profiles are
    # preserved until explicitly resolved. Legacy provider IDs are mapped to
    # canonical IDs via provider_catalog.canonical_provider_id.
    # ------------------------------------------------------------------

    def get_migration_plan(self) -> MigrationPlan:
        """Return a dry-run migration plan without mutating any data.

        The plan covers:
          * canonicalizing legacy provider_id aliases,
          * detecting conflicts where two rows would map to one provider,
          * listing the V6.1 schema columns that still need to be added.
        """
        plan = MigrationPlan()
        plan.alias_map = dict(PROVIDER_ALIASES)

        existing_columns: set[str] = set()
        try:
            with db.get_connection() as conn:
                rows = conn.execute("PRAGMA table_info(integrations)").fetchall()
                existing_columns = {str(r[1]) for r in rows}
                all_rows = conn.execute(
                    "SELECT id, provider_id, category, display_name FROM integrations"
                ).fetchall()
        except Exception:
            all_rows = []

        expected_columns = {
            "profile_id": "TEXT",
            "workspace_id": "TEXT NOT NULL DEFAULT 'default'",
            "scope": "TEXT NOT NULL DEFAULT 'global'",
            "config_version": "INTEGER NOT NULL DEFAULT 1",
            "management_source": "TEXT NOT NULL DEFAULT 'vault'",
            "capabilities_json": "TEXT",
            "last_success_at": "TEXT",
            "last_failure_at": "TEXT",
            "last_latency_ms": "INTEGER",
        }
        for column in expected_columns:
            if column not in existing_columns:
                plan.schema_columns_added.append(column)

        canonical_seen: dict[str, list[dict[str, Any]]] = {}
        for r in all_rows:
            raw_pid = str(r["provider_id"] or "").strip()
            canon = canonical_provider_id(raw_pid)
            entry = {
                "id": str(r["id"]),
                "raw_provider_id": raw_pid,
                "canonical_provider_id": canon,
                "category": r["category"],
                "display_name": r["display_name"],
            }
            if canon and canon != raw_pid:
                plan.canonicalizations.append(entry)
                plan.would_change_count += 1
            canonical_seen.setdefault(canon or raw_pid, []).append(entry)

        for canon, entries in canonical_seen.items():
            if len(entries) > 1:
                plan.conflicts.append(
                    {
                        "canonical_provider_id": canon,
                        "count": len(entries),
                        "integrations": entries,
                        "resolution": "preserved_until_manual_review",
                    }
                )

        return plan

    def apply_migration(self, dry_run: bool = False) -> MigrationResult:
        """Apply the migration plan transactionally.

        When ``dry_run`` is True no data is written and the result reflects
        what *would* happen. Legacy provider_id values are canonicalized only
        when no conflict exists for that canonical id; conflicting rows are
        preserved and reported so an operator can resolve them manually.
        """
        plan = self.get_migration_plan()
        result = MigrationResult(
            alias_map=dict(plan.alias_map),
            conflicts_preserved=[dict(c) for c in plan.conflicts],
            schema_columns_added=list(plan.schema_columns_added),
            message="dry run complete, no changes applied" if dry_run else "",
        )

        if dry_run:
            result.would_change_count = plan.would_change_count
            return result

        applied_any = False
        try:
            with db.get_connection() as conn:
                # Add missing V6.1 schema columns idempotently.
                existing = {str(r[1]) for r in conn.execute("PRAGMA table_info(integrations)").fetchall()}
                for column, ddl in (
                    ("profile_id", "TEXT"),
                    ("workspace_id", "TEXT NOT NULL DEFAULT 'default'"),
                    ("scope", "TEXT NOT NULL DEFAULT 'global'"),
                    ("config_version", "INTEGER NOT NULL DEFAULT 1"),
                    ("management_source", "TEXT NOT NULL DEFAULT 'vault'"),
                    ("capabilities_json", "TEXT"),
                    ("last_success_at", "TEXT"),
                    ("last_failure_at", "TEXT"),
                    ("last_latency_ms", "INTEGER"),
                ):
                    if column not in existing:
                        conn.execute(f"ALTER TABLE integrations ADD COLUMN {column} {ddl}")
                        applied_any = True

                # Canonicalize non-conflicting legacy aliases.
                rows = conn.execute(
                    "SELECT id, provider_id FROM integrations"
                ).fetchall()
                conflict_canons = {str(c["canonical_provider_id"]) for c in plan.conflicts}
                for r in rows:
                    raw_pid = str(r["provider_id"] or "").strip()
                    canon = canonical_provider_id(raw_pid)
                    if not canon or canon == raw_pid or canon in conflict_canons:
                        continue
                    # Only rename if no other row already uses the canonical id.
                    conn.execute(
                        "UPDATE integrations SET provider_id = ? WHERE id = ? AND provider_id = ?",
                        (canon, str(r["id"]), raw_pid),
                    )
                    if conn.total_changes:
                        result.canonicalized.append(
                            {"id": str(r["id"]), "from": raw_pid, "to": canon}
                        )
                        applied_any = True

                conn.commit()
        except Exception:
            conn.rollback()
            result.message = "migration failed and was rolled back"
            return result

        result.applied = applied_any
        if not applied_any:
            result.message = "already up to date; no changes applied"
        else:
            result.message = "migration applied successfully"
        self._invalidate_provider_cache()
        return result

    def _env_vars_configured(self, provider_id: str, category: str | None = None) -> list[str]:
        meta = get_provider_capability_metadata(provider_id, category)
        return [v for v in meta.get("env_vars", []) if (os.getenv(v) or "").strip()]

    def _credential_source(self, row: dict[str, Any]) -> str:
        if row.get("masked_credentials"):
            return "vault"
        pid = canonical_provider_id(row.get("provider_id"))
        if pid in KEYLESS_PROVIDER_IDS:
            return "keyless"
        if self._env_vars_configured(str(row.get("provider_id") or ""), row.get("category")):
            return "environment"
        return "not_configured"

    def _effective_status(self, row: dict[str, Any]) -> str:
        if not row.get("enabled"):
            return "DISABLED"
        raw = str(row.get("status") or "").upper().strip()
        if raw == "STALE":
            raw = "CONFIGURED"
        if raw in ("", "NOT_CONFIGURED"):
            src = self._credential_source(row)
            if src in ("vault", "environment"):
                return "CONFIGURED"
            return "NOT_CONFIGURED"
        return raw

    def _hydrate_integration(self, row_dict: dict[str, Any]) -> dict[str, Any]:
        try:
            row_dict["config"] = json.loads(row_dict.get("config_json") or "{}")
        except Exception:
            row_dict["config"] = {}
        meta = get_provider_capability_metadata(
            str(row_dict.get("provider_id") or ""), row_dict.get("category")
        )
        configured_caps: list[str] | None = None
        try:
            raw_caps = json.loads(row_dict.get("capabilities_json") or "null")
            if isinstance(raw_caps, list):
                configured_caps = [str(c) for c in raw_caps]
        except Exception:
            configured_caps = None
        row_dict["profile_id"] = row_dict.get("profile_id") or row_dict.get("id")
        row_dict["workspace_id"] = row_dict.get("workspace_id") or "default"
        row_dict["scope"] = row_dict.get("scope") or "global"
        row_dict["config_version"] = int(row_dict.get("config_version") or 1)
        row_dict["management_source"] = row_dict.get("management_source") or "vault"
        row_dict["capabilities"] = configured_caps if configured_caps is not None else list(meta.get("capabilities", []))
        row_dict["supported_modules"] = list(meta.get("supported_modules", []))
        row_dict["used_by"] = get_provider_used_by(str(row_dict.get("provider_id") or ""), row_dict.get("category"))
        row_dict["credential_source"] = self._credential_source(row_dict)
        row_dict["last_success_at"] = row_dict.pop("verified_success_at", None) or row_dict.get("last_success_at")
        row_dict["effective_status"] = self._effective_status(row_dict)
        row_dict["env_vars_configured"] = self._env_vars_configured(
            str(row_dict.get("provider_id") or ""), row_dict.get("category")
        )
        return row_dict

    def list_supported_providers(self) -> list[dict[str, Any]]:
        """Returns metadata for all available integrations with setup guides, capabilities and module map."""
        from core.integrations.provider_metadata import enrich_provider_dict
        out = []
        for p_id, adapter in sorted(self._adapters.items(), key=lambda x: (x[1].category, x[1].display_name)):
            meta = get_provider_capability_metadata(adapter.provider_id, adapter.category)
            env_configured = bool(self._env_vars_configured(adapter.provider_id, adapter.category))
            out.append(enrich_provider_dict({
                "provider_id": adapter.provider_id,
                "display_name": adapter.display_name,
                "category": adapter.category,
                "description": adapter.description,
                "documentation_url": adapter.documentation_url,
                "required_permissions": adapter.required_permissions,
                "setup_instructions": adapter.setup_instructions,
                "credential_fields": adapter.get_credential_fields(),
                # Server-side truth: only these succeed with no credentials.
                # (Optional-field providers like Slack/URLhaus still need a key.)
                "keyless": adapter.provider_id in KEYLESS_PROVIDER_IDS,
                "requires_credentials": adapter.provider_id not in KEYLESS_PROVIDER_IDS,
                "auth_type": meta.get("auth_type"),
                "env_vars": list(meta.get("env_vars", [])),
                "env_configured": env_configured,
                "credential_source": "keyless" if adapter.provider_id in KEYLESS_PROVIDER_IDS else ("environment" if env_configured else "not_configured"),
                "capabilities": list(meta.get("capabilities", [])),
                "supported_modules": list(meta.get("supported_modules", [])),
                "used_by": list(meta.get("used_by", [])),
                "limitations": meta.get("limitations"),
                "local_alternative": meta.get("local_alternative"),
                "safe_probe": meta.get("safe_probe"),
                "read_only_probe": bool(meta.get("read_only_probe", True)),
                "safe_readiness": adapter.provider_id in READINESS_PROVIDERS,
            }))
        return out

    def list_configured_integrations(self, workspace_id: str | None = None) -> list[dict[str, Any]]:
        """Returns configured integrations with masked secrets.

        ``workspace_id=None`` is used by the local admin API and returns every
        profile. When provided, only global profiles and profiles for that
        workspace are returned (tenant boundary).
        """
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT i.*, v.last_success_at AS verified_success_at, v.last_rotation_at, v.latency_ms FROM integrations i LEFT JOIN integration_verification v ON v.profile_id=i.id ORDER BY i.category, i.display_name").fetchall()
            # Single grouped lookup instead of N+1 per-integration credential queries
            cred_rows = conn.execute(
                "SELECT integration_id, field_key, masked_value FROM encrypted_credentials"
            ).fetchall()
            cred_index: dict[str, dict[str, str]] = {}
            for c in cred_rows:
                cred_index.setdefault(c["integration_id"], {})[c["field_key"]] = c["masked_value"]

            # Grouped lookup of recent real latency observations from local SQLite
            latency_index: dict[str, list[int]] = {}
            try:
                lat_rows = conn.execute(
                    """
                    SELECT integration_id, latency_ms
                    FROM provider_usage_events
                    WHERE latency_ms IS NOT NULL AND latency_ms >= 0
                    ORDER BY occurred_at DESC
                    LIMIT 600
                    """
                ).fetchall()
                for lr in lat_rows:
                    iid = lr["integration_id"]
                    if not iid:
                        continue
                    bucket = latency_index.setdefault(iid, [])
                    if len(bucket) < 16:
                        try:
                            bucket.append(int(round(float(lr["latency_ms"]))))
                        except (TypeError, ValueError):
                            pass
                for iid in latency_index:
                    latency_index[iid].reverse()
            except Exception:
                logging.getLogger(__name__).debug("Suppressed latency history lookup", exc_info=True)

            results = []
            for r in rows:
                row_dict = dict(r)
                row_dict["masked_credentials"] = cred_index.get(row_dict["id"], {})
                hydrated = self._hydrate_integration(row_dict)
                hist = latency_index.get(row_dict["id"], [])
                hydrated["latency_history"] = hist
                if hist:
                    hydrated["last_latency_ms"] = hist[-1]
                if workspace_id is not None:
                    ws = (hydrated.get("workspace_id") or "default").lower()
                    if hydrated.get("scope") != "global" and ws != workspace_id.lower():
                        continue
                results.append(hydrated)
            return results

    def get_integration(self, integration_id: str) -> dict[str, Any] | None:
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            r = conn.execute("SELECT i.*, v.last_success_at AS verified_success_at, v.last_rotation_at, v.latency_ms FROM integrations i LEFT JOIN integration_verification v ON v.profile_id=i.id WHERE i.id = ?", (integration_id,)).fetchone()
            if not r:
                return None
            row_dict = dict(r)
            cred_rows = conn.execute(
                "SELECT field_key, masked_value FROM encrypted_credentials WHERE integration_id = ?",
                (integration_id,)
            ).fetchall()
            row_dict["masked_credentials"] = {c["field_key"]: c["masked_value"] for c in cred_rows}
            return self._hydrate_integration(row_dict)

    def save_integration(
        self,
        provider_id: str,
        display_name: str | None = None,
        credentials: dict[str, str] | None = None,
        endpoint_url: str | None = None,
        config: dict[str, Any] | None = None,
        integration_id: str | None = None,
        enabled: bool = True,
        actor: str = "operator",
        workspace_id: str | None = None,
        scope: str | None = None,
        profile_id: str | None = None,
        capabilities: list[str] | None = None,
        management_source: str = "vault",
    ) -> dict[str, Any]:
        """Saves or updates a provider profile with encrypted credentials at rest.

        Empty/masked credential fields are ignored so a UI edit never erases a
        working secret; removal requires ``delete_credential``/``delete_integration``.
        Every mutation increments ``config_version`` so delayed test results from
        an older configuration are ignored.
        """
        canonical_pid = canonical_provider_id(provider_id)
        adapter = self.get_adapter(canonical_pid)
        if not adapter:
            raise ValueError(f"Unknown integration provider '{provider_id}'")

        display_name = (display_name or "").strip() or adapter.display_name
        clean_creds: dict[str, str] = {}
        for k, val in (credentials or {}).items():
            if not isinstance(val, str):
                continue
            sval = val.strip()
            if not sval:
                continue
            # Masked values echoed back by the UI are write-only placeholders.
            if "***" in sval or set(sval) == {"*"}:
                continue
            clean_creds[str(k)] = sval
        credentials = clean_creds
        iid = integration_id or f"int_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        config_obj = dict(config or {})
        scope_val = (scope or "global").strip().lower()
        if scope_val not in ("global", "workspace", "project"):
            scope_val = "workspace"
        ws_val = (workspace_id or "default").strip() or "default"
        if any(v and v.strip() and not _secret_input(v) for v in credentials.values()):
            raise ValueError("Masked credentials are not valid replacement values")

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

            caps_json = json.dumps(list(capabilities)) if capabilities is not None else None
            conn.row_factory = sqlite3.Row
            existing = conn.execute(
                "SELECT id, workspace_id, scope, profile_id, config_version, capabilities_json FROM integrations WHERE id = ?",
                (iid,),
            ).fetchone()
            if existing:
                if workspace_id is None and existing["workspace_id"]:
                    ws_val = existing["workspace_id"]
                if scope is None and existing["scope"]:
                    scope_val = existing["scope"]
                if profile_id is None:
                    profile_id = existing["profile_id"]
                if capabilities is None and existing["capabilities_json"]:
                    caps_json = existing["capabilities_json"]
                conn.execute(
                    """
                    UPDATE integrations
                    SET provider_id = ?, category = ?, display_name = ?, endpoint_url = ?, enabled = ?,
                        config_json = ?, workspace_id = ?, scope = ?, profile_id = ?, capabilities_json = ?,
                        management_source = ?, config_version = config_version + 1, updated_at = ?,
                        status = 'CONFIGURED', last_tested_at = NULL, last_error = NULL
                    WHERE id = ?
                    """,
                    (adapter.provider_id, adapter.category, display_name, endpoint_url, 1 if enabled else 0,
                     config_json, ws_val, scope_val, profile_id or iid, caps_json, management_source, now, iid)
                )
                version = int(existing["config_version"] or 1) + 1
            else:
                conn.execute(
                    """
                    INSERT INTO integrations (
                        id, provider_id, category, display_name, endpoint_url,
                        enabled, status, config_json, created_at, updated_at,
                        workspace_id, scope, profile_id, config_version, management_source, capabilities_json
                    ) VALUES (?, ?, ?, ?, ?, ?, 'CONFIGURED', ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (iid, adapter.provider_id, adapter.category, display_name, endpoint_url, 1 if enabled else 0,
                     config_json, now, now, ws_val, scope_val, profile_id or iid, management_source, caps_json)
                )
                version = 1

            if existing:
                conn.execute("UPDATE integration_verification SET latency_ms=NULL WHERE profile_id=?", (iid,))
            # Store credentials encrypted; empty/masked values never reach here.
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
            if credentials:
                # A new credential must never inherit a previous verification.
                conn.execute(
                    """
                    UPDATE integrations
                    SET status = 'CONFIGURED', last_tested_at = NULL, last_error = '',
                        last_success_at = NULL, last_failure_at = NULL, last_latency_ms = NULL
                    WHERE id = ?
                    """,
                    (iid,)
                )

            conn.commit()

        self._invalidate_provider_cache(adapter.provider_id)

        try:
            from core.audit import AuditLog
            audit = AuditLog()
            audit.record(
                "integration.save", iid, "SUCCESS",
                f"Configured {adapter.display_name} ({adapter.provider_id}) v{version}; "
                f"workspace={ws_val}; scope={scope_val}; source={management_source}",
                actor=actor,
            )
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
                """UPDATE integrations SET updated_at=?, config_version=config_version+1, status='CONFIGURED',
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
        unavailable = sum(1 for i in configured if i.get("status") in ("UNREACHABLE", "ERROR", "FAILED", "DEGRADED") and i.get("enabled"))
        disabled = sum(1 for i in configured if not i.get("enabled"))
        attention = auth_failures + rate_limited + unavailable
        unconfigured = max(0, total_supported - total_configured)
        configured_ids = {str(i.get("provider_id", "")).lower() for i in configured}
        keyless_unconfigured = sum(
            1 for pid in KEYLESS_PROVIDER_IDS
            if pid in self._adapters and pid not in configured_ids
        )
        keyed_unconfigured = sum(
            1 for pid in self._adapters
            if pid not in KEYLESS_PROVIDER_IDS and pid not in configured_ids
        )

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
            "keyless_supported": len([p for p in KEYLESS_PROVIDER_IDS if p in self._adapters]),
            "keyless_unconfigured": keyless_unconfigured,
            "keyed_unconfigured": keyed_unconfigured,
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

    async def _call_adapter_test_with_retry(
        self,
        adapter: BaseIntegrationAdapter,
        provider_id: str,
        creds: dict[str, str],
        endpoint: str | None,
        configured_model: str | None = None,
        *,
        timeout_seconds: float = 12.0,
        max_retries: int = 2,
    ) -> dict[str, Any]:
        """Call an adapter test with bounded retries, timeout and circuit breaker.

        Transient statuses (UNREACHABLE, RATE_LIMITED) are retried up to
        ``max_retries`` times with a short backoff. Non-idempotent-looking
        failures (AUTHENTICATION_FAILED, NOT_CONFIGURED) are not retried.
        The circuit breaker short-circuits once it is open.
        """
        breaker = self._circuit_breaker_for(provider_id)
        if not breaker.allow_request():
            return {
                "success": False,
                "status": "RATE_LIMITED",
                "message": f"Circuit breaker open for provider {provider_id}; test skipped.",
                "latency_ms": None,
            }

        transient = {"UNREACHABLE", "RATE_LIMITED", "ERROR"}
        last_res: dict[str, Any] | None = None
        attempt = 0
        max_attempts = max(1, int(max_retries)) + 1

        while attempt < max_attempts:
            attempt += 1
            try:
                if provider_id == "ollama":
                    raw_res = await asyncio.wait_for(
                        adapter.test_connection(creds, endpoint_url=endpoint, configured_model=configured_model),
                        timeout=timeout_seconds,
                    )
                else:
                    raw_res = await asyncio.wait_for(
                        adapter.test_connection(creds, endpoint_url=endpoint),
                        timeout=timeout_seconds,
                    )
            except asyncio.TimeoutError:
                last_res = {
                    "success": False,
                    "status": "UNREACHABLE",
                    "message": f"Provider {provider_id} timed out after {timeout_seconds}s.",
                    "latency_ms": None,
                }
            except Exception as exc:
                last_res = {
                    "success": False,
                    "status": "UNREACHABLE",
                    "message": safe_error(f"Provider {provider_id} check failed.", exc),
                    "latency_ms": None,
                }
            else:
                last_res = normalize_health_result(raw_res)

            status = str(last_res.get("status", "")).upper()
            if status not in transient or attempt >= max_attempts:
                break
            # Short bounded backoff before retrying a transient failure.
            await asyncio.sleep(0.25 * attempt)

        status = str(last_res.get("status", "FAILED")).upper() if last_res else "FAILED"
        if status == "CONNECTED":
            breaker.record_success()
        else:
            breaker.record_failure()
        return last_res or {"success": False, "status": "FAILED", "message": "Test produced no result.", "latency_ms": None}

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
        configured_model = (integ.get("config") or {}).get("default_model")

        res = await self._call_adapter_test_with_retry(
            adapter,
            integ["provider_id"],
            creds,
            endpoint,
            configured_model=configured_model,
        )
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

        # Record a usage event for diagnostics / health history.
        try:
            with db.get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO provider_usage_events
                        (provider_id, integration_id, workspace_id, operation, success, status,
                         latency_ms, config_version, occurred_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        integ.get("provider_id"),
                        integration_id,
                        integ.get("workspace_id") or "default",
                        "test_connection",
                        1 if res.get("success") else 0,
                        new_status,
                        res.get("latency_ms"),
                        int(integ.get("config_version") or 1),
                        now,
                    ),
                )
                conn.commit()
        except Exception:
            logging.getLogger(__name__).debug("Suppressed usage-event write exception", exc_info=True)

        res["integration_id"] = integration_id
        res["checked_at"] = now
        res["provider_id"] = integ.get("provider_id")
        res["config_version"] = int(integ.get("config_version") or 1)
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
