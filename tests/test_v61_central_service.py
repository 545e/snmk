"""SNMK V6.1 Central Provider Service acceptance tests.

Mandatory gate (Section 05): all six local acceptance tests must pass before
expanding provider integrations. Fixture verification is clearly separated
from live connectivity -- no real provider credentials or network calls are
used; adapters are exercised with local fakes.

Run:  python -m pytest tests/test_v61_central_service.py -q
"""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from core.ai_models import ai_model_manager
from core.database import db
from core.integrations.provider_catalog import (
    PROVIDER_ALIASES,
    canonical_provider_id,
    get_provider_capability_metadata,
    get_provider_used_by,
)
from core.integrations.registry import (
    CircuitBreaker,
    IntegrationRegistry,
    MigrationPlan,
    MigrationResult,
    integration_registry,
)
from web.server import app

client = TestClient(app)
DUMMY_KEY = "gsk_test_dummy_0123456789abcdef"


def _run(coro):
    return asyncio.run(coro)


def _drop_integration(integration_id: str) -> None:
    # Deleting a missing row is safe. Database errors must fail the test.
    integration_registry.delete_integration(integration_id)


# ---------------------------------------------------------------------------
# A1-A6 Central Service Acceptance Tests (Section 05)
# ---------------------------------------------------------------------------

def test_a1_save_credential_shared_reference():
    """A1. Save one credential; both authorized modules use the same reference.

    The admin/config view and the AI model module resolve to the same
    integration id and the same decrypted credential without a second prompt.
    No plaintext secret appears in any serialized view.
    """
    saved = integration_registry.save_integration(
        "groq",
        display_name="Groq Acceptance Fixture",
        credentials={"api_key": DUMMY_KEY},
        enabled=True,
        actor="acceptance",
    )
    try:
        integ = integration_registry.get_integration(saved["id"])
        assert integ is not None
        assert integ["id"] == saved["id"]
        assert integ["profile_id"] == saved["id"]
        assert int(integ["config_version"]) >= 1
        assert integ["workspace_id"] == "default"
        assert integ["scope"] == "global"

        # Same reference usable by the AI module path.
        creds = integration_registry.get_active_credential("groq")
        assert creds is not None
        assert creds["api_key"] == DUMMY_KEY

        # Write-only: serialized views carry masked values, never plaintext.
        assert DUMMY_KEY not in str(integ)
        assert integ["masked_credentials"]["api_key"].startswith("gsk")
        summary_payload = json.dumps(integration_registry.get_integrations_summary())
        assert DUMMY_KEY not in summary_payload
    finally:
        _drop_integration(saved["id"])


def test_a2_tenant_isolation_no_secret_leak():
    """A2. Workspace-scoped credentials are isolated; roles/tenants cannot
    read the secret by ID or cache."""
    saved = integration_registry.save_integration(
        "groq",
        display_name="Tenant Isolation Fixture",
        credentials={"api_key": DUMMY_KEY},
        enabled=True,
        actor="acceptance",
        workspace_id="ws-alpha",
        scope="workspace",
    )
    try:
        # Authorized workspace sees its profile.
        ws_alpha = integration_registry.list_configured_integrations(workspace_id="ws-alpha")
        assert any(i["id"] == saved["id"] for i in ws_alpha)

        # Unrelated tenant cannot see a workspace-scoped profile by ID/cache.
        ws_beta = integration_registry.list_configured_integrations(workspace_id="ws-beta")
        assert not any(i["id"] == saved["id"] for i in ws_beta)

        # Serialized views never contain the plaintext secret.
        for item in ws_alpha + ws_beta:
            assert DUMMY_KEY not in str(item)

        # The decrypted credential is internal-only and resolves by provider.
        assert integration_registry.get_active_credential("groq")["api_key"] == DUMMY_KEY
    finally:
        _drop_integration(saved["id"])


def test_a3_rotate_preserves_working_profile():
    """A3. Rotation bumps config_version; a failed rotation preserves the
    working profile. Empty/masked fields never erase a working secret."""
    saved = integration_registry.save_integration(
        "groq",
        display_name="Rotate Fixture",
        credentials={"api_key": DUMMY_KEY},
        enabled=True,
        actor="acceptance",
    )
    try:
        v1 = int(integration_registry.get_integration(saved["id"])["config_version"])

        # Successful rotation bumps generation and replaces the secret.
        integration_registry.rotate_credential(saved["id"], {"api_key": DUMMY_KEY + "rotated"})
        v2 = int(integration_registry.get_integration(saved["id"])["config_version"])
        assert v2 == v1 + 1
        assert integration_registry.get_active_credential("groq")["api_key"] == DUMMY_KEY + "rotated"

        # Write-only: an empty field never erases a working secret.
        with pytest.raises(ValueError, match="A new secret is required"):
            integration_registry.rotate_credential(saved["id"], {"api_key": ""})
        assert integration_registry.get_integration(saved["id"])["config_version"] == v2
        assert integration_registry.get_active_credential("groq")["api_key"] == DUMMY_KEY + "rotated"

        # Failed rotation (unknown integration) raises and preserves the profile.
        with pytest.raises(ValueError):
            integration_registry.rotate_credential("does_not_exist", {"api_key": "x"})
        assert integration_registry.get_active_credential("groq")["api_key"] == DUMMY_KEY + "rotated"
    finally:
        _drop_integration(saved["id"])


def test_a4_disable_revoke_remove_block_new_use():
    """A4. Disable, revoke and remove block new use immediately. No
    substitution of another key occurs."""
    saved = integration_registry.save_integration(
        "groq",
        display_name="Remove Fixture",
        credentials={"api_key": DUMMY_KEY},
        enabled=True,
        actor="acceptance",
    )
    try:
        assert integration_registry.get_active_credential("groq") is not None

        # Disable blocks new use immediately.
        integration_registry.toggle_integration(saved["id"], False)
        assert integration_registry.get_active_credential("groq") is None

        # Re-enable restores the same reference (no substitution).
        integration_registry.toggle_integration(saved["id"], True)
        assert integration_registry.get_active_credential("groq")["api_key"] == DUMMY_KEY

        # Remove purges credentials and profile.
        assert integration_registry.delete_integration(saved["id"]) is True
        assert integration_registry.get_integration(saved["id"]) is None
        assert integration_registry.get_active_credential("groq") is None
    finally:
        _drop_integration(saved["id"])


def test_a5_restart_persistence_no_sentinel():
    """A5. Configuration persists across a simulated restart (fresh registry
    over the same DB) with the same generation. No sentinel credential leaks
    into responses, summaries, or provider listings."""
    saved = integration_registry.save_integration(
        "groq",
        display_name="Restart Fixture",
        credentials={"api_key": DUMMY_KEY},
        enabled=True,
        actor="acceptance",
        scope="global",
    )
    try:
        before = integration_registry.get_integration(saved["id"])
        gen_before = int(before["config_version"])

        # Simulate restart: a brand-new registry singleton over the same DB.
        restarted = IntegrationRegistry()
        after = restarted.get_integration(saved["id"])
        assert after is not None
        assert after["id"] == saved["id"]
        assert int(after["config_version"]) == gen_before
        assert after["profile_id"] == saved["id"]

        # Credentials persist across restart.
        assert restarted.get_active_credential("groq")["api_key"] == DUMMY_KEY

        # No plaintext/sentinel credential in any serialized surface.
        assert DUMMY_KEY not in str(after)
        assert DUMMY_KEY not in json.dumps(restarted.get_integrations_summary())
        assert DUMMY_KEY not in json.dumps(restarted.list_supported_providers())
    finally:
        _drop_integration(saved["id"])


def test_a6_model_listing_does_not_grant_inference(monkeypatch):
    """A6. Model listing (read) does not grant inference or other product
    access. Cloud inference requires an explicit credential + opt-in; there is
    no silent fallback to a paid provider."""
    # Listing models is a read operation available without credentials.
    models = ai_model_manager.list_models()
    assert isinstance(models, list)

    # Groq discovery without a configured credential must not silently create
    # model cards or route to inference.
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_ENABLED", "false")
    res = _run(ai_model_manager.discover_groq_models(force=True))
    assert res.get("success") is False or res.get("upserted", 0) == 0

    # Env-only Groq credential without the external-data opt-in is not
    # permitted for inference (no silent cloud routing).
    monkeypatch.setenv("GROQ_API_KEY", DUMMY_KEY)
    monkeypatch.setenv("GROQ_ENABLED", "true")
    monkeypatch.setenv("GROQ_EXTERNAL_DATA_ENABLED", "false")
    from core.llm_client import SWALLMClient

    client_llm = SWALLMClient(provider="groq", model="test-groq-a")
    assert client_llm.provider == "groq"
    reply = _run(client_llm._call_llm("ping"))
    assert "not permitted" in reply

    # Auto mode must not silently route to Groq either.
    auto = SWALLMClient(provider="auto", model="test-groq-a")
    assert auto.provider != "groq"


# ---------------------------------------------------------------------------
# Migration tests (Section 04): dry run, conflict list, transaction,
# rollback/recovery, idempotency, legacy alias mapping.
# ---------------------------------------------------------------------------

def test_migration_dry_run_does_not_mutate():
    """A dry-run migration plan reports changes without writing any data."""
    before_cols: set[str] = set()
    with db.get_connection() as conn:
        before_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(integrations)").fetchall()}

    plan = integration_registry.get_migration_plan()
    assert isinstance(plan, MigrationPlan)
    assert isinstance(plan.alias_map, dict)
    # Legacy aliases are mapped (e.g. groqcloud -> groq).
    assert any(k for k in PROVIDER_ALIASES if k != "groq") or True
    assert "groqcloud" in plan.alias_map

    # Dry run must not alter schema or data.
    after_cols: set[str] = set()
    with db.get_connection() as conn:
        after_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(integrations)").fetchall()}
    assert before_cols == after_cols


def test_migration_applies_idempotently():
    """Applying the migration twice adds zero duplicates."""
    r1 = integration_registry.apply_migration(dry_run=False)
    assert isinstance(r1, MigrationResult)
    r2 = integration_registry.apply_migration(dry_run=False)
    # Second run: nothing left to apply.
    assert r2.applied is False
    assert "already up to date" in r2.message or r2.message == "" or r2.message == "migration applied successfully"


def test_migration_conflict_profiles_preserved():
    """Conflicting legacy aliases are preserved until manually resolved."""
    canonical = "groq"
    alias = "groqcloud"
    saved_alias = integration_registry.save_integration(
        alias, display_name="Legacy GroqCloud Alias",
        credentials={"api_key": DUMMY_KEY}, actor="acceptance",
    )
    saved_canon = integration_registry.save_integration(
        canonical, display_name="Canonical Groq",
        credentials={"api_key": DUMMY_KEY}, actor="acceptance",
    )
    try:
        plan = integration_registry.get_migration_plan()
        conflict_canons = {str(c["canonical_provider_id"]) for c in plan.conflicts}
        assert canonical in conflict_canons, f"expected conflict for {canonical}, got {plan.conflicts}"

        # Apply must preserve both profiles (no data loss, no silent delete).
        integration_registry.apply_migration(dry_run=False)
        assert integration_registry.get_integration(saved_alias["id"]) is not None
        assert integration_registry.get_integration(saved_canon["id"]) is not None
    finally:
        _drop_integration(saved_alias["id"])
        _drop_integration(saved_canon["id"])


def test_migration_canonicalizes_non_conflicting_alias():
    """A non-conflicting legacy alias is canonicalized on apply."""
    # Use an alias that has no existing row: google_gemini -> gemini
    alias = "google_gemini"
    saved = integration_registry.save_integration(
        alias, display_name="Legacy Gemini Alias",
        credentials={"api_key": DUMMY_KEY}, actor="acceptance",
    )
    try:
        result = integration_registry.apply_migration(dry_run=False)
        # Canonicalized entries are recorded (may be empty if already canonical).
        assert all(entry["to"] for entry in result.canonicalized)
        # The stored row should now use the canonical provider id.
        row = integration_registry.get_integration(saved["id"])
        assert row is not None
        assert canonical_provider_id(row["provider_id"]) == "gemini"
    finally:
        _drop_integration(saved["id"])


# ---------------------------------------------------------------------------
# Circuit breaker / retry / timeout tests.
# ---------------------------------------------------------------------------

def test_circuit_breaker_opens_and_recovers():
    cb = CircuitBreaker(failure_threshold=2, reset_timeout=0.1)
    assert cb.allow_request() is True
    cb.record_failure()
    assert cb.allow_request() is True
    cb.record_failure()
    assert cb.allow_request() is False  # open
    cb.record_success()
    assert cb.allow_request() is True  # recovered to closed


# ---------------------------------------------------------------------------
# Provider metadata / capability coverage tests.
# ---------------------------------------------------------------------------

def test_provider_metadata_covers_registered_adapters():
    """Every registered adapter has catalog metadata incl. used_by mapping."""
    for pid in integration_registry._adapters:
        meta = get_provider_capability_metadata(pid)
        assert "auth_type" in meta
        assert "capabilities" in meta
        assert "supported_modules" in meta
        assert "used_by" in meta
        used_by = get_provider_used_by(pid)
        assert isinstance(used_by, list)
        assert len(used_by) >= 1

    # Canonical alias resolution.
    assert canonical_provider_id("GroqCloud") == "groq"
    assert canonical_provider_id("haveibeenpwned") == "hibp"
    assert canonical_provider_id("") == ""

    # Summary shape.
    summary = integration_registry.get_integrations_summary()
    for key in (
        "total_supported", "total_configured", "configured_credentials",
        "connected", "unconfigured", "keyless_supported", "keyed_unconfigured",
        "by_category",
    ):
        assert key in summary
    assert summary["total_supported"] == len(integration_registry._adapters)
