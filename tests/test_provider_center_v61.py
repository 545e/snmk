"""Offline checks for profile edits and asynchronous verification."""
import asyncio
import sqlite3
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from core.credentials import CredentialManager
from core.integrations import registry as module


@pytest.fixture()
def registry(tmp_path, monkeypatch):
    @contextmanager
    def connection():
        conn = sqlite3.connect(tmp_path / "verification.db")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    monkeypatch.setattr(module, "db", SimpleNamespace(get_connection=connection))
    monkeypatch.setattr(module, "credentials_vault", CredentialManager(master_key=b"fixture-only"))
    monkeypatch.setattr("core.audit.AuditLog.record", lambda *a, **kw: None)
    registry = module.IntegrationRegistry()
    # Exercise profile counts and bulk checks in isolation, without live keyless probes.
    for row in registry.list_configured_integrations():
        assert row["provider_id"] in module.KEYLESS_PROVIDER_IDS
        registry.delete_integration(row["id"])
    return registry


def save(r):
    return r.save_integration("openai", credentials={"api_key": "test-credential-sentinel"})["id"]


def test_no_secret_in_inventory_and_idempotent_schema(registry):
    i = save(registry)
    registry._ensure_tables()
    rows = registry.list_configured_integrations()
    assert len(rows) == 1 and rows[0]["id"] == i
    assert "test-credential-sentinel" not in str(rows)
    assert "ciphertext_b64" not in str(rows)


@pytest.mark.parametrize("value", ["", " ", "***", "abc***def", "••••••"])
def test_reject_placeholder_rotation(registry, value):
    i = save(registry)
    with pytest.raises(ValueError):
        registry.rotate_credential(i, {"api_key": value})
    assert registry._get_decrypted_credentials(i)["api_key"] == "test-credential-sentinel"


@pytest.mark.parametrize("change", ["rotate", "disable", "delete", "edit"])
def test_inflight_check_cannot_resurrect_profile(registry, change):
    i = save(registry)

    async def probe(*args, **kwargs):
        if change == "rotate":
            registry.rotate_credential(i, {"api_key": "fixture-replacement"})
        elif change == "disable":
            registry.toggle_integration(i, False)
        elif change == "delete":
            registry.delete_integration(i)
        else:
            registry.save_integration("openai", integration_id=i, display_name="renamed")
        return {"success": True, "latency_ms": 11}

    registry.get_adapter("openai").test_connection = probe
    assert asyncio.run(registry.test_integration(i))["status"] == "STALE"
    row = registry.get_integration(i)
    assert not row or (not row["last_tested_at"] and row["status"] != "CONNECTED")


def test_last_success_is_historical_after_rotation(registry):
    i = save(registry)
    registry.get_adapter("openai").test_connection = AsyncMock(return_value={"success": True, "latency_ms": 22})
    verified = asyncio.run(registry.test_integration(i))
    assert registry.get_integration(i)["latency_ms"] == 22
    updated = registry.rotate_credential(i, {"api_key": "fixture-new"})
    assert updated["last_success_at"] == verified["checked_at"]
    assert updated["last_rotation_at"] and not updated["last_tested_at"]
    assert updated["status"] == "CONFIGURED" and updated["latency_ms"] is None


def test_bulk_check_avoids_disabled_and_unapproved_calls(registry):
    i = save(registry)
    registry.toggle_integration(i, False)
    registry.save_integration("anthropic", credentials={"api_key": "test-only"})
    for provider in ["openai", "anthropic"]:
        registry.get_adapter(provider).test_connection = AsyncMock(side_effect=AssertionError())
    result = asyncio.run(registry.test_all_integrations())
    assert result["total"] == result["skipped"] == 2
    assert result["passed"] == result["failed"] == 0
    for provider in ["openai", "anthropic"]:
        registry.get_adapter(provider).test_connection.assert_not_called()


def test_default_and_secret_write_roll_back_together(registry, monkeypatch):
    old = registry.save_integration("openai", config={"is_default": True})
    def fail(*args):
        raise RuntimeError("simulated vault outage")
    monkeypatch.setattr(module.credentials_vault, "encrypt", fail)
    with pytest.raises(RuntimeError):
        registry.save_integration("openai", config={"is_default": True}, credentials={"api_key":"test-only"})
    assert registry.get_integration(old["id"])["config"]["is_default"]
    assert len(registry.list_configured_integrations()) == 1


def test_restricted_save_never_becomes_global():
    from web.server import IntegrationCreateRequest
    for scope in ("workspace", "project"):
        with pytest.raises(ValidationError):
            IntegrationCreateRequest(provider_id="openai", scope=scope)
