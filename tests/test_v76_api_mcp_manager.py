"""SNMK V7.6 — Centralized API + MCP Integration Manager Automated Test Suite."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.integrations.mcp_client import (
    sanitize_mcp_text,
    validate_local_executable,
    validate_mcp_endpoint,
)
from core.integrations.v76_manager import V76IntegrationManager


def test_v76_provider_inventory_and_6d_status(tmp_path: Path):
    mgr = V76IntegrationManager(db_path=tmp_path / "v76.db")
    ov = mgr.get_overview("ws_test")
    assert ov["counts"]["total_providers"] >= 35
    assert ov["counts"]["mcp_supported"] >= 5
    assert ov["counts"]["oauth_supported"] >= 5

    openai = mgr.get_provider_detail("openai", "ws_test")
    assert openai is not None
    assert set(openai["dimensions"].keys()) == {
        "configuration",
        "authentication",
        "connection",
        "capability",
        "subscription",
        "provider_health",
    }
    assert len(openai["registration"]["steps"]) == 10
    assert openai["quota_cost"]["billable_tests_enabled"] is False
    assert openai["quota_cost"]["estimated_cost"] == "unknown"


def test_mcp_security_allowlist_tls_and_sanitization():
    ok_exec, _ = validate_local_executable("bash")
    assert ok_exec is False
    ok_rm, _ = validate_local_executable("powershell")
    assert ok_rm is False

    ok_http, _ = validate_mcp_endpoint("http://example.com/mcp")
    assert ok_http is False
    ok_https, _ = validate_mcp_endpoint("https://docs.mcp.cloudflare.com/mcp")
    assert ok_https is True
    ok_local, _ = validate_mcp_endpoint("http://127.0.0.1:11434", allow_localhost=True)
    assert ok_local is True

    cleaned = sanitize_mcp_text("<script>alert(1)</script>\x00hello")
    assert "<script>" not in cleaned
    assert "\x00" not in cleaned


def test_oauth_pkce_state_csrf_and_revocation(tmp_path: Path):
    mgr = V76IntegrationManager(db_path=tmp_path / "v76.db")
    started = mgr.start_oauth_pkce("ws_a", "azure", client_id="demo-client-id")
    assert started["ready"] is True
    assert "code_challenge=" in started["authorization_url"]
    assert "code_challenge_method=S256" in started["authorization_url"]

    # Wrong workspace or bad state must be rejected
    with pytest.raises(ValueError):
        mgr.validate_oauth_callback("ws_b", "azure", state=started["state"], code="abc")
    with pytest.raises(ValueError):
        mgr.validate_oauth_callback("ws_a", "azure", state="invalid-state", code="abc")

    # Valid callback succeeds once and cannot be replayed
    connected = mgr.validate_oauth_callback("ws_a", "azure", state=started["state"], code="auth-code-123")
    assert connected["status"] == "oauth_connected"
    with pytest.raises(ValueError):
        mgr.validate_oauth_callback("ws_a", "azure", state=started["state"], code="auth-code-123")

    # Revoke
    revoked = mgr.revoke_oauth("ws_a", "azure")
    assert revoked["status"] == "revoked"


def test_expiry_monitoring_workspace_isolation_and_audit_redaction(tmp_path: Path):
    mgr = V76IntegrationManager(db_path=tmp_path / "v76.db")

    # Unknown expiry initially
    pol0 = mgr.get_policy("ws_a", "virustotal")
    assert mgr.evaluate_expiry_state(pol0)["status"] == "unknown_expiry"

    # Expiring in 5 days with 14-day threshold -> expiring_soon
    soon = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    pol1 = mgr.update_expiry("ws_a", "virustotal", expires_at=soon, reminder_days=14)
    assert mgr.evaluate_expiry_state(pol1)["status"] == "expiring_soon"

    # Workspace B remains isolated
    pol_b = mgr.get_policy("ws_b", "virustotal")
    assert mgr.evaluate_expiry_state(pol_b)["status"] == "unknown_expiry"

    # Expired
    past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    pol2 = mgr.update_expiry("ws_a", "virustotal", expires_at=past, reminder_days=7)
    assert mgr.evaluate_expiry_state(pol2)["status"] == "expired"

    # Secret redaction in audit log
    mgr.record_audit(
        workspace_id="ws_a",
        provider_id="openai",
        method="api_key",
        action="test_secret_redaction",
        outcome="ok",
        details={"raw": "sk-proj-abcdefghijklmnopqrstuvwxyz123456"},
    )
    events = mgr.list_audit("ws_a", limit=5)
    assert events
    assert "abcdefghijklmnopqrstuvwxyz123456" not in str(events[0])


def test_fastapi_v76_endpoints_and_health_center_integration():
    from web.server import app
    from core.health_center_v74.registry import build_default_registry

    client = TestClient(app)
    r_ov = client.get("/api/integrations/v76/overview")
    assert r_ov.status_code == 200
    data = r_ov.json()
    assert data["counts"]["total_providers"] >= 35

    r_mcp = client.get("/api/integrations/v76/mcp/servers")
    assert r_mcp.status_code == 200
    assert len(r_mcp.json()["servers"]) >= 5

    r_det = client.get("/api/integrations/v76/providers/openai")
    assert r_det.status_code == 200
    assert r_det.json()["provider_id"] == "openai"

    r_hs = client.get("/api/integrations/v76/health-summary")
    assert r_hs.status_code == 200

    # Unapproved MCP server rejected cleanly
    r_bad = client.post("/api/integrations/v76/mcp/nonexistent_provider/connect", json={})
    assert r_bad.status_code == 400

    # Health Center V7.5 checks registered
    reg = build_default_registry()
    assert reg.get_check("providers.v76_mcp") is not None
    assert reg.get_check("providers.v76_expiry_oauth") is not None

    # V7.7+ 44-provider restoration + Approval Queue (includes local_security_headers)
    assert data["counts"]["total_providers"] == 44
    r_aq = client.get("/api/integrations/v76/approval-queue")
    assert r_aq.status_code == 200
    aq = r_aq.json()
    assert aq["total"] == 44
    assert aq["approval_required_count"] > 0
