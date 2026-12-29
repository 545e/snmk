"""Tests for the Integration Health Center (five-condition truthful statuses)."""

import asyncio

from fastapi.testclient import TestClient

from core.health_center import (
    AUTHENTICATION_FAILED,
    DEGRADED,
    FAILED,
    HEALTHY,
    NOT_CONFIGURED,
    NOT_INSTALLED,
    NOT_TESTED,
    collect_integration_health,
)
from web.server import app


def _collect(**overrides):
    defaults = dict(
        tool_inventory=lambda: {
            "nmap": {"name": "Nmap", "installed": True, "version": "7.80"},
            "zap": {"name": "OWASP ZAP", "installed": False},
        },
        configured_integrations=lambda: [
            {"display_name": "VirusTotal", "provider_id": "virustotal", "category": "threat_intel", "status": "CONNECTED"},
            {"display_name": "OpenAI Key", "provider_id": "openai", "category": "ai", "status": "AUTHENTICATION_FAILED"},
            {"display_name": "Splunk", "provider_id": "splunk", "category": "siem", "status": ""},
        ],
        ai_agents=lambda: [
            {"name": "Primary LLM", "provider": "openai", "connection_status": "CONNECTED", "enabled": True},
            {"name": "Broken LLM", "provider": "anthropic", "connection_status": "INVALID_KEY", "enabled": True},
        ],
        database_health=lambda: {"status": "healthy", "integrity": "ok", "database_path": "test.db"},
        agent_summary=lambda: {"total_discovered": 94},
    )
    defaults.update(overrides)
    return asyncio.run(collect_integration_health(**defaults))


def _by_name(result, name):
    return next(c for c in result["components"] if c["name"] == name)


def test_tool_status_reflects_installation():
    result = _collect()
    assert _by_name(result, "Nmap")["status"] == NOT_TESTED
    assert _by_name(result, "Nmap")["version"] == "7.80"
    assert _by_name(result, "OWASP ZAP")["status"] == NOT_INSTALLED

    inventory = {c["name"]: c for c in result["components"]}
    assert inventory["Nmap"]["executable"] is None
    assert inventory["Nmap"]["valid_output"] is None, "presence is not proof of valid output"


def test_degraded_provider_is_not_reported_not_tested():
    result = _collect(configured_integrations=lambda: [
        {"display_name": "Cloudflare Service Health", "provider_id": "cloudflare_status",
         "category": "security_tooling", "status": "DEGRADED", "enabled": 1},
    ])
    comp = _by_name(result, "Cloudflare Service Health")
    assert comp["status"] == DEGRADED
    assert comp["reachable"] is True


def test_integration_statuses_are_truthful():
    result = _collect()
    assert _by_name(result, "VirusTotal")["status"] == HEALTHY
    assert _by_name(result, "OpenAI Key")["status"] == AUTHENTICATION_FAILED
    assert _by_name(result, "Splunk")["status"] == NOT_TESTED


def test_ai_provider_statuses():
    result = _collect()
    assert _by_name(result, "Primary LLM")["status"] == HEALTHY
    assert _by_name(result, "Broken LLM")["status"] == AUTHENTICATION_FAILED


def test_database_failure_is_reported():
    result = _collect(database_health=lambda: {"status": "unhealthy", "integrity": "corrupt"})
    database = _by_name(result, "SQLite database")
    assert database["status"] == FAILED
    assert database["valid_output"] is False


def test_waf_is_not_configured_without_a_provider():
    result = _collect()
    assert _by_name(result, "WAF provider")["status"] == NOT_CONFIGURED


def test_broken_dependency_is_reported_not_hidden():
    def exploding():
        raise RuntimeError("registry down")

    result = _collect(configured_integrations=exploding)
    assert _by_name(result, "Integration registry")["status"] == FAILED
    assert "registry down" not in str(result["components"]), "internal details must be sanitized"


def test_summary_counts():
    result = _collect()
    summary = result["summary"]
    assert summary["total"] == len(result["components"])
    assert summary["healthy"] >= 3
    assert summary["needs_attention"] >= 2
    assert sum(summary["by_status"].values()) == summary["total"]


def test_health_center_endpoint(monkeypatch):
    import importlib

    health_center = importlib.import_module("core.health_center")

    async def fake_collect(**kwargs):
        return {"success": True, "summary": {"total": 1}, "components": []}

    monkeypatch.setattr(health_center, "collect_integration_health", fake_collect)
    response = TestClient(app).get("/api/integrations/health-center")
    assert response.status_code == 200
    assert response.json()["success"] is True


def test_provider_failures_do_not_expose_secrets_or_claim_success():
    secret = "synthetic-provider-secret"
    result = _collect(configured_integrations=lambda: [
        {"display_name": "Unreachable", "status": "UNREACHABLE", "last_error": secret,
         "last_tested_at": "2026-01-01T12:00:00+00:00"},
        {"display_name": "Disabled", "enabled": 0, "status": "CONNECTED"},
    ], ai_agents=lambda: [{"name": "Disabled AI", "enabled": 0, "connection_status": "CONNECTED"}])
    item = _by_name(result, "Unreachable")
    assert item["status"] == FAILED
    assert item["last_success"] is None
    assert item["last_tested"] == "2026-01-01T12:00:00+00:00"
    assert item["reachable"] is False and item["authenticated"] is None
    assert secret not in str(result)
    assert _by_name(result, "Disabled")["status"] == NOT_TESTED
    assert _by_name(result, "Disabled AI")["status"] == NOT_TESTED


def test_liveness_does_not_claim_full_database_integrity():
    result = _collect(database_health=lambda: {"status": "healthy", "integrity": "ok",
                                                "integrity_checked": False})
    assert _by_name(result, "SQLite database")["valid_output"] is None
    assert _by_name(result, "AI agent workforce")["status"] == NOT_TESTED
    deep = _collect(database_health=lambda: {"status": "healthy", "integrity": "ok",
                                              "integrity_checked": True})
    assert _by_name(deep, "SQLite database")["valid_output"] is True
