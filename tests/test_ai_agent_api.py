"""Contract tests for the AI agent management API."""

from fastapi import HTTPException
from fastapi.testclient import TestClient

from web.ai_agent_api import _validate_agent_endpoint
from web.server import app

client = TestClient(app)


def test_fleet_status_is_a_single_source_of_truth():
    response = client.get("/api/ai-agents/fleet-status")
    assert response.status_code == 200
    body = response.json()
    assert isinstance(body["configured_agents"], int)
    assert isinstance(body["enabled_agents"], int)
    assert isinstance(body["connected_agents"], int)
    assert isinstance(body["providers"], list)
    assert isinstance(body["fleet"], dict)
    assert isinstance(body["fleet"].get("total_discovered", 0), int)


def test_test_connection_rejects_restricted_endpoint():
    response = client.post(
        "/api/ai-agents/test-connection",
        json={"provider": "openai", "api_key": "test-key", "base_url": "http://127.0.0.1:9/v1"},
    )
    assert response.status_code == 400
    assert "base_url" in response.json()["detail"]


def test_test_connection_rejects_embedded_credentials():
    response = client.post(
        "/api/ai-agents/test-connection",
        json={
            "provider": "openai",
            "api_key": "test-key",
            "base_url": "https://user:pass@api.openai.com/v1",
        },
    )
    assert response.status_code == 400


def test_self_hosted_provider_allows_private_endpoint():
    assert _validate_agent_endpoint("custom", "http://127.0.0.1:11434/") == "http://127.0.0.1:11434"


def test_endpoint_helper_rejects_non_http_scheme():
    try:
        _validate_agent_endpoint("custom", "file:///etc/passwd")
    except HTTPException as exc:
        assert exc.status_code == 400
    else:
        raise AssertionError("Non-http base_url should be rejected")
