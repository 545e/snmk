"""
Tests for the Bettercap lab-sensor API: credential redaction and honest
unconfigured state. No active modules are exposed.
"""

from fastapi.testclient import TestClient

from core.integrations.security_tooling import _redact_event
from web.server import app

client = TestClient(app)


def test_event_redaction_drops_credentials():
    event = {
        "client": "10.0.0.5",
        "username": "admin",
        "password": "hunter2",
        "header": "Authorization: Bearer abcdefghijklmnop",
        "url": "http://example.com/?token=abcdef1234567890abcdef",
        "nested": [{"secret_value": "s3cr3t", "note": "normal text"}],
    }
    redacted = _redact_event(event)
    serialized = str(redacted)
    assert "hunter2" not in serialized
    assert "abcdef1234567890abcdef" not in serialized
    assert "s3cr3t" not in serialized
    assert redacted["client"] == "10.0.0.5"
    assert redacted["nested"][0]["note"] == "normal text"


def test_status_never_claims_connected(monkeypatch):
    monkeypatch.delenv("BETTERCAP_ENDPOINT", raising=False)
    response = client.get("/api/bettercap/status")
    assert response.status_code == 200
    data = response.json()
    assert data["connected"] is False
    assert data["mode"] == "passive"


def test_events_require_configuration(monkeypatch):
    monkeypatch.delenv("BETTERCAP_ENDPOINT", raising=False)
    monkeypatch.delenv("BETTERCAP_USERNAME", raising=False)
    monkeypatch.delenv("BETTERCAP_PASSWORD", raising=False)

    from core.integrations.registry import integration_registry

    monkeypatch.setattr(integration_registry, "get_active_credential", lambda provider_id: None)
    response = client.get("/api/bettercap/events")
    assert response.status_code == 400
    assert "not configured" in response.json()["detail"].lower()
