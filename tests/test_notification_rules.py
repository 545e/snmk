"""
Tests for notification rules: validation, severity matching, mandatory
redaction of secrets/GPS, honest unconfigured state and the API.
"""

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from core.notification_rules import NotificationRuleError, notification_rules
from web.server import app

client = TestClient(app)


@pytest.fixture()
def cleanup_rules():
    created = []
    yield created
    for rule_id in created:
        notification_rules.delete_rule(rule_id)


def _create(**kwargs):
    rule = notification_rules.create_rule(**kwargs)
    return rule


def test_create_rule_validates_event_and_severity():
    with pytest.raises(NotificationRuleError):
        notification_rules.create_rule(name="bad", event_type="not_an_event")
    with pytest.raises(NotificationRuleError):
        notification_rules.create_rule(name="bad", event_type="critical_finding", min_severity="SEVERE")


def test_severity_matching(cleanup_rules):
    rule = _create(name="high-only", event_type="critical_finding", min_severity="HIGH")
    cleanup_rules.append(rule["id"])
    assert notification_rules.matching_rules("critical_finding", "MEDIUM") == []
    matched = notification_rules.matching_rules("critical_finding", "CRITICAL")
    assert any(r["id"] == rule["id"] for r in matched)
    assert notification_rules.matching_rules("scan_completed", "CRITICAL") == []


def test_dispatch_redacts_secrets_and_gps(monkeypatch, cleanup_rules):
    rule = _create(name="redaction", event_type="critical_finding", min_severity="INFO")
    cleanup_rules.append(rule["id"])
    monkeypatch.setattr(notification_rules, "slack_credentials", lambda: {"webhook_url": "https://hooks.slack.com/services/T/B/X"})

    captured = {}

    async def fake_send(credentials, title, severity, summary, payload_text):
        captured["summary"] = summary
        captured["payload"] = payload_text
        return "SENT", "ok"

    monkeypatch.setattr(notification_rules, "_send", fake_send)
    result = asyncio.run(notification_rules.dispatch(
        event_type="critical_finding", severity="CRITICAL",
        title="SQLi on login",
        summary="password=hunter2 and token=abcdef1234567890abcdef",
        context={
            "target": "https://app.example.com",
            "password": "hunter2",
            "api_key": "AKIAIOSFODNN7EXAMPLE",
            "gps": {"latitude": 51.5, "longitude": -0.12},
            "evidence": "raw request body with secrets",
            "nested": {"authorization": "Bearer supersecrettoken123"},
        },
    ))
    assert result["dispatched"] == 1
    combined = captured["summary"] + " " + captured["payload"]
    assert "hunter2" not in combined
    assert "AKIAIOSFODNN7EXAMPLE" not in combined
    assert "supersecrettoken123" not in combined
    assert "51.5" not in combined
    assert "raw request body" not in combined
    fenced = captured["payload"].split("```")[1]
    assert json.loads(fenced)["target"] == "https://app.example.com"


def test_dispatch_is_honest_when_slack_unconfigured(monkeypatch, cleanup_rules):
    rule = _create(name="unconfigured", event_type="scan_failed", min_severity="INFO")
    cleanup_rules.append(rule["id"])
    monkeypatch.setattr(notification_rules, "slack_credentials", lambda: None)
    result = asyncio.run(notification_rules.dispatch(
        event_type="scan_failed", severity="HIGH", title="Scan failed", summary="timeout",
    ))
    assert result["dispatched"] == 0
    assert result["configured"] is False


def test_api_rule_crud():
    events = client.get("/api/notifications/events")
    assert events.status_code == 200
    assert any(e["type"] == "critical_finding" for e in events.json()["events"])

    created = client.post("/api/notifications/rules", json={
        "name": "api-rule", "event_type": "high_finding", "min_severity": "HIGH",
    })
    assert created.status_code == 200
    rule_id = created.json()["id"]

    patched = client.patch(f"/api/notifications/rules/{rule_id}", json={"enabled": False})
    assert patched.status_code == 200
    assert patched.json()["enabled"] == 0

    deleted = client.delete(f"/api/notifications/rules/{rule_id}")
    assert deleted.json()["deleted"] is True

    invalid = client.post("/api/notifications/rules", json={"name": "x", "event_type": "nope"})
    assert invalid.status_code == 400
