"""
Tests for the controlled Hydra adapter: refusals, plan validation, honest
availability and the absence of clear-text credentials.
"""

import asyncio

import pytest
from fastapi.testclient import TestClient

from core.hydra_engine import HydraEngine, HydraError
from web.server import app

client = TestClient(app)

BASE = dict(
    target="10.10.10.5",
    service="ssh",
    username="audit_test_account",
    passwords=["lab-pass-1", "lab-pass-2"],
    wait_seconds=5,
)


def test_plan_refuses_without_authorization():
    plan = HydraEngine.build_plan(**BASE, authorized=False)
    assert plan["executable"] is False
    assert any("authorization" in reason.lower() for reason in plan["refusal_reasons"])


def test_plan_refuses_non_lab_target(monkeypatch):
    from core.scope_policy import scope_policy

    monkeypatch.setattr(scope_policy, "is_lab_target", lambda target: False)
    monkeypatch.setattr(scope_policy, "is_lab_authorized", lambda target: False)
    plan = HydraEngine.build_plan(**BASE, authorized=True)
    assert plan["executable"] is False
    assert any("lab target" in reason.lower() for reason in plan["refusal_reasons"])


def test_plan_rejects_unsafe_service_and_short_wait():
    plan = HydraBase = HydraEngine.build_plan(
        target="10.10.10.5", service="rdp", username="u", passwords=["x"],
        authorized=True, wait_seconds=1,
    )
    assert plan["executable"] is False
    joined = " ".join(plan["refusal_reasons"]).lower()
    assert "service must be one of" in joined
    assert "at least 3s" in joined


def test_plan_accepts_authorized_lab(monkeypatch):
    from core.scope_policy import scope_policy

    monkeypatch.setattr(scope_policy, "is_lab_target", lambda target: True)
    monkeypatch.setattr(scope_policy, "is_lab_authorized", lambda target: True)
    plan = HydraEngine.build_plan(**BASE, authorized=True)
    assert plan["executable"] is True
    assert plan["refusal_reasons"] == []
    assert plan["password_count"] == 2


def test_run_refuses_unauthorized():
    with pytest.raises(HydraError):
        asyncio.run(HydraEngine.run_audit(**BASE, authorized=False))


def test_run_is_unavailable_without_binary(monkeypatch):
    from core.scope_policy import scope_policy

    monkeypatch.setattr(scope_policy, "is_lab_target", lambda target: True)
    monkeypatch.setattr(scope_policy, "is_lab_authorized", lambda target: True)
    monkeypatch.setattr(HydraEngine, "find_binary", staticmethod(lambda: None))
    job = asyncio.run(HydraEngine.run_audit(**BASE, authorized=True))
    assert job["status"] == "UNAVAILABLE"
    assert job["found"] is False
    assert "not installed" in job["message"].lower()


def test_api_plan_endpoint():
    response = client.post("/api/hydra/plan", json={
        "target": "10.10.10.5", "service": "ssh", "username": "audit_test_account",
        "passwords": ["a", "b"], "authorized": False,
    })
    assert response.status_code == 200
    assert response.json()["executable"] is False

    status = client.get("/api/hydra/status")
    assert status.status_code == 200
    assert "execution_enabled" in status.json()
