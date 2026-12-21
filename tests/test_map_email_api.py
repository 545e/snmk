"""MAP Email API: local syntax only, no mail or provider calls."""
from starlette.testclient import TestClient

from web.server import app

client = TestClient(app)


def test_email_validate_is_local_and_no_store():
    response = client.post("/api/map/email/validate", json={"email": "User+tag@Example.com"})
    assert response.status_code == 200
    assert response.headers.get("cache-control", "").startswith("no-store")
    body = response.json()
    assert body["syntax_valid"] is True
    assert body["processes_locally"] is True
    assert body["normalized_domain"] == "example.com"
    # The full local part is never echoed back.
    assert "User+tag" not in response.text


def test_email_validate_rejects_extra_fields():
    response = client.post("/api/map/email/validate", json={"email": "a@b.com", "lookup": True})
    assert response.status_code == 422


def test_email_validate_reports_invalid_without_raising():
    response = client.post("/api/map/email/validate", json={"email": "not-an-address"})
    assert response.status_code == 200
    assert response.json()["syntax_valid"] is False


def test_account_email_state_is_honest_about_missing_mailbox():
    response = client.get("/api/map/email/me")
    assert response.status_code == 200
    body = response.json()
    assert body["registered_email_masked"] is None
    assert body["verification_status"] == "no_registered_email"
    assert body["verification_available"] is False
