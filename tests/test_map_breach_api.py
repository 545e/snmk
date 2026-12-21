"""MAP Breach Exposure API gates. No real provider traffic."""
import pytest
from starlette.testclient import TestClient

import web.map_breach_api as breach_api
from web.server import app

client = TestClient(app)


def test_status_is_redacted_and_makes_no_provider_call(monkeypatch):
    async def boom(*args, **kwargs):
        raise AssertionError("status must not call the provider")

    monkeypatch.setattr(breach_api, "fetch_public_catalogue", boom)
    response = client.get("/api/map/breaches/status")
    assert response.status_code == 200
    body = response.json()
    assert body["provider"] == "Have I Been Pwned"
    assert "hibp" not in response.text.lower() or "HIBP_API_KEY" not in response.text
    assert body["catalogue"]["requires_key"] is False


def test_catalogue_rejects_personal_input(monkeypatch):
    async def boom(*args, **kwargs):
        raise AssertionError("extra fields must be rejected before the provider")

    monkeypatch.setattr(breach_api, "fetch_public_catalogue", boom)
    response = client.post("/api/map/breaches/catalogue/refresh", json={"email": "a@b.com"})
    assert response.status_code == 422


def test_catalogue_refresh_returns_public_data_only(monkeypatch):
    async def fake(force=False):
        return {
            "fetched_at": "2026-01-01T00:00:00+00:00",
            "cached": False,
            "incidents": [{
                "name": "Example", "title": "Example", "domain": "example.com",
                "breach_date": "2020-01-01", "added_date": "", "modified_date": "",
                "pwn_count": 10, "data_classes": ["Phone numbers"], "is_verified": True,
                "is_sensitive": False, "description": "Summary", "reports_phone_numbers": True,
            }],
        }

    monkeypatch.setattr(breach_api, "fetch_public_catalogue", fake)
    response = client.post("/api/map/breaches/catalogue/refresh")
    assert response.status_code == 200
    body = response.json()
    assert body["incidents_reporting_phone_numbers"] == 1
    assert "No account was checked" in body["notice"]
    assert "a@b.com" not in response.text


def test_self_check_requires_confirmation_and_never_accepts_an_email():
    assert client.post("/api/map/breaches/self/check", json={"confirm": True, "email": "a@b.com"}).status_code == 422
    response = client.post("/api/map/breaches/self/check", json={"confirm": False})
    assert response.status_code == 400
    response = client.post("/api/map/breaches/self/check", json={"confirm": True})
    assert response.status_code in (403, 503)
    assert "a@b.com" not in response.text


def test_domain_summary_is_refused_without_local_authorization():
    response = client.post("/api/map/breaches/domain/summary", json={"domain_id": "dom_unknown"})
    assert response.status_code in (403, 503)
    assert response.json()["detail"]["code"] in ("provider_not_configured", "not_authorized")
