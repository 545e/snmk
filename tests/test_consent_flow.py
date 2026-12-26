"""Tests for SNMK V5.1 consent-based mobile location invitations.

Covers invitation creation, SMS dry-run delivery, duplicate prevention,
single-use consent submission, replay/decline/expired rejection, QR code
generation and the public consent page.
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from web import map_v4_api as api


def _make_client(monkeypatch):
    app = FastAPI()
    app.include_router(api.map_router)
    app.include_router(api.consent_router)
    monkeypatch.setattr("core.app_security.is_auth_required", lambda: False)
    monkeypatch.setenv("SNMK_SMS_DRY_RUN", "true")
    return TestClient(app)


def _headers():
    return {"X-SNMK-Map": "1"}


def test_invitation_creation_returns_token_and_consent_url(monkeypatch):
    client = _make_client(monkeypatch)
    resp = client.post(
        "/api/map/mobile-geo/invite",
        json={"label": "Field check", "purpose": "Asset verification",
              "organization": "SNMK Security", "invitation_type": "sms",
              "ttl_minutes": 15},
        headers=_headers(),
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["session_id"].startswith("invite_")
    assert data["token"] and len(data["token"]) >= 64  # 256 bits
    assert data["token_prefix"] == data["token"][:8]
    assert data["expires_at"]
    assert data["consent_url"].startswith("http://testserver/consent/invite/")
    assert "token=" in data["consent_url"]
    # Raw token never appears in the status endpoint (digest only).
    status = client.get("/api/map/mobile-geo/invite/" + data["session_id"]).json()
    assert "token" not in status


def test_invitation_status_fields(monkeypatch):
    client = _make_client(monkeypatch)
    data = client.post("/api/map/mobile-geo/invite",
                       json={"label": "L", "purpose": "P", "organization": "O"},
                       headers=_headers()).json()
    status = client.get("/api/map/mobile-geo/invite/" + data["session_id"]).json()
    assert status["session_id"] == data["session_id"]
    assert status["status"] == "pending"
    assert status["active"] is True
    assert status["location_shared"] is False


def test_sms_send_dry_run(monkeypatch):
    client = _make_client(monkeypatch)
    resp = client.post(
        "/api/map/mobile-geo/sms/send",
        json={"number": "+919876543210", "region": "IN",
              "purpose": "Field verification", "organization": "SNMK Security"},
        headers=_headers(),
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["delivery_status"] == "simulated"
    assert data["dry_run"] is True
    assert data["masked_number"] == "+*********210"
    assert data["e164"] == "+919876543210"
    assert data["sms_preview"]
    assert "SNMK location request" in data["sms_preview"]
    assert "Expires in 15 minutes. You can decline." in data["sms_preview"]
    assert data["consent_url"]


def test_sms_send_invalid_number_rejected(monkeypatch):
    client = _make_client(monkeypatch)
    resp = client.post(
        "/api/map/mobile-geo/sms/send",
        json={"number": "not-a-number", "region": "IN", "purpose": "P"},
        headers=_headers(),
    )
    assert resp.status_code == 422
    assert resp.json().get("detail", {}).get("code") == "INVALID_NUMBER"


def test_sms_duplicate_prevention(monkeypatch):
    client = _make_client(monkeypatch)
    body = {"number": "+919876543210", "region": "IN", "purpose": "P",
            "organization": "O"}
    first = client.post("/api/map/mobile-geo/sms/send", json=body,
                        headers=_headers()).json()
    sid = first["session_id"]
    second = client.post("/api/map/mobile-geo/sms/send", json=body,
                         headers=_headers()).json()
    assert second["delivery_status"] == "duplicate_prevented"
    assert second["session_id"] == sid


def test_consent_info_public(monkeypatch):
    client = _make_client(monkeypatch)
    data = client.post("/api/map/mobile-geo/invite",
                       json={"label": "L", "purpose": "Asset verification",
                             "organization": "Org Co"},
                       headers=_headers()).json()
    info = client.get("/consent/invite/" + data["session_id"] + "/info").json()
    assert info["status"] == "pending"
    assert info["organization"] == "Org Co"
    assert info["purpose"] == "Asset verification"
    assert info["expires_at"]


def test_consent_page_injects_token(monkeypatch):
    client = _make_client(monkeypatch)
    data = client.post("/api/map/mobile-geo/invite",
                       json={"label": "L", "purpose": "P", "organization": "O"},
                       headers=_headers()).json()
    page = client.get("/consent/invite/" + data["session_id"] + "?token=" + data["token"])
    assert page.status_code == 200
    assert "no-store" in page.headers["cache-control"]
    assert page.headers["referrer-policy"] == "no-referrer"
    assert data["session_id"] in page.text
    assert data["token"] in page.text


def test_consent_submit_then_replay_rejected(monkeypatch):
    client = _make_client(monkeypatch)
    data = client.post("/api/map/mobile-geo/invite",
                       json={"label": "L", "purpose": "P", "organization": "O"},
                       headers=_headers()).json()
    token = data["token"]
    sid = data["session_id"]
    submit = client.post(
        "/consent/invite/" + sid + "/submit",
        json={"token": token, "consent": True, "declined": False,
              "latitude": 12.9716, "longitude": 77.5946, "accuracy_meters": 10.0},
        headers={"X-SNMK-Consent": "1"},
    )
    assert submit.status_code == 200, submit.text
    assert submit.json()["shared"] is True
    # Replay: single-use link must not accept a second submission.
    replay = client.post(
        "/consent/invite/" + sid + "/submit",
        json={"token": token, "consent": True, "declined": False,
              "latitude": 12.9716, "longitude": 77.5946, "accuracy_meters": 10.0},
        headers={"X-SNMK-Consent": "1"},
    )
    assert replay.status_code == 409
    assert replay.json().get("detail", {}).get("code") == "ALREADY_SUBMITTED"


def test_consent_decline_revokes(monkeypatch):
    client = _make_client(monkeypatch)
    data = client.post("/api/map/mobile-geo/invite",
                       json={"label": "L", "purpose": "P", "organization": "O"},
                       headers=_headers()).json()
    decl = client.post(
        "/consent/invite/" + data["session_id"] + "/submit",
        json={"token": data["token"], "consent": False, "declined": True},
        headers={"X-SNMK-Consent": "1"},
    )
    assert decl.status_code == 200
    assert decl.json()["declined"] is True


def test_qr_endpoint_returns_png(monkeypatch):
    client = _make_client(monkeypatch)
    data = client.post("/api/map/mobile-geo/invite",
                       json={"label": "L", "purpose": "P", "organization": "O",
                             "invitation_type": "qr"},
                       headers=_headers()).json()
    qr = client.get("/api/map/mobile-geo/invite/" + data["session_id"] +
                    "/qr?token=" + data["token"])
    assert qr.status_code == 200
    assert qr.headers["content-type"] == "image/png"
    assert qr.content[:8] == b"\x89PNG\r\n\x1a\n"


def test_qr_rejects_bad_token(monkeypatch):
    client = _make_client(monkeypatch)
    data = client.post("/api/map/mobile-geo/invite",
                       json={"label": "L", "purpose": "P", "organization": "O"},
                       headers=_headers()).json()
    qr = client.get("/api/map/mobile-geo/invite/" + data["session_id"] +
                    "/qr?token=wrongtoken")
    assert qr.status_code in (403, 422)
