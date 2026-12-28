"""Offline MAP access and protected contact regression tests."""

import secrets
import time

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core import app_security as auth
from web import map_access as access
from web import map_profiles
from web.map_v4_api import map_router

ROOT = "/api/map/v5/access/"
CONTACTS = "/api/map/v5/contacts"
PHONE = "/api/map/phone/validate"


@pytest.fixture
def secured(monkeypatch, tmp_path):
    monkeypatch.setattr(access, "DB_PATH", str(tmp_path / "map.db"))
    monkeypatch.setattr(auth, "ACTIVE_SESSIONS", {})
    monkeypatch.setattr(auth, "_persist_sessions", lambda: None)
    monkeypatch.setattr(auth, "is_auth_required", lambda: True)
    monkeypatch.setenv("SNMK_MAP_PROFILE_KEY", Fernet.generate_key().decode())
    app = FastAPI()
    app.middleware("http")(access.gate)
    for router in (access.router, map_profiles.router, map_router):
        app.include_router(router)
    pin = str(secrets.randbelow(900000) + 100000)
    access.provision("first", pin)

    def login(name="first", role="operator"):
        client = TestClient(
            app, headers={"X-Requested-With": "SNMK", "X-SNMK-Map": "1"}
        )
        client.cookies.set(auth.SESSION_COOKIE_NAME, auth.create_session(name, role))
        return client

    return login, pin


def test_authentication_and_direct_access(secured):
    login, pin = secured
    client = login()
    assert login(role="auditor").get(ROOT + "status").status_code == 403
    # V4 phone validation is syntax/metadata only and is intentionally NOT
    # scoped behind the MAP V5 PIN gate (commit 17e92a1); an empty payload
    # reaches V4 validation (422) instead of the V5 lock (423).
    assert client.post(PHONE, json={}).status_code == 422
    assert (
        client.post(
            ROOT + "unlock", json={"pin": pin}, headers={"X-Requested-With": ""}
        ).status_code
        == 403
    )
    assert client.post(ROOT + "unlock", json={"pin": pin}).is_success
    result = client.post(PHONE, json={"number": "+12025550123", "region": "US"})
    assert result.json()["data"]["valid"] is True
    second = login()
    second.cookies.set(access.COOKIE, client.cookies.get(access.COOKIE))
    assert second.get(CONTACTS).status_code == 423
    assert client.post(ROOT + "lock").is_success
    assert client.get(CONTACTS).status_code == 423
    client.cookies.clear()
    assert client.get(CONTACTS).status_code == 401


def test_throttle(secured):
    login, pin = secured
    client = login()
    for _ in range(5):
        assert client.post(ROOT + "unlock", json={"pin": "0" * 6}).status_code == 403
    assert client.post(ROOT + "unlock", json={"pin": pin}).status_code == 429


def test_profile_and_expiry(secured):
    login, pin = secured
    first = login()
    first.post(ROOT + "unlock", json={"pin": pin}).raise_for_status()
    payload = {
        "name": "Synthetic",
        "primary": "01",
        "city": "Demo",
        "region": "Example",
    }
    assert first.post(CONTACTS, json={**payload, "consent": False}).status_code == 422
    record = first.post(CONTACTS, json={**payload, "consent": True}).json()["id"]
    assert first.get(CONTACTS).json()[0]["name"] == "Synthetic"
    access.provision("second", pin)
    other = login("second")
    other.post(ROOT + "unlock", json={"pin": pin}).raise_for_status()
    assert other.get(CONTACTS).json() == []
    other.delete(CONTACTS + "/" + record).raise_for_status()
    assert len(first.get(CONTACTS).json()) == 1
    first.delete(CONTACTS + "/" + record).raise_for_status()
    assert first.get(CONTACTS).json() == []
    with access.database() as db:
        db.execute("UPDATE map_grant SET idle=?", (time.time() - 1,))
    assert first.get(CONTACTS).status_code == 423


def test_rotation_invalidates_other_sessions(secured):
    login, pin = secured
    a, b = login(), login()
    for client in (a, b):
        client.post(ROOT + "unlock", json={"pin": pin}).raise_for_status()
    a.post(
        ROOT + "change-pin", json={"pin": pin, "new_pin": pin + "1"}
    ).raise_for_status()
    assert b.get(CONTACTS).status_code == 423
    assert a.post(ROOT + "unlock", json={"pin": pin}).status_code == 403


def test_server_gate_mounted(secured):
    from web.server import app

    _, pin = secured
    client = TestClient(app, headers={"X-Requested-With": "SNMK", "X-SNMK-Map": "1"})
    client.cookies.set(
        auth.SESSION_COOKIE_NAME, auth.create_session("first", "operator")
    )
    assert client.get(CONTACTS).status_code == 423
    assert client.post(ROOT + "unlock", json={"pin": pin}).status_code == 200
    assert client.get(CONTACTS).json() == []
    assert client.get(CONTACTS).headers["cache-control"] == "no-store"
    assert client.post(ROOT + "lock").is_success
    assert client.get(CONTACTS).status_code == 423
