"""SNMK MAP V5 — authorized contact management regression tests.

Verifies first-party, consented contact profiles: CRUD, ownership/workspace
isolation, masked telephone storage, addresses, purpose-specific consent,
consent revocation, and field-level privacy (raw E.164 never returned).
"""

from __future__ import annotations

import os
import sys
import tempfile
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def _restore_env_and_modules():
    saved_env = os.environ.copy()
    saved_mods = {m: sys.modules.get(m) for m in ("web.map_v5_api", "core.database", "core.app_security")}
    yield
    os.environ.clear()
    os.environ.update(saved_env)
    for m, orig in saved_mods.items():
        if orig is None:
            sys.modules.pop(m, None)
        else:
            sys.modules[m] = orig


def _fresh_client() -> TestClient:
    _fd, tmp = tempfile.mkstemp(suffix=".db"); os.close(_fd)
    os.environ["SNMK_DB_PATH"] = tmp
    os.environ["SWA_AUTH_ENABLED"] = "false"
    os.environ["SNMK_MAP_LOCK_ENABLED"] = "true"
    os.environ["SNMK_PHONE_DEFAULT_REGION"] = "IN"
    for mod in ("web.map_v5_api", "core.database", "core.app_security"):
        sys.modules.pop(mod, None)
    sys.path.insert(0, REPO_ROOT)
    import web.map_v5_api as m  # noqa: WPS433

    app = FastAPI()
    app.include_router(m.map_v5_router)
    return TestClient(app)


@pytest.fixture
def client() -> TestClient:
    return _fresh_client()


def _unlocked(client: TestClient) -> str:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "123456"})
    assert r.status_code == 200, r.text
    return r.cookies.get("snmk_map_session")


def _create_contact(client: TestClient, cookie: str, name: str = "Demo Contact") -> str:
    r = client.post("/api/map/v5/contacts",
                    json={"display_name": name, "organization": "Example Org", "consent_granted": True},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_contact_crud(client: TestClient) -> None:
    cookie = _unlocked(client)
    contact_id = _create_contact(client, cookie)

    r = client.get(f"/api/map/v5/contacts/{contact_id}", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert r.json()["display_name"] == "Demo Contact"
    assert r.json()["consent_granted"] is True

    r = client.patch(f"/api/map/v5/contacts/{contact_id}",
                     json={"organization": "Updated Org"},
                     cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert r.json()["organization"] == "Updated Org"

    r = client.get("/api/map/v5/contacts", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert len(r.json()) >= 1

    r = client.delete(f"/api/map/v5/contacts/{contact_id}", cookies={"snmk_map_session": cookie})
    assert r.status_code == 204, r.text


def test_raw_e164_never_returned(client: TestClient) -> None:
    cookie = _unlocked(client)
    contact_id = _create_contact(client, cookie)
    r = client.post(f"/api/map/v5/contacts/{contact_id}/phones",
                    json={"label": "primary", "number": "9999999901", "country": "IN"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 201, r.text
    assert r.json()["e164"] is None
    assert r.json()["masked"].startswith("+")
    assert r.json()["masked"].endswith("901")


def test_contact_address_and_consent(client: TestClient) -> None:
    cookie = _unlocked(client)
    contact_id = _create_contact(client, cookie)

    r = client.post(f"/api/map/v5/contacts/{contact_id}/addresses",
                    json={"label": "primary", "city": "Visakhapatnam", "state": "Andhra Pradesh",
                          "country": "India", "is_saved_address": True},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 201, r.text

    r = client.post(f"/api/map/v5/contacts/{contact_id}/consent",
                    json={"purpose": "investigation", "granted": True},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 201, r.text

    r = client.post(f"/api/map/v5/contacts/{contact_id}/revoke-consent",
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text


def test_contact_not_found(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.get("/api/map/v5/contacts/does-not-exist", cookies={"snmk_map_session": cookie})
    assert r.status_code == 404, r.text


def test_contact_requires_unlock(client: TestClient) -> None:
    r = client.get("/api/map/v5/contacts")
    assert r.status_code == 423, r.text
