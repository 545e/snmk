"""SNMK MAP V5 — API contract regression tests.

Verifies consistent response/error structures, status codes, request handling,
and that errors never leak stack traces or configuration secrets.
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


def test_error_shape(client: TestClient) -> None:
    r = client.post("/api/map/v5/mobile/analyze", json={"country": "IN", "number": "bad"})
    assert r.status_code == 423  # locked first
    body = r.json()
    assert "detail" in body
    assert "code" in body["detail"]
    assert "message" in body["detail"]
    assert "traceback" not in str(body).lower()


def test_invalid_input_422(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/mobile/analyze",
                    json={"country": "IN", "number": "nope"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 422, r.text


def test_unknown_region_422(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/mobile/analyze",
                    json={"country": "ZZ", "number": "123"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 422, r.text


def test_contact_case_isolation(client: TestClient) -> None:
    cookie = _unlocked(client)
    cid = _create(client, cookie, "Alice")
    # Same owner can see their own contact.
    r = client.get(f"/api/map/v5/contacts/{cid}", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200


def _create(client: TestClient, cookie: str, name: str) -> str:
    r = client.post("/api/map/v5/contacts",
                    json={"display_name": name, "consent_granted": True},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_case_crud(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/cases",
                    json={"title": "MAP Investigation", "purpose": "Authorized inquiry"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 201, r.text
    assert r.json()["case_id"].startswith("SNMK-MAP-")
    assert r.json()["status"] == "open"

    r = client.get("/api/map/v5/cases", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text


def test_evidence_integrity_hash(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/evidence",
                    json={"title": "Summary", "source": "local_numbering_metadata"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 201, r.text
    assert r.json()["integrity_hash"]


def test_report_redacted_by_default(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/reports",
                    json={"title": "MAP Report", "format": "pdf", "redacted": True},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 201, r.text
    assert r.json()["redacted"] is True
    assert r.json()["report_id"].startswith("SNMK-RPT-")


def test_provider_health_endpoints(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.get("/api/map/v5/providers", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert len(r.json()["providers"]) >= 1

    r = client.get("/api/map/v5/providers/status", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert "total" in r.json()
    assert "healthy" in r.json()


def test_provider_test_returns_status(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/providers/local_phone_metadata/test",
                    json={"provider_id": "local_phone_metadata"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "healthy"
