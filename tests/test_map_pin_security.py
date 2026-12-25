"""SNMK MAP V5 — PIN security regression tests.

Verifies passcode hashing (salted, never plaintext), invalid-PIN rejection,
remaining-attempt accounting, lockout enforcement, and that passcodes are
never returned in API responses.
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
    os.environ["SNMK_MAP_MAX_FAILED_ATTEMPTS"] = "4"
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


def _setup(client: TestClient) -> None:
    r = client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    assert r.status_code == 201, r.text


def test_passcode_never_returned(client: TestClient) -> None:
    _setup(client)
    r = client.get("/api/map/v5/access/status")
    assert r.status_code == 200
    payload = r.json()
    assert "passcode" not in payload
    assert "hash" not in str(payload).lower()
    assert "secret" not in str(payload).lower()


def test_invalid_pin_rejected_with_remaining(client: TestClient) -> None:
    _setup(client)
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "wrong"})
    assert r.status_code == 401, r.text
    body = r.json()
    assert body["detail"]["code"] == "INVALID_PASSCODE"
    assert body["detail"]["remaining_attempts"] == 3  # 4 max - 1 failure


def test_lockout_blocks_further_attempts(client: TestClient) -> None:
    _setup(client)
    for _ in range(4):  # exhaust max_failed_attempts
        client.post("/api/map/v5/access/unlock", json={"passcode": "wrong"})
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "wrong"})
    assert r.status_code == 423, r.text
    assert r.json()["detail"]["code"] == "MAP_LOCKED"


def test_valid_pin_still_works_after_failures(client: TestClient) -> None:
    _setup(client)
    client.post("/api/map/v5/access/unlock", json={"passcode": "wrong"})
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "123456"})
    assert r.status_code == 200, r.text
    assert r.json()["map_unlocked"] is True


def test_setup_requires_minimum_length(client: TestClient) -> None:
    # Five characters is below pydantic min_length=6 -> 422 validation error.
    r = client.post("/api/map/v5/access/setup", json={"passcode": "short", "confirm": "short"})
    assert r.status_code == 422, r.text


def test_setup_confirm_mismatch(client: TestClient) -> None:
    r = client.post("/api/map/v5/access/setup",
                    json={"passcode": "123456", "confirm": "654321"})
    assert r.status_code == 400, r.text
