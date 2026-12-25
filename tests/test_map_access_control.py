"""SNMK MAP V5 — access control regression tests.

Covers secure MAP passcode setup, unlock, lock, change-pin, session
enforcement, lockout, and direct-URL/API protection.

Each test binds the router to a fresh isolated SQLite database so state
never leaks between tests and no real/developer database is touched.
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
    """Create a TestClient backed by a fresh temp database."""
    _fd, tmp = tempfile.mkstemp(suffix=".db"); os.close(_fd)
    os.environ["SNMK_DB_PATH"] = tmp
    os.environ["SWA_AUTH_ENABLED"] = "false"
    os.environ["SNMK_MAP_LOCK_ENABLED"] = "true"
    os.environ["SNMK_MAP_MAX_FAILED_ATTEMPTS"] = "3"
    os.environ["SNMK_MAP_LOCKOUT_MINUTES"] = "15"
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


# ---------------------------------------------------------------------------
# Status / setup
# ---------------------------------------------------------------------------

def test_access_status_requires_setup(client: TestClient) -> None:
    r = client.get("/api/map/v5/access/status")
    assert r.status_code == 200
    body = r.json()
    assert body["authenticated"] is True
    assert body["setup_required"] is True
    assert body["map_unlocked"] is False


def test_access_setup_creates_credential(client: TestClient) -> None:
    r = client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    assert r.status_code == 201, r.text
    assert r.json()["success"] is True

    # Status now reports setup complete and still locked.
    r = client.get("/api/map/v5/access/status")
    assert r.json()["setup_required"] is False
    assert r.json()["map_unlocked"] is False


def test_access_setup_rejects_weak_passcode(client: TestClient) -> None:
    # Six all-letter characters: below the six-digit PIN bar and not a
    # long enough passphrase -> rejected by application logic (400).
    r = client.post("/api/map/v5/access/setup", json={"passcode": "abcdef", "confirm": "abcdef"})
    assert r.status_code == 400, r.text


def test_access_setup_too_short_is_422(client: TestClient) -> None:
    # Below pydantic min_length=6 -> 422 validation error.
    r = client.post("/api/map/v5/access/setup", json={"passcode": "123", "confirm": "123"})
    assert r.status_code == 422, r.text


def test_access_setup_accepts_six_digit_pin(client: TestClient) -> None:
    r = client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    assert r.status_code == 201, r.text


def test_access_setup_mismatch(client: TestClient) -> None:
    r = client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "654321"})
    assert r.status_code == 400, r.text


def test_access_setup_already_configured(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    r = client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    assert r.status_code == 409, r.text


# ---------------------------------------------------------------------------
# Unlock / lock
# ---------------------------------------------------------------------------

def test_unlock_correct_passcode(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "123456"})
    assert r.status_code == 200, r.text
    assert r.json()["success"] is True
    assert r.json()["map_unlocked"] is True
    assert r.json()["expires_at"]
    cookie = r.cookies.get("snmk_map_session")
    assert cookie

    # Status now shows unlocked.
    r = client.get("/api/map/v5/access/status", cookies={"snmk_map_session": cookie})
    assert r.json()["map_unlocked"] is True


def test_unlock_incorrect_passcode(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "000000"})
    assert r.status_code == 401, r.text
    assert r.json()["detail"]["code"] == "INVALID_PASSCODE"


def test_protected_endpoint_requires_unlock(client: TestClient) -> None:
    r = client.post("/api/map/v5/mobile/analyze", json={"country": "IN", "number": "9999999901"})
    assert r.status_code == 423, r.text
    assert r.json()["detail"]["code"] == "MAP_LOCKED"


def test_manual_lock(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "123456"})
    cookie = r.cookies.get("snmk_map_session")
    r = client.post("/api/map/v5/access/lock", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert r.json()["map_unlocked"] is False

    r = client.get("/api/map/v5/access/status", cookies={"snmk_map_session": cookie})
    assert r.json()["map_unlocked"] is False


# ---------------------------------------------------------------------------
# Lockout
# ---------------------------------------------------------------------------

def test_lockout_after_repeated_failures(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    for _ in range(3):  # max_failed_attempts = 3
        client.post("/api/map/v5/access/unlock", json={"passcode": "wrong"})
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "wrong"})
    assert r.status_code == 423, r.text
    assert r.json()["detail"]["code"] == "MAP_LOCKED"


# ---------------------------------------------------------------------------
# Change PIN
# ---------------------------------------------------------------------------

def test_change_pin_requires_unlock(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    r = client.post("/api/map/v5/access/change-pin",
                    json={"current_passcode": "123456", "new_passcode": "654321", "confirm": "654321"})
    assert r.status_code == 423, r.text


def test_change_pin_success(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    client.post("/api/map/v5/access/unlock", json={"passcode": "123456"})
    r = client.post("/api/map/v5/access/change-pin",
                    json={"current_passcode": "123456", "new_passcode": "654321", "confirm": "654321"})
    assert r.status_code == 200, r.text
    assert r.json()["map_unlocked"] is False  # sessions invalidated

    # Old PIN no longer works; new PIN does.
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "123456"})
    assert r.status_code == 401, r.text
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "654321"})
    assert r.status_code == 200, r.text


def test_change_pin_wrong_current(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    r = client.post("/api/map/v5/access/unlock", json={"passcode": "123456"})
    cookie = r.cookies.get("snmk_map_session")
    # Wrong current passcode while unlocked -> 401.
    r = client.post("/api/map/v5/access/change-pin",
                    json={"current_passcode": "000000", "new_passcode": "654321", "confirm": "654321"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 401, r.text
    assert r.json()["detail"]["code"] == "INVALID_PASSCODE"


# ---------------------------------------------------------------------------
# Revoke (admin)
# ---------------------------------------------------------------------------

def test_access_revoke(client: TestClient) -> None:
    client.post("/api/map/v5/access/setup", json={"passcode": "123456", "confirm": "123456"})
    client.post("/api/map/v5/access/unlock", json={"passcode": "123456"})
    r = client.post("/api/map/v5/access/revoke")
    assert r.status_code == 200, r.text
    assert r.json()["revoked"] is True
