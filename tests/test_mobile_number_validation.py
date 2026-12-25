"""SNMK MAP V5 — mobile number validation regression tests.

Verifies local telephone-number intelligence (SOURCE A): E.164 normalization,
masking, country/type/carrier/timezone metadata, international support,
input validation, and that valid format never implies active/ownership/location.
No paid API key is required.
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


def test_analyze_indian_mobile(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/mobile/analyze",
                    json={"country": "IN", "number": "9999999901"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["success"] is True
    assert b["masked_number"].startswith("+") and b["masked_number"].endswith("901")
    assert b["country"] == "India"
    assert b["country_code"] == 91
    assert b["region_code"] == "IN"
    assert b["number_type"] == "MOBILE"
    assert b["possible"] is True
    assert b["valid_format"] is True
    assert b["source"] == "local_numbering_metadata"
    assert b["ownership_verified"] is False
    assert b["location_verified"] is False
    assert b["analyzed_at"]
    assert "limitation" in b


def test_analyze_us_number(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/mobile/analyze",
                    json={"country": "US", "number": "4155552671"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["country_code"] == 1
    assert b["region_code"] == "US"


def test_analyze_unsupported_region(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/mobile/analyze",
                    json={"country": "XX", "number": "123456"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 422, r.text


def test_analyze_invalid_number(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/mobile/analyze",
                    json={"country": "IN", "number": "notanumber"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 422, r.text


def test_analyze_empty_number(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/mobile/analyze",
                    json={"country": "IN", "number": ""},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 422, r.text


def test_analyze_requires_unlock(client: TestClient) -> None:
    r = client.post("/api/map/v5/mobile/analyze", json={"country": "IN", "number": "9999999901"})
    assert r.status_code == 423, r.text


def test_valid_format_does_not_imply_active(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/mobile/analyze",
                    json={"country": "IN", "number": "9999999901"},
                    cookies={"snmk_map_session": cookie})
    b = r.json()
    # A valid format carries no ownership or location claim.
    assert b["ownership_verified"] is False
    assert b["location_verified"] is False
    assert "live GPS" in b["limitation"]
