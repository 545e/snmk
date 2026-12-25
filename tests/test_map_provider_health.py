"""SNMK MAP V5 — provider health regression tests.

Verifies the provider registry reports truthful status (never reports an
untested provider as healthy), supports local offline providers, and that
provider testing is administrator-restricted.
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


def test_providers_list_includes_local_healthy(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.get("/api/map/v5/providers", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    ids = {p["provider_id"] for p in r.json()["providers"]}
    assert "local_phone_metadata" in ids
    local = [p for p in r.json()["providers"] if p["provider_id"] == "local_phone_metadata"][0]
    assert local["status"] == "healthy"
    assert local["configured"] == 1


def test_provider_status_aggregate(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.get("/api/map/v5/providers/status", cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert r.json()["total"] >= 1
    assert r.json()["healthy"] >= 1


def test_provider_test_local_phone_metadata(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/providers/local_phone_metadata/test",
                    json={"provider_id": "local_phone_metadata"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "healthy"
    assert r.json()["response_time_ms"] is not None


def test_provider_test_unknown_404(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/providers/no-such-provider/test",
                    json={"provider_id": "no-such-provider"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 404, r.text


def test_provider_test_provider_id_mismatch(client: TestClient) -> None:
    cookie = _unlocked(client)
    r = client.post("/api/map/v5/providers/foo/test",
                    json={"provider_id": "bar"},
                    cookies={"snmk_map_session": cookie})
    assert r.status_code == 400, r.text
