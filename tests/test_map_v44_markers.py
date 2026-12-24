"""SNMK V4.4 tests for structured geographic observations, unified providers, and marker APIs."""

from __future__ import annotations

import threading

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.app_security import require_role
from web import map_v4_api

HEADERS = {"X-SNMK-Map": "1"}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_v44.sqlite3"
    ev_dir = tmp_path / "evidence"
    monkeypatch.setattr(map_v4_api, "DB_PATH", str(db_file))
    monkeypatch.setenv("SNMK_EVIDENCE_ROOT", str(ev_dir))
    monkeypatch.setattr(map_v4_api, "_SCHEMA_READY", threading.Event())

    app = FastAPI()
    app.include_router(map_v4_api.map_router)
    app.include_router(map_v4_api.case_router)

    async def _fake_role():
        return {"user": "tester", "role": "admin"}

    app.dependency_overrides[require_role(["admin", "operator"])] = _fake_role
    # Override the route-level dependencies created at import time
    for route in app.routes:
        dep = getattr(route, "dependant", None)
        if dep:
            for d in list(dep.dependencies):
                if getattr(d.call, "__name__", "") == "_check":
                    app.dependency_overrides[d.call] = _fake_role
    with TestClient(app) as tc:
        yield tc


def test_map_health_reports_v44(client):
    res = client.get("/api/map/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "HEALTHY"
    assert body["version"] == "4.4.0"
    assert body["database_ok"] is True


def test_map_providers_never_leaks_secrets(client, monkeypatch):
    monkeypatch.setenv("SNMK_VT_API_KEY", "SUPER_SECRET_KEY_12345")
    monkeypatch.setenv("SNMK_VT_ENABLED", "true")
    res = client.get("/api/map/providers")
    assert res.status_code == 200
    raw = res.text
    assert "SUPER_SECRET_KEY_12345" not in raw
    body = res.json()
    assert body["total"] >= 5
    assert "summary" in body


def test_capabilities_include_dark_light_and_marker_types(client):
    res = client.get("/api/map/capabilities")
    assert res.status_code == 200
    body = res.json()
    assert body["layers"]["street"] is True
    assert body["layers"]["dark"] is True
    assert body["layers"]["light"] is True
    assert "asset" in body["marker_types"]
    assert "AUTHENTICATION_FAILED" in body["reason_codes"]


def test_observation_create_dedupe_filter_and_delete(client):
    obs_device = {
        "observation_id": "obs_device_1",
        "marker_id": "mk_device_1",
        "marker_type": "my_location",
        "source_type": "browser_geolocation",
        "source_provider": "Browser Geolocation API",
        "latitude": 17.6868,
        "longitude": 83.2185,
        "accuracy_meters": 45.0,
        "geographic_precision": "device-level",
        "verification_status": "browser-reported",
        "display_label": "My device location",
        "case_id": "case_alpha",
    }
    r1 = client.post("/api/map/observations", json=obs_device, headers=HEADERS)
    assert r1.status_code == 200
    assert r1.json()["deduplicated"] is True

    # Upsert same observation_id updates instead of duplicating
    obs_device_updated = dict(obs_device, accuracy_meters=22.0, display_label="My device (refreshed)")
    r2 = client.post("/api/map/observations", json=obs_device_updated, headers=HEADERS)
    assert r2.status_code == 200
    assert r2.json()["marker"]["accuracy_meters"] == 22.0

    # Separate ISP observation must stay distinct
    obs_isp = {
        "observation_id": "obs_isp_1",
        "marker_id": "mk_isp_1",
        "marker_type": "approximate",
        "source_type": "isp_geolocation",
        "source_provider": "Example ISP Geo",
        "latitude": 17.7000,
        "longitude": 83.2500,
        "accuracy_meters": 15000.0,
        "geographic_precision": "city/region",
        "verification_status": "approximate",
        "display_label": "ISP region",
        "case_id": "case_alpha",
    }
    r3 = client.post("/api/map/observations", json=obs_isp, headers=HEADERS)
    assert r3.status_code == 200

    all_res = client.get("/api/map/markers?case_id=case_alpha")
    assert all_res.status_code == 200
    assert all_res.json()["count"] == 2

    only_isp = client.get("/api/map/markers?marker_type=approximate")
    assert only_isp.status_code == 200
    assert only_isp.json()["count"] == 1
    assert only_isp.json()["markers"][0]["marker_id"] == "mk_isp_1"

    one = client.get("/api/map/markers/mk_device_1")
    assert one.status_code == 200
    assert one.json()["marker"]["display_label"] == "My device (refreshed)"

    del_res = client.delete("/api/map/markers/mk_device_1", headers=HEADERS)
    assert del_res.status_code == 200
    assert del_res.json()["evidence_preserved"] is True

    assert client.get("/api/map/markers/mk_device_1").status_code == 404


def test_observation_rejects_invalid_coords_and_negative_accuracy(client):
    bad_lat = {
        "marker_type": "unverified",
        "source_type": "manual",
        "latitude": 99.0,
        "longitude": 10.0,
    }
    assert client.post("/api/map/observations", json=bad_lat, headers=HEADERS).status_code == 422

    bad_acc = {
        "marker_type": "my_location",
        "source_type": "browser",
        "latitude": 12.0,
        "longitude": 77.0,
        "accuracy_meters": -5.0,
    }
    assert client.post("/api/map/observations", json=bad_acc, headers=HEADERS).status_code == 422


def test_observation_write_requires_csrf_header(client):
    obs = {"marker_type": "unverified", "source_type": "manual", "latitude": 12.0, "longitude": 77.0}
    assert client.post("/api/map/observations", json=obs).status_code == 403
