"""SNMK V4.5 tests for Mobile Geolocation, Voluntary Sharing, and Network Topology."""

from __future__ import annotations

import asyncio

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.app_security import require_role
from web import location_help_api, map_v4_api

HEADERS = {"X-SNMK-Map": "1"}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_v45.sqlite3"
    ev_dir = tmp_path / "evidence"
    monkeypatch.setattr(map_v4_api, "DB_PATH", str(db_file))
    monkeypatch.setenv("SNMK_EVIDENCE_ROOT", str(ev_dir))
    map_v4_api._SCHEMA_READY.clear()

    app = FastAPI()
    app.include_router(map_v4_api.map_router)

    async def _fake_role():
        return {"user": "tester", "role": "admin"}

    app.dependency_overrides[require_role(["admin", "operator"])] = _fake_role
    for route in app.routes:
        dep = getattr(route, "dependant", None)
        if dep:
            for d in list(dep.dependencies):
                if getattr(d.call, "__name__", "") == "_check":
                    app.dependency_overrides[d.call] = _fake_role
    with TestClient(app) as tc:
        yield tc


def test_mobile_geo_requires_consent_to_enroll(client):
    res = client.post(
        "/api/map/mobile-geo/devices",
        json={"label": "Test Phone", "platform": "android", "consent_granted": False},
        headers=HEADERS,
    )
    assert res.status_code == 403


def test_mobile_geo_enroll_report_freshness_and_revoke(client):
    r1 = client.post(
        "/api/map/mobile-geo/devices",
        json={"label": "Synthetic Field Android", "platform": "android", "consent_granted": True, "case_id": "c1"},
        headers=HEADERS,
    )
    assert r1.status_code == 200
    dev_id = r1.json()["device"]["device_id"]
    assert r1.json()["device"]["freshness"] == "never"

    r2 = client.post(
        f"/api/map/mobile-geo/devices/{dev_id}/report",
        json={"latitude": 17.6868, "longitude": 83.2185, "accuracy_meters": 25.0, "altitude_meters": 18.0},
        headers=HEADERS,
    )
    assert r2.status_code == 200
    assert r2.json()["device"]["freshness"] == "fresh"
    assert r2.json()["device"]["online_state"] == "reported"

    r3 = client.post(f"/api/map/mobile-geo/devices/{dev_id}/revoke", json={}, headers=HEADERS)
    assert r3.status_code == 200
    assert r3.json()["revoked"] is True

    # Revoked device must refuse subsequent reports
    r4 = client.post(
        f"/api/map/mobile-geo/devices/{dev_id}/report",
        json={"latitude": 17.6870, "longitude": 83.2190},
        headers=HEADERS,
    )
    assert r4.status_code == 403


def test_mobile_geo_rejects_invalid_coordinates(client):
    r1 = client.post(
        "/api/map/mobile-geo/devices",
        json={"label": "Bounds Test", "platform": "ios", "consent_granted": True},
        headers=HEADERS,
    )
    dev_id = r1.json()["device"]["device_id"]
    bad = client.post(
        f"/api/map/mobile-geo/devices/{dev_id}/report",
        json={"latitude": 120.0, "longitude": 83.0},
        headers=HEADERS,
    )
    assert bad.status_code == 422


def test_sharing_sessions_respect_env_gate_and_revoke(client, monkeypatch):
    monkeypatch.setenv("LOCATION_SHARING_ENABLED", "false")
    disabled = client.post("/api/map/mobile-geo/sessions", json={"label": "Test Share"}, headers=HEADERS)
    assert disabled.status_code == 503

    monkeypatch.setenv("LOCATION_SHARING_ENABLED", "true")
    monkeypatch.setenv("LOCATION_BACKGROUND_TRACKING", "true")
    bg_blocked = client.post("/api/map/mobile-geo/sessions", json={"label": "Test Share"}, headers=HEADERS)
    assert bg_blocked.status_code == 409

    monkeypatch.setenv("LOCATION_BACKGROUND_TRACKING", "false")
    created = client.post("/api/map/mobile-geo/sessions", json={"label": "Field Session", "ttl_minutes": 10}, headers=HEADERS)
    assert created.status_code == 200
    sid = created.json()["session"]["session_id"]
    assert created.json()["session"]["active"] is True

    listing = client.get("/api/map/mobile-geo/sessions")
    assert listing.status_code == 200
    assert "token_hash" not in listing.text

    rev = client.post(f"/api/map/mobile-geo/sessions/{sid}/revoke", json={}, headers=HEADERS)
    assert rev.status_code == 200
    assert rev.json()["revoked"] is True


def test_device_classification_icons():
    assert map_v4_api._classify_device_icon("Galaxy-S24", "Samsung") == "android"
    assert map_v4_api._classify_device_icon("iPhone-15", "Apple") == "iphone"
    assert map_v4_api._classify_device_icon("HP-LaserJet", "HP") == "printer"
    assert map_v4_api._classify_device_icon("ThinkPad-X1", "Lenovo") == "laptop"
    assert map_v4_api._classify_device_icon("nas-01", "Synology") == "server"
    assert map_v4_api._classify_device_icon("mystery-box", "Acme") == "unknown"


def test_network_topology_deduplicates_devices(client, monkeypatch):
    class FakeDev:
        def __init__(self, ip, mac, name, vendor):
            self.ip_address = ip
            self.mac_address = mac
            self.hostname = name
            self.vendor = vendor

        def dict(self):
            return {
                "ip_address": self.ip_address,
                "mac_address": self.mac_address,
                "hostname": self.hostname,
                "vendor": self.vendor,
            }

    import core.network.discovery as de_mod
    from core.network.wifi_engine import wifi_engine as we_inst

    monkeypatch.setattr(
        de_mod.discovery_engine,
        "discover_local_devices",
        lambda: [
            FakeDev("192.168.1.10", "aa:bb:cc:dd:ee:01", "Pixel-8", "Google"),
            FakeDev("192.168.1.10", "AA:BB:CC:DD:EE:01", "Pixel-8-dup", "Google"),
            FakeDev("192.168.1.20", "aa:bb:cc:dd:ee:02", "Office-Printer", "HP"),
        ],
    )
    monkeypatch.setattr(we_inst, "get_wifi_intelligence", lambda: None)

    res = client.get("/api/map/network/topology")
    assert res.status_code == 200
    body = res.json()
    assert body["device_count"] == 2
    assert len(body["limitations"]) >= 2


def test_location_help_handles_asyncio_timeout(monkeypatch):
    class SlowClient:
        def get_status(self):
            return {"mode": "llm_assisted", "has_api_key": True}

        async def reason(self, **kwargs):
            raise asyncio.TimeoutError("simulated timeout")

    out = asyncio.run(
        location_help_api.safe_advice(location_help_api.AdviceRequest(topic="accuracy", use_ai=True), SlowClient())
    )
    assert out["ai_status"] == "unavailable"
    assert out["mode"] == "local_guidance"


def test_map_config_and_providers_status_never_leak_maptiler_key(client, monkeypatch):
    monkeypatch.setenv("MAPTILER_API_KEY", "MAPTILER_SECRET_KEY_TEST_999")
    monkeypatch.setenv("MAP_DEFAULT_LAYER", "street")
    monkeypatch.setenv("MAP_ENABLE_SATELLITE", "true")
    monkeypatch.setenv("MAP_ENABLE_HYBRID", "true")
    monkeypatch.setenv("MAP_ENABLE_TERRAIN", "true")

    cfg = client.get("/api/map/config")
    assert cfg.status_code == 200
    assert "MAPTILER_SECRET_KEY_TEST_999" not in cfg.text
    cbody = cfg.json()
    assert cbody["maptiler_configured"] is True
    assert cbody["layers"]["satellite"] is True
    assert cbody["layers"]["hybrid"] is True
    assert cbody["layers"]["terrain"] is True

    st = client.get("/api/map/providers/status")
    assert st.status_code == 200
    assert "MAPTILER_SECRET_KEY_TEST_999" not in st.text
    assert st.json()["maptiler_configured"] is True
