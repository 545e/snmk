"""Regression: /api/network/ip-intelligence must be time-bounded.

The three provider lookups used to run sequentially and took ~19s in the
browser. They now run concurrently with a 6s per-lookup budget and return
partial results on timeout instead of blocking the MAP panel.
"""

import asyncio
import time

from starlette.testclient import TestClient

from core.network.geo_engine import geo_engine
from core.network.infrastructure import infra_engine
from web.server import app

client = TestClient(app)


class _SlowInfo:
    def __init__(self, payload):
        self._payload = payload

    def dict(self):
        return self._payload


async def _slow_isp(ip, *, force_refresh=False, network_context_id=None):
    await asyncio.sleep(2)
    return _SlowInfo({"ip": ip, "isp": "SlowISP"})


async def _slow_geo(ip, *, force_refresh=False):
    await asyncio.sleep(2)
    return _SlowInfo({"ip": ip, "city": "SlowCity"})


async def _slow_bgp(ip):
    await asyncio.sleep(2)
    return _SlowInfo({"prefix": ip, "origin_asn": "AS1"})


def test_ip_intelligence_lookups_run_concurrently(monkeypatch):
    monkeypatch.setattr(infra_engine, "lookup_isp_asn", _slow_isp)
    monkeypatch.setattr(geo_engine, "lookup_ip_geolocation", _slow_geo)
    monkeypatch.setattr(infra_engine, "get_bgp_prefix_info", _slow_bgp)

    started = time.perf_counter()
    response = client.get("/api/network/ip-intelligence?ip=203.0.113.10")
    elapsed = time.perf_counter() - started

    assert response.status_code == 200
    data = response.json()
    assert data["isp"]["isp"] == "SlowISP"
    assert data["geolocation"]["city"] == "SlowCity"
    # Sequential would be >= 6s; concurrent should finish in ~2s.
    assert elapsed < 5.0


async def _hanging(ip, *, force_refresh=False, network_context_id=None):
    await asyncio.sleep(30)
    return _SlowInfo({"ip": ip})


def test_ip_intelligence_timeout_returns_partial(monkeypatch):
    monkeypatch.setattr(infra_engine, "lookup_isp_asn", _hanging)
    monkeypatch.setattr(geo_engine, "lookup_ip_geolocation", _hanging)
    monkeypatch.setattr(infra_engine, "get_bgp_prefix_info", _hanging)

    started = time.perf_counter()
    response = client.get("/api/network/ip-intelligence?ip=203.0.113.10")
    elapsed = time.perf_counter() - started

    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    for key in ("isp", "geolocation", "bgp"):
        assert "timeout" in data[key]["source_provider"]
    assert elapsed < 10.0


def test_ip_intelligence_distinguishes_timeout_from_provider_failure(monkeypatch):
    async def _asyncio_timeout(ip, *, force_refresh=False, network_context_id=None):
        raise asyncio.TimeoutError()

    async def _provider_failure(ip, *, force_refresh=False):
        raise RuntimeError("provider unavailable")

    async def _success(ip):
        return _SlowInfo({"prefix": ip, "origin_asn": "AS1"})

    monkeypatch.setattr(infra_engine, "lookup_isp_asn", _asyncio_timeout)
    monkeypatch.setattr(geo_engine, "lookup_ip_geolocation", _provider_failure)
    monkeypatch.setattr(infra_engine, "get_bgp_prefix_info", _success)

    response = client.get("/api/network/ip-intelligence?ip=203.0.113.10")
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert "timeout" in data["isp"]["source_provider"]
    assert data["geolocation"]["source_provider"] == "unavailable"
    assert data["bgp"]["origin_asn"] == "AS1"

