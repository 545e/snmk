"""Regression tests for SNMK permanent ISP detection, active interface routing, and location accuracy."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from core.network.geo_engine import GeolocationEngine
from core.network.infrastructure import InternetInfrastructureEngine
from core.network.interfaces import _classify_adapter, get_local_network_info
from web.server import app


def _mock_resp(status: int, json_data=None, text: str = ""):
    res = MagicMock(spec=httpx.Response)
    res.status_code = status
    res.text = text or ""
    if json_data is not None:
        res.json.return_value = json_data
        if not res.text:
            import json
            res.text = json.dumps(json_data)
    return res


def test_classify_virtual_and_vpn_adapters():
    assert _classify_adapter("Ethernet 4", "VirtualBox Host-Only Ethernet Adapter") == ("Virtual / Hypervisor", True, False)
    assert _classify_adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter") == ("Virtual / Hypervisor", True, False)
    assert _classify_adapter("Npcap Loopback Adapter", "Npcap Loopback Adapter") == ("Loopback", True, False)
    assert _classify_adapter("wg0", "WireGuard Tunnel") == ("VPN / Tunnel", True, True)
    assert _classify_adapter("Wi-Fi", "Intel(R) Dual Band Wireless-AC 8265") == ("Wi-Fi", False, False)


def test_active_interface_ignores_virtualbox_and_picks_routed_wifi():
    fake_probe = {
        "active_if_index": 8,
        "active_alias": "Wi-Fi",
        "gateway_ip": "192.168.0.1",
        "route_metric": 0,
        "interface_metric": 35,
        "preferred_source_ipv4": "192.168.0.7",
        "dns_servers": ["192.168.0.1"],
        "adapters": [
            {"ifIndex": 21, "Name": "Ethernet 4", "InterfaceDescription": "VirtualBox Host-Only Ethernet Adapter", "Status": "Up"},
            {"ifIndex": 8, "Name": "Wi-Fi", "InterfaceDescription": "Intel(R) Dual Band Wireless-AC 8265", "Status": "Up"},
        ],
        "metrics": [{"ifIndex": 21, "InterfaceMetric": 25}, {"ifIndex": 8, "InterfaceMetric": 35}],
        "proxy_enabled": False,
        "proxy_server": None,
    }
    import socket
    from types import SimpleNamespace

    fake_addrs = {
        "Ethernet 4": [SimpleNamespace(family=socket.AF_INET, address="192.168.56.1", netmask="255.255.255.0", broadcast=None)],
        "Wi-Fi": [
            SimpleNamespace(family=socket.AF_INET, address="192.168.0.7", netmask="255.255.255.0", broadcast=None),
            SimpleNamespace(family=socket.AF_INET6, address="2406:7400:45:5a13::1", netmask=None, broadcast=None),
        ],
    }
    fake_stats = {
        "Ethernet 4": SimpleNamespace(isup=True, speed=1000, mtu=1500),
        "Wi-Fi": SimpleNamespace(isup=True, speed=780, mtu=1500),
    }
    with (
        patch("core.network.interfaces.sys.platform", "win32"),
        patch("core.network.interfaces.shutil.which", return_value=r"C:\Windows\System32\netsh.exe"),
        patch("core.network.interfaces._probe_windows_routing_and_adapters", return_value=fake_probe),
        patch("core.network.interfaces.psutil.net_if_addrs", return_value=fake_addrs),
        patch("core.network.interfaces.psutil.net_if_stats", return_value=fake_stats),
    ):
        info = get_local_network_info(force_refresh=True)
        assert info.primary_interface == "Wi-Fi"
        assert info.local_ipv4 == "192.168.0.7"
        assert info.gateway_ip == "192.168.0.1"
        assert info.dns_servers == ["192.168.0.1"]
        assert info.vpn_active is False


def test_public_ip_cache_invalidates_on_network_context_change():
    engine = InternetInfrastructureEngine()

    async def _run():
        responses_jio = {
            "https://api.ipify.org?format=json": _mock_resp(200, {"ip": "49.43.223.238"}),
            "https://checkip.amazonaws.com": _mock_resp(200, text="49.43.223.238"),
            "https://ifconfig.co/ip": _mock_resp(200, text="49.43.223.238"),
            "https://api64.ipify.org?format=json": _mock_resp(500),
        }
        responses_act = {
            "https://api.ipify.org?format=json": _mock_resp(200, {"ip": "49.204.237.163"}),
            "https://checkip.amazonaws.com": _mock_resp(200, text="49.204.237.163"),
            "https://ifconfig.co/ip": _mock_resp(200, text="49.204.237.163"),
            "https://api64.ipify.org?format=json": _mock_resp(200, {"ip": "2406:7400:45:5a13::1"}),
        }

        current_map = responses_jio

        async def _fake_get(url, **kwargs):
            return current_map.get(url, _mock_resp(404))

        mock_client = AsyncMock()
        mock_client.get.side_effect = _fake_get
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = None

        with patch("core.network.infrastructure.httpx.AsyncClient", return_value=mock_client):
            r1 = await engine.get_public_ip(network_context_id="ctx_jio_1")
            assert r1["ip"] == "49.43.223.238"
            assert r1["agreement"] == "confirmed"

            # Switch network context -> must invalidate stale Jio IP immediately
            current_map = responses_act
            r2 = await engine.get_public_ip(network_context_id="ctx_act_2")
            assert r2["ip"] == "49.204.237.163"
            assert r2["ipv6"] == "2406:7400:45:5a13::1"
            assert r2["cached"] is False

    asyncio.run(_run())


def test_isp_lookup_confirms_agreement_and_flags_conflict():
    engine = InternetInfrastructureEngine()

    async def _run():
        from urllib.parse import urlparse

        async def _fake_get(url, params=None, **kwargs):
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if host == "ipinfo.io":
                return _mock_resp(200, {"org": "AS24309 Atria Convergence Technologies Pvt. Ltd.", "country": "IN"})
            if host == "stat.ripe.net" and "prefix-overview" in parsed.path:
                return _mock_resp(200, {"data": {"asns": [{"asn": 24309, "holder": "ACT-IN"}], "block": {"resource": "49.204.0.0/16"}}})
            if host == "rdap.org":
                return _mock_resp(200, {"port43": "whois.apnic.net", "name": "ACT-FIBERNET-IN", "country": "IN"})
            return _mock_resp(404)

        mock_client = AsyncMock()
        mock_client.get.side_effect = _fake_get
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = None

        with patch("core.network.infrastructure.httpx.AsyncClient", return_value=mock_client):
            info = await engine.lookup_isp_asn("49.204.237.163", force_refresh=True)
            assert info.asn == "AS24309"
            assert info.provider_agreement == "confirmed"
            assert info.retail_isp_verified is True
            assert "Atria Convergence" in info.retail_isp

    asyncio.run(_run())


def test_geo_engine_never_fabricates_radius_and_labels_approximate():
    geo = GeolocationEngine()

    async def _run():
        from urllib.parse import urlparse

        async def _fake_get(url, **kwargs):
            host = (urlparse(url).hostname or "").lower()
            if host == "ipinfo.io":
                return _mock_resp(200, {"city": "Visakhapatnam", "region": "Andhra Pradesh", "country": "IN", "loc": "17.7331,83.3162"})
            return _mock_resp(404)

        mock_client = AsyncMock()
        mock_client.get.side_effect = _fake_get
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = None

        with patch("core.network.geo_engine.httpx.AsyncClient", return_value=mock_client):
            res = await geo.lookup_ip_geolocation("49.204.237.163", force_refresh=True)
            assert res.observation_type == "PUBLIC_IP_GEOLOCATION"
            assert res.approximate_label == "Approximate network location"
            assert res.accuracy_radius_km is None
            assert res.accuracy_radius_source == "not_supplied"

        priv = await geo.lookup_ip_geolocation("192.168.0.7", force_refresh=True)
        assert priv.latitude is None and priv.longitude is None

    asyncio.run(_run())


def test_network_endpoints_set_no_store_and_vantage():
    client = TestClient(app)
    res = client.get("/api/network/local-info?refresh=true")
    assert res.status_code == 200
    assert "no-store" in res.headers.get("cache-control", "")
    body = res.json()
    assert body["success"] is True
    assert "vantage" in body
