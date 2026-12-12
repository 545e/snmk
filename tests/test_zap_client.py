"""
Tests for the OWASP ZAP JSON API client and router.

Uses httpx.MockTransport so no ZAP daemon is required; the client still issues
real HTTP requests through the transport and parses the documented JSON.
"""

import httpx
import pytest
from fastapi.testclient import TestClient

from core.integrations.zap_client import ZapClient, ZapError
from web.server import app

client = TestClient(app)

ZAP_URL = "http://127.0.0.1:8080"


def _transport(*, error: bool = False) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if error and path.endswith("/core/view/version/"):
            return httpx.Response(200, json={"code": "bad_api_key", "message": "Invalid API key"})
        if path.endswith("/core/view/version/"):
            return httpx.Response(200, json={"version": "2.15.0"})
        if path.endswith("/pscan/view/recordsToScan/"):
            return httpx.Response(200, json={"recordsToScan": "3"})
        if path.endswith("/core/view/alerts/"):
            return httpx.Response(200, json={"alerts": [{
                "pluginId": "10038", "name": "Content Security Policy (CSP) Header Not Set",
                "risk": "Medium", "confidence": "High", "url": "https://app.example.com/",
                "method": "GET", "param": "", "evidence": "",
                "description": "CSP header missing.", "solution": "Set CSP.",
                "cweid": "693", "wascid": "15", "reference": "https://owasp.org",
            }]})
        if path.endswith("/spider/action/scan/"):
            return httpx.Response(200, json={"scan": "7"})
        if path.endswith("/spider/view/status/"):
            return httpx.Response(200, json={"status": "42"})
        if path.endswith("/ascan/action/scan/"):
            return httpx.Response(200, json={"scan": "9"})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_client_reads_documented_endpoints():
    import asyncio

    zap = ZapClient(ZAP_URL, "key", transport=_transport())

    async def run():
        version = await zap.version()
        status = await zap.status()
        alerts = await zap.alerts()
        return version, status, alerts

    version, status, alerts = asyncio.run(run())
    assert version == "2.15.0"
    assert status["connected"] is True
    assert status["passive_records_pending"] == 3
    assert alerts[0]["severity"] == "MEDIUM"
    assert alerts[0]["cwe_id"] == "693"
    assert alerts[0]["url"] == "https://app.example.com/"


def test_client_reports_api_errors():
    import asyncio

    zap = ZapClient(ZAP_URL, "bad", transport=_transport(error=True))
    with pytest.raises(ZapError, match="Invalid API key"):
        asyncio.run(zap.version())


def test_from_environment_requires_configuration(monkeypatch):
    monkeypatch.delenv("ZAP_API_URL", raising=False)
    monkeypatch.delenv("ZAP_API_KEY", raising=False)
    from core.integrations.registry import integration_registry

    monkeypatch.setattr(integration_registry, "get_active_credential", lambda provider_id: None)
    with pytest.raises(ZapError, match="not configured"):
        ZapClient.from_environment()


def test_api_status_reports_real_connection(monkeypatch):
    fake = ZapClient(ZAP_URL, "key", transport=_transport())
    monkeypatch.setattr(ZapClient, "from_environment", classmethod(lambda cls, **kwargs: fake))
    response = client.get("/api/zap/status")
    assert response.status_code == 200
    data = response.json()
    assert data["connected"] is True
    assert data["version"] == "2.15.0"


def test_api_status_never_fakes_connection(monkeypatch):
    monkeypatch.delenv("ZAP_API_URL", raising=False)
    monkeypatch.delenv("ZAP_API_KEY", raising=False)
    from core.integrations.registry import integration_registry

    monkeypatch.setattr(integration_registry, "get_active_credential", lambda provider_id: None)
    response = client.get("/api/zap/status")
    assert response.status_code == 200
    assert response.json()["connected"] is False
    assert response.json()["status"] == "NOT_CONFIGURED"


def test_api_alerts_are_normalized(monkeypatch):
    fake = ZapClient(ZAP_URL, "key", transport=_transport())
    monkeypatch.setattr(ZapClient, "from_environment", classmethod(lambda cls, **kwargs: fake))
    response = client.get("/api/zap/alerts")
    assert response.status_code == 200
    assert response.json()["alerts"][0]["severity"] == "MEDIUM"


def test_active_scan_requires_authorization():
    refused = client.post("/api/zap/active-scan", json={"target_url": "http://127.0.0.1:8000", "authorized": False})
    assert refused.status_code == 400
    assert "authorization" in refused.json()["detail"].lower()

    not_lab = client.post("/api/zap/active-scan", json={"target_url": "https://example.com", "authorized": True})
    assert not_lab.status_code == 403
