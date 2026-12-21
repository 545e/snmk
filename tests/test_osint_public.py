"""Public OSINT adapter and API tests. No real provider traffic."""
import asyncio
import json

import pytest
from starlette.testclient import TestClient

import core.osint_public as osint
import web.map_osint_api as osint_api
from web.server import app

client = TestClient(app)


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


class FakeClient:
    calls = []

    def __init__(self, *args, **kwargs):
        self.kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, params=None):
        FakeClient.calls.append({"url": url, "params": params, "headers": self.kwargs.get("headers")})
        return FakeClient.next_response


def test_clean_query_accepts_public_subjects_and_rejects_personal_identifiers():
    assert osint.clean_query("Indian Space Research Organisation") == "Indian Space Research Organisation"
    assert osint.clean_query("Bengaluru") == "Bengaluru"
    for bad in ("+91 98765 43210", "9876543210", "person@example.com", "", "x" * 300):
        with pytest.raises(osint.OsintQueryError):
            osint.clean_query(bad)


def test_wikidata_query_sends_only_query_text(monkeypatch):
    monkeypatch.setenv("WIKIDATA_ENABLED", "true")
    monkeypatch.setattr(osint.httpx, "AsyncClient", FakeClient)
    FakeClient.calls = []
    FakeClient.next_response = FakeResponse(payload={"search": [
        {"id": "Q123", "label": "Example Org", "description": "A public organization",
         "concepturi": "https://evil.example/ignored"},
    ]})
    facts = asyncio.run(osint.search_wikidata("Example Org"))
    assert facts[0]["subject"] == "Example Org"
    assert facts[0]["source_url"] == "https://www.wikidata.org/wiki/Q123"
    call = FakeClient.calls[0]
    assert call["params"]["search"] == "Example Org"
    assert "9876543210" not in json.dumps(call["params"])
    assert call["url"] == "https://www.wikidata.org/w/api.php"


def test_geonames_requires_username(monkeypatch):
    monkeypatch.setenv("GEONAMES_ENABLED", "true")
    monkeypatch.delenv("GEONAMES_USERNAME", raising=False)
    assert osint.geonames_enabled() is False
    status = osint.provider_status()
    assert status["geonames"]["requires_username"] is True


def test_status_makes_no_provider_call(monkeypatch):
    monkeypatch.setattr(osint.httpx, "AsyncClient", FakeClient)
    FakeClient.calls = []
    osint.provider_status()
    assert FakeClient.calls == []


def test_api_rejects_phone_like_query_without_echo(monkeypatch):
    monkeypatch.setattr(osint_api, "wikidata_enabled", lambda: True)
    response = client.post("/api/map/osint/organization", json={"query": "+91 98765 43210"})
    assert response.status_code == 422
    assert "98765" not in response.text


def test_api_refuses_when_provider_disabled(monkeypatch):
    async def boom(*args, **kwargs):
        raise AssertionError("disabled provider must not be called")

    monkeypatch.setattr(osint_api, "wikidata_enabled", lambda: False)
    monkeypatch.setattr(osint_api, "search_wikidata", boom)
    response = client.post("/api/map/osint/organization", json={"query": "Example Org"})
    assert response.status_code == 503


def test_api_returns_referenced_public_facts(monkeypatch):
    async def fake(query):
        return [{"subject": "Example Org", "value": "Public description", "provider": "Wikidata",
                 "source_url": "https://www.wikidata.org/wiki/Q123", "query_type": "public_organization_or_place",
                 "retrieved_at": "2026-01-01T00:00:00+00:00", "verification_basis": "Public provider record",
                 "retention": "transient"}]

    monkeypatch.setattr(osint_api, "wikidata_enabled", lambda: True)
    monkeypatch.setattr(osint_api, "search_wikidata", fake)
    response = client.post("/api/map/osint/organization", json={"query": "Example Org", "providers": ["wikidata"]})
    assert response.status_code == 200
    body = response.json()
    assert body["results"][0]["source_url"] == "https://www.wikidata.org/wiki/Q123"
    assert "not independently verified" in body["attribution"]
    assert "Example Org" in response.text
