"""Breach service adapter tests with a mocked provider. No real HIBP traffic."""
import asyncio
import json

import pytest

import core.breach_service as service


class FakeResponse:
    def __init__(self, status_code=200, payload=None, headers=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._body = json.dumps(payload).encode() if payload is not None else b""

    async def aiter_bytes(self):
        yield self._body


class FakeStream:
    def __init__(self, response):
        self.response = response

    async def __aenter__(self):
        return self.response

    async def __aexit__(self, *exc):
        return False


class FakeClient:
    calls = []

    def __init__(self, *args, **kwargs):
        self.kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def stream(self, method, url):
        FakeClient.calls.append({"method": method, "url": url, "headers": self.kwargs.get("headers")})
        return FakeStream(FakeClient.next_response)


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch):
    service.reset_catalogue_cache()
    FakeClient.calls = []
    monkeypatch.setenv("BREACH_CATALOGUE_ENABLED", "true")
    monkeypatch.setattr(service.httpx, "AsyncClient", FakeClient)
    yield
    service.reset_catalogue_cache()


def test_catalogue_request_has_no_personal_input_and_strips_html():
    FakeClient.next_response = FakeResponse(payload=[{
        "Name": "ExampleService",
        "Title": "Example <b>Breach</b>",
        "Domain": "example.com",
        "BreachDate": "2020-01-02",
        "AddedDate": "2020-02-03T00:00:00Z",
        "ModifiedDate": "2020-02-04T00:00:00Z",
        "PwnCount": 1000,
        "DataClasses": ["Email addresses", "Phone numbers"],
        "IsVerified": True,
        "IsSensitive": False,
        "Description": "<p>Plain <script>alert(1)</script> summary &amp; more</p>",
    }])
    result = asyncio.run(service.fetch_public_catalogue(force=True))
    incident = result["incidents"][0]
    assert incident["title"] == "Example Breach"
    assert "<" not in incident["description"]
    assert incident["reports_phone_numbers"] is True
    assert FakeClient.calls[0]["url"] == "https://haveibeenpwned.com/api/v3/breaches"
    assert "hibp-api-key" not in {k.lower() for k in FakeClient.calls[0]["headers"]}


def test_rate_limit_is_reported_not_converted_to_zero():
    FakeClient.next_response = FakeResponse(status_code=429, headers={"Retry-After": "30"})
    with pytest.raises(service.BreachProviderError) as exc:
        asyncio.run(service.fetch_public_catalogue(force=True))
    assert exc.value.code == "rate_limited"
    assert exc.value.retry_after == 30


def test_provider_outage_is_reported_not_converted_to_zero():
    FakeClient.next_response = FakeResponse(status_code=503)
    with pytest.raises(service.BreachProviderError) as exc:
        asyncio.run(service.fetch_public_catalogue(force=True))
    assert exc.value.code == "unavailable"


def test_capabilities_make_no_provider_call(monkeypatch):
    monkeypatch.setenv("BREACH_SELF_CHECK_ENABLED", "false")
    caps = service.capabilities()
    assert caps["self_check"]["enabled"] is False
    assert caps["domain_summary"]["enabled"] is False
    assert caps["catalogue"]["requires_key"] is False
    assert FakeClient.calls == []
