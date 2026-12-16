"""Provider adapter tests.

Live provider calls are NOT CONFIGURED in this environment: no API keys are
present. The adapters are exercised with clearly identified response fixtures
that mirror each provider's documented JSON shape, plus the real error paths
(missing credentials, HTTP errors) that do not need a network.
"""
import asyncio

from core.phone import providers as providers_module
from core.phone.providers import (
    CONNECTED,
    NOT_CONFIGURED,
    LocalValidationProvider,
    NumverifyProvider,
    IPQualityScorePhoneProvider,
    TwilioLookupProvider,
    get_provider,
    list_providers,
)

E164 = "+919876543210"


def test_local_provider_is_always_available():
    provider = get_provider("local")
    assert isinstance(provider, LocalValidationProvider)
    assert provider.is_configured() is True
    result = asyncio.run(provider.lookup(E164))
    assert result.status == CONNECTED
    assert result.fields["country"] == "India"
    assert result.fields["carrier_original"]


def test_unconfigured_provider_reports_not_configured(monkeypatch):
    monkeypatch.delenv("NUMVERIFY_API_KEY", raising=False)
    provider = NumverifyProvider()
    assert provider.is_configured() is False
    result = asyncio.run(provider.lookup(E164))
    assert result.status == NOT_CONFIGURED
    assert result.fields == {}


def test_provider_descriptors_never_expose_secret_values(monkeypatch):
    monkeypatch.setenv("NUMVERIFY_API_KEY", "super-secret-value")
    descriptors = list_providers()
    text = repr(descriptors)
    assert "super-secret-value" not in text
    numverify = next(d for d in descriptors if d["id"] == "numverify")
    assert numverify["configured"] is True
    assert numverify["credentials"]["NUMVERIFY_API_KEY"] == "configured"


def test_numverify_fixture_mapping():
    # FIXTURE: documented Numverify /validate response shape (not a live call).
    payload = {
        "valid": True, "number": "919876543210", "local_format": "09876543210",
        "international_format": "+919876543210", "country_prefix": "+91",
        "country_code": "IN", "country_name": "India", "location": "Karnataka",
        "carrier": "Airtel", "line_type": "mobile",
    }
    fields = NumverifyProvider()._map_response(payload)
    assert fields["valid"] is True
    assert fields["country"] == "India"
    assert fields["carrier_current"] == "Airtel"
    assert fields["number_type"] == "mobile"


def test_ipqs_fixture_mapping_keeps_risk_signals():
    # FIXTURE: documented IPQualityScore phone response shape.
    payload = {
        "valid": True, "formatted": "91 98765 43210", "carrier": "Airtel",
        "line_type": "Wireless", "country": "IN", "city": "Bengaluru",
        "timezone": "Asia/Kolkata", "fraud_score": 82, "recent_abuse": True,
        "VOIP": False, "prepaid": True, "active": True, "spammer": False, "leaked": False,
    }
    fields = IPQualityScorePhoneProvider()._map_response(payload)
    assert fields["fraud_score"] == 82
    assert fields["recent_abuse"] is True
    assert fields["carrier_current"] == "Airtel"


def test_twilio_fixture_mapping_prefers_line_type_carrier():
    # FIXTURE: documented Twilio Lookup v2 response shape.
    payload = {
        "calling_country_code": "91", "country_code": "IN", "phone_number": E164,
        "national_format": "098765 43210", "valid": True,
        "carrier": {"mobile_country_code": "404", "mobile_network_code": "45", "name": "", "type": "mobile"},
        "line_type_intelligence": {"carrier_name": "Airtel", "type": "mobile", "mobile_country_code": "404"},
    }
    fields = TwilioLookupProvider()._map_response(payload)
    assert fields["carrier_current"] == "Airtel"
    assert fields["number_type"] == "mobile"
    assert fields["valid"] is True


def test_http_error_is_reported_not_faked(monkeypatch):
    """A 401 from the provider becomes Invalid credentials - never a success."""
    import httpx

    monkeypatch.setenv("NUMVERIFY_API_KEY", "x")

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, *args, **kwargs):
            return httpx.Response(401, json={"success": False},
                                  request=httpx.Request("GET", "https://example.invalid"))

    monkeypatch.setattr(providers_module.httpx, "AsyncClient", lambda **kwargs: FakeClient())
    result = asyncio.run(NumverifyProvider().lookup(E164))
    assert result.status == "Invalid credentials"
    assert result.http_status == 401
    assert result.fields == {}


def test_invalid_json_is_reported(monkeypatch):
    import httpx

    monkeypatch.setenv("NUMVERIFY_API_KEY", "x")

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, *args, **kwargs):
            return httpx.Response(200, text="<html>not json</html>",
                                  request=httpx.Request("GET", "https://example.invalid"))

    monkeypatch.setattr(providers_module.httpx, "AsyncClient", lambda **kwargs: FakeClient())
    result = asyncio.run(NumverifyProvider().lookup(E164))
    assert result.status == "Failed"
    assert result.error_category == "invalid_json"
