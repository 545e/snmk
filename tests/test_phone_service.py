"""Mobile Intelligence service workflow tests (isolated DB, synthetic numbers).

No external provider is called: fake providers implement the same adapter
contract as the real ones. The LLM is faked too, so both the configured and
unconfigured AI paths are deterministic.
"""
import asyncio

import pytest

from core.database import Database
from core.phone.providers import CONNECTED, FAILED, PhoneProvider, ProviderResult
from core.phone.service import (
    PhoneAuthorizationError,
    PhoneIntelligenceService,
    PhoneRateLimitError,
)
from core.phone.store import PhoneStore

E164_IN = "+919876543210"


class FakeProvider(PhoneProvider):
    def __init__(self, provider_id, result: ProviderResult):
        self.id = provider_id
        self.name = provider_id
        self.env_keys = ()
        self.capabilities = ("carrier_current",)
        self.cost_per_lookup = 0.01
        self._result = result
        self.calls = 0

    def is_configured(self):
        return True

    async def lookup(self, e164):
        self.calls += 1
        return self._result


class FakeLlm:
    def __init__(self, configured: bool, fail: bool = False):
        self._configured = configured
        self._fail = fail

    def get_status(self):
        if self._configured:
            return {"mode": "llm_assisted", "has_api_key": True, "provider": "fake-openai", "model": "fake-model"}
        return {"mode": "heuristic_fallback", "has_api_key": False, "provider": "heuristic", "model": "rules"}

    async def reason(self, **kwargs):
        if self._fail:
            raise RuntimeError("provider exploded")
        return "Provider-generated summary."


@pytest.fixture()
def store(tmp_path):
    return PhoneStore(database=Database(str(tmp_path / "phone_test.db")))


def _service(store, providers=(), llm=None):
    return PhoneIntelligenceService(store=store, providers=tuple(providers), llm=llm or FakeLlm(False))


def _carrier_provider(pid="fake_telecom", carrier="Airtel"):
    return FakeProvider(pid, ProviderResult(pid, CONNECTED, fields={"carrier_current": carrier, "number_type": "mobile"},
                                           capabilities=("carrier_current",)))


def test_invalid_number_is_rejected_without_calling_providers(store):
    provider = _carrier_provider()
    service = _service(store, [provider])
    result = asyncio.run(service.lookup("not-a-number", authorization_ref="AUTH-1"))
    assert result["status"] == "REJECTED"
    assert provider.calls == 0
    assert result["stored"] is False


def test_authorization_reference_is_required(store, monkeypatch):
    monkeypatch.setenv("PHONE_LOOKUP_REQUIRE_AUTHORIZATION", "true")
    service = _service(store)
    with pytest.raises(PhoneAuthorizationError):
        asyncio.run(service.lookup(E164_IN))


def test_rate_limit_is_enforced(store, monkeypatch):
    monkeypatch.setenv("PHONE_LOOKUP_RATE_LIMIT", "1")
    service = _service(store)
    asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    with pytest.raises(PhoneRateLimitError):
        asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))


def test_lookup_persists_and_is_verifiable(store, monkeypatch):
    monkeypatch.setenv("PHONE_LOOKUP_REQUIRE_AUTHORIZATION", "true")
    service = _service(store, [_carrier_provider()])
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-42"))
    assert result["status"] == "COMPLETED"
    assert result["verification"]["status"] == "VERIFIED"
    assert result["carrier_current"] == "Airtel"
    assert result["masked_number"] == "+*********210"
    assert E164_IN not in str(result)  # the raw number never leaves the response

    stored = store.get_result(result["lookup_id"])
    assert stored is not None
    assert stored["masked_number"] == "+*********210"
    assert stored["carrier_current"] == "Airtel"
    history, total = store.list_history()
    assert total == 1 and history[0]["lookup_id"] == result["lookup_id"]


def test_conflicting_provider_carriers_are_recorded(store):
    service = _service(store, [_carrier_provider("p1", "Airtel"), _carrier_provider("p2", "Jio")])
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    assert result["conflicting_information"]
    assert result["conflicting_information"][0]["field"] == "carrier_current"
    assert result["confidence_level"] in ("Medium", "Low")


def test_fallback_when_primary_provider_fails(store, monkeypatch):
    monkeypatch.setenv("PHONE_FALLBACK_ENABLED", "true")
    bad = FakeProvider("bad", ProviderResult("bad", FAILED, error_category="http_500"))
    good = _carrier_provider("good")
    service = _service(store, [bad, good])
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    assert "good" in result["provider_summary"]["succeeded"]
    assert "bad" in [f["provider"] for f in result["provider_summary"]["failed"]]


def test_ai_summary_is_labelled_local_without_provider(store):
    service = _service(store, llm=FakeLlm(False))
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    assert result["ai_status"] == "not_configured"
    assert result["ai_provider"] == "Local rule-based summary"


def test_ai_summary_uses_provider_when_configured(store):
    service = _service(store, llm=FakeLlm(True))
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    assert result["ai_status"] == "provider_answer"
    assert result["ai_provider"] == "fake-openai"


def test_ai_failure_falls_back_and_says_so(store):
    service = _service(store, llm=FakeLlm(True, fail=True))
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    assert result["ai_status"].startswith("fallback_after_error")
    assert result["ai_provider"] == "Local rule-based summary"


def test_fraud_indicator_raises_risk_but_is_not_a_conclusion(store):
    provider = FakeProvider("ipqs", ProviderResult("ipqs", CONNECTED,
                                                   fields={"fraud_score": 88, "recent_abuse": True}))
    service = _service(store, [provider])
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    assert result["risk_level"] == "HIGH"
    assert any(i["indicator"] == "Fraud score" for i in result["risk_indicators"])
    assert all(i["classification"] in ("potential", "verified", "conflicting", "unverified", "unsupported")
               for i in result["risk_indicators"])


def test_false_risk_flags_do_not_raise_the_level(store):
    provider = FakeProvider("p", ProviderResult("p", CONNECTED, fields={"voip": False, "spammer": False}))
    service = _service(store, [provider])
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    assert result["risk_level"] == "LOW"
    assert result["risk_indicators"] == []


def test_lookup_metadata_formats_are_masked(store):
    service = _service(store)
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    metadata = result["metadata"]
    assert metadata["international_format"] == "+*********210"
    assert metadata["national_format"] == "+*********210"
    assert E164_IN not in str(metadata)


def test_no_coordinates_are_returned():
    service = PhoneIntelligenceService.__new__(PhoneIntelligenceService)
    geo = service._geography(
        {"country_name": "India", "iso_country": "IN", "region_description": "India",
         "timezones": ["Asia/Calcutta"], "valid": True}, {})
    assert geo["coordinates"] is None
    assert "does not represent" in geo["accuracy_note"]


def test_agent_tasks_are_recorded(store):
    service = _service(store)
    result = asyncio.run(service.lookup(E164_IN, authorization_ref="AUTH-1"))
    agent_ids = [t["agent_id"] for t in result["agent_tasks"]]
    assert "authorization" in agent_ids
    assert "number_validation" in agent_ids
    assert "provider_selection" in agent_ids
    assert all(t["task_id"] and t["status"] for t in result["agent_tasks"])
    persisted = store.list_agent_tasks(lookup_id=result["lookup_id"])
    assert len(persisted) >= 3
