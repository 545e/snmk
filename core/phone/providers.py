"""Modular telecom-intelligence provider adapters for the Mobile Intelligence Center.

Design rules
------------
* A provider with no credentials is *not an error*: it reports
  ``NOT CONFIGURED`` and the selector skips it.
* Adapters only report fields the provider actually returned. A missing field
  stays absent - nothing is guessed or defaulted to a plausible value.
* Responses from remote services are untrusted data: they are parsed defensively
  and never executed or fed to an agent as instructions.
* Credentials are read from the environment and are never logged or returned.
"""

from __future__ import annotations

import base64
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from core.error_sanitizer import safe_log_text
from core.phone.validation import validate_number

logger = logging.getLogger("snmk.phone.providers")

# Provider/session states (kept identical to the documented status vocabulary).
CONNECTED = "Connected"
NOT_CONFIGURED = "Not configured"
INVALID_CREDENTIALS = "Invalid credentials"
RATE_LIMITED = "Rate limited"
QUOTA_EXCEEDED = "Quota exceeded"
UNAVAILABLE = "Unavailable"
UNSUPPORTED = "Unsupported"
DEGRADED = "Degraded"
FAILED = "Failed"


def _timeout() -> float:
    try:
        return float(os.environ.get("PHONE_LOOKUP_TIMEOUT", "15"))
    except ValueError:
        return 15.0


def _http_error_status(code: int) -> str:
    if code in (401, 403):
        return INVALID_CREDENTIALS
    if code == 429:
        return RATE_LIMITED
    if code == 402:
        return QUOTA_EXCEEDED
    if code == 404:
        return UNAVAILABLE
    if code >= 500:
        return UNAVAILABLE
    return FAILED


@dataclass
class ProviderResult:
    provider: str
    status: str
    fields: dict[str, Any] = field(default_factory=dict)
    latency_ms: float | None = None
    http_status: int | None = None
    error_category: str | None = None
    error_message: str | None = None
    cost_estimate: float = 0.0
    capabilities: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.status == CONNECTED

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "status": self.status,
            "fields": self.fields,
            "latency_ms": self.latency_ms,
            "http_status": self.http_status,
            "error_category": self.error_category,
            "error_message": self.error_message,
            "cost_estimate": self.cost_estimate,
            "capabilities": list(self.capabilities),
        }


class PhoneProvider:
    """Base class: declares identity, capabilities, cost and credential names."""

    id: str = ""
    name: str = ""
    category: str = "telecom"
    env_keys: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    cost_per_lookup: float = 0.0
    docs_url: str = ""

    def is_configured(self) -> bool:
        return bool(self.env_keys) and all(os.environ.get(k) for k in self.env_keys)

    def credential_state(self) -> dict[str, str]:
        """Names and presence only - never the values."""
        return {k: ("configured" if os.environ.get(k) else "missing") for k in self.env_keys}

    def descriptor(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "configured": self.is_configured(),
            "credentials": self.credential_state(),
            "capabilities": list(self.capabilities),
            "cost_per_lookup_usd": self.cost_per_lookup,
            "docs_url": self.docs_url,
        }

    async def lookup(self, e164: str) -> ProviderResult:  # pragma: no cover - abstract
        raise NotImplementedError

    async def test_connection(self) -> ProviderResult:
        """Default: a connectivity test would consume a paid lookup, so it is
        only reported as possible when configured. Adapters that expose a free
        credential check override this."""
        if not self.is_configured():
            return ProviderResult(self.id, NOT_CONFIGURED, capabilities=self.capabilities)
        return ProviderResult(
            self.id, UNSUPPORTED,
            error_category="test_not_supported",
            error_message="This provider has no free credential check; a paid lookup is required to test it.",
            capabilities=self.capabilities,
        )


class LocalValidationProvider(PhoneProvider):
    """Google libphonenumber via the `phonenumbers` package. Always available."""

    id = "local"
    name = "Local validation (libphonenumber)"
    category = "local"
    env_keys = ()
    capabilities = ("validity", "country", "country_code", "number_type", "carrier_original",
                    "region", "timezone", "formatting")
    docs_url = "https://github.com/daviddrysdale/python-phonenumbers"

    def is_configured(self) -> bool:
        return True

    async def lookup(self, e164: str) -> ProviderResult:
        started = time.perf_counter()
        v = validate_number(e164)
        latency = round((time.perf_counter() - started) * 1000, 2)
        if not v["valid"]:
            return ProviderResult(self.id, FAILED, latency_ms=latency,
                                  error_category="invalid_number",
                                  error_message=v["error"] or "Number is not valid.",
                                  capabilities=self.capabilities)
        fields = {
            "valid": True,
            "country": v["country_name"],
            "iso_country": v["iso_country"],
            "country_code": v["country_code"],
            "international_format": v["international"],
            "national_format": v["national"],
            "number_type": v["number_type"],
            "carrier_original": v["original_carrier"],
            "region_description": v["region_description"],
            "timezone": ", ".join(v["timezones"]) if v["timezones"] else "Unavailable",
        }
        return ProviderResult(self.id, CONNECTED, fields=fields, latency_ms=latency,
                              capabilities=self.capabilities)

    async def test_connection(self) -> ProviderResult:
        return ProviderResult(self.id, CONNECTED, fields={"engine": "libphonenumber (offline)"},
                              latency_ms=0.0, capabilities=self.capabilities)


def _clean(value: Any) -> Any:
    """Normalizes provider values: empty strings/None become absent fields."""
    if value is None:
        return None
    if isinstance(value, str):
        value = value.strip()
        return value or None
    return value


class HttpPhoneProvider(PhoneProvider):
    """Generic authenticated JSON lookup over HTTPS.

    Subclasses set ``url_template`` (``{number}`` placeholder), ``method``,
    ``auth_kind`` and implement ``_map_response``.
    """

    method = "GET"
    url_template = ""
    auth_kind = "none"  # none | bearer | basic | query
    auth_env: tuple[str, ...] = ()
    body_template: dict[str, Any] | None = None

    def _url(self, e164: str) -> str:
        return self.url_template.format(number=e164)

    def _auth(self) -> tuple[dict[str, str], dict[str, str]]:
        headers: dict[str, str] = {"Accept": "application/json"}
        params: dict[str, str] = {}
        if self.auth_kind == "bearer":
            headers["Authorization"] = f"Bearer {os.environ.get(self.auth_env[0], '')}"
        elif self.auth_kind == "basic":
            user = os.environ.get(self.auth_env[0], "")
            secret = os.environ.get(self.auth_env[1], "")
            token = base64.b64encode(f"{user}:{secret}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        elif self.auth_kind == "query":
            for key in self.auth_env:
                params[key.lower()] = os.environ.get(key, "")
        return headers, params

    def _map_response(self, payload: dict[str, Any]) -> dict[str, Any]:  # pragma: no cover - abstract
        raise NotImplementedError

    async def lookup(self, e164: str) -> ProviderResult:
        if not self.is_configured():
            return ProviderResult(self.id, NOT_CONFIGURED, capabilities=self.capabilities)
        headers, params = self._auth()
        started = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=_timeout(), follow_redirects=False) as client:
                response = await client.request(
                    self.method, self._url(e164), headers=headers, params=params,
                    json=self.body_template,
                )
            latency = round((time.perf_counter() - started) * 1000, 2)
            if response.status_code != 200:
                return ProviderResult(
                    self.id, _http_error_status(response.status_code),
                    latency_ms=latency, http_status=response.status_code,
                    error_category=f"http_{response.status_code}",
                    error_message=f"Provider returned HTTP {response.status_code}.",
                    cost_estimate=self.cost_per_lookup, capabilities=self.capabilities,
                )
            try:
                payload = response.json()
            except ValueError:
                return ProviderResult(self.id, FAILED, latency_ms=latency,
                                      http_status=response.status_code,
                                      error_category="invalid_json",
                                      error_message="Provider returned a non-JSON body.",
                                      cost_estimate=self.cost_per_lookup,
                                      capabilities=self.capabilities)
            if not isinstance(payload, dict):
                return ProviderResult(self.id, FAILED, latency_ms=latency,
                                      http_status=response.status_code,
                                      error_category="invalid_schema",
                                      error_message="Provider returned an unexpected JSON shape.",
                                      cost_estimate=self.cost_per_lookup,
                                      capabilities=self.capabilities)
            fields = {k: v for k, v in self._map_response(payload).items() if _clean(v) is not None}
            return ProviderResult(self.id, CONNECTED, fields=fields, latency_ms=latency,
                                  http_status=response.status_code,
                                  cost_estimate=self.cost_per_lookup,
                                  capabilities=self.capabilities)
        except httpx.TimeoutException:
            return ProviderResult(self.id, UNAVAILABLE,
                                  latency_ms=round((time.perf_counter() - started) * 1000, 2),
                                  error_category="timeout", error_message="Provider request timed out.",
                                  cost_estimate=self.cost_per_lookup, capabilities=self.capabilities)
        except httpx.HTTPError as exc:
            logger.warning("Phone provider %s transport error: %s", self.id, safe_log_text(exc))
            return ProviderResult(self.id, UNAVAILABLE,
                                  latency_ms=round((time.perf_counter() - started) * 1000, 2),
                                  error_category="network_error",
                                  error_message="Network, DNS or TLS failure reaching the provider.",
                                  cost_estimate=self.cost_per_lookup, capabilities=self.capabilities)


class NumverifyProvider(HttpPhoneProvider):
    id = "numverify"
    name = "Numverify (APILayer)"
    env_keys = ("NUMVERIFY_API_KEY",)
    auth_kind = "query"
    auth_env = ("NUMVERIFY_API_KEY",)
    url_template = "https://apilayer.net/api/validate?access_key=&number={number}&format=1"
    capabilities = ("validity", "country", "number_type", "carrier_current", "region")
    cost_per_lookup = 0.0099
    docs_url = "https://numverify.com/documentation"

    def _url(self, e164: str) -> str:
        key = os.environ.get("NUMVERIFY_API_KEY", "")
        return f"https://apilayer.net/api/validate?access_key={key}&number={e164}&format=1"

    def _map_response(self, payload):
        if payload.get("success") is False:
            error = payload.get("error") or {}
            return {"provider_error": error.get("info") or "Lookup rejected"}
        return {
            "valid": payload.get("valid"),
            "country": payload.get("country_name"),
            "country_code": payload.get("country_prefix"),
            "region": payload.get("location"),
            "carrier_current": payload.get("carrier"),
            "number_type": payload.get("line_type"),
        }


class IPQualityScorePhoneProvider(HttpPhoneProvider):
    id = "ipqualityscore"
    name = "IPQualityScore Phone Validation"
    env_keys = ("IPQUALITYSCORE_API_KEY",)
    url_template = "https://www.ipqualityscore.com/api/json/phone/KEY/{number}"
    capabilities = ("validity", "carrier_current", "number_type", "region", "timezone",
                    "fraud_risk", "active_status", "voip", "prepaid")
    cost_per_lookup = 0.005
    docs_url = "https://www.ipqualityscore.com/documentation/phone-number-validation-api/overview"

    def _url(self, e164: str) -> str:
        key = os.environ.get("IPQUALITYSCORE_API_KEY", "")
        return f"https://www.ipqualityscore.com/api/json/phone/{key}/{e164}"

    def _map_response(self, payload):
        return {
            "valid": payload.get("valid"),
            "carrier_current": payload.get("carrier"),
            "number_type": payload.get("line_type"),
            "region": payload.get("region") or payload.get("city"),
            "timezone": payload.get("timezone"),
            "fraud_score": payload.get("fraud_score"),
            "risk_score": payload.get("risk_score"),
            "recent_abuse": payload.get("recent_abuse"),
            "voip": payload.get("VOIP"),
            "prepaid": payload.get("prepaid"),
            "active_status": payload.get("active"),
            "spammer": payload.get("spammer"),
            "leaked": payload.get("leaked"),
        }


class TwilioLookupProvider(HttpPhoneProvider):
    id = "twilio"
    name = "Twilio Lookup v2"
    env_keys = ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN")
    auth_kind = "basic"
    auth_env = ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN")
    url_template = "https://lookups.twilio.com/v2/PhoneNumbers/{number}"
    capabilities = ("validity", "country", "carrier_current", "number_type", "sim_swap_risk", "line_status")
    cost_per_lookup = 0.01
    docs_url = "https://www.twilio.com/docs/lookup/v2-api"

    def _url(self, e164: str) -> str:
        return f"https://lookups.twilio.com/v2/PhoneNumbers/{e164}?Fields=line_type_intelligence,carrier"

    def _map_response(self, payload):
        carrier = payload.get("carrier") or {}
        line = payload.get("line_type_intelligence") or {}
        return {
            "valid": payload.get("valid"),
            "country": payload.get("country_code"),
            "national_format": payload.get("national_format"),
            "carrier_current": carrier.get("name") or line.get("carrier_name"),
            "number_type": line.get("type"),
        }


class VonageNumberInsightProvider(HttpPhoneProvider):
    id = "vonage"
    name = "Vonage Number Insight"
    env_keys = ("VONAGE_API_KEY", "VONAGE_API_SECRET")
    auth_kind = "none"
    url_template = "https://api.nexmo.com/ni/basic/json?number={number}"
    capabilities = ("validity", "country", "carrier_current", "number_type")
    cost_per_lookup = 0.0
    docs_url = "https://developer.vonage.com/en/number-insight/overview"

    def _url(self, e164: str) -> str:
        key = os.environ.get("VONAGE_API_KEY", "")
        secret = os.environ.get("VONAGE_API_SECRET", "")
        return f"https://api.nexmo.com/ni/basic/json?api_key={key}&api_secret={secret}&number={e164}"

    def _map_response(self, payload):
        if str(payload.get("status", "0")) != "0":
            return {"provider_error": payload.get("status_message") or "Lookup rejected"}
        return {
            "country": payload.get("country_name"),
            "national_format": payload.get("national_format"),
            "international_format": payload.get("international_format"),
            "carrier_current": payload.get("current_carrier") or payload.get("original_carrier"),
            "number_type": payload.get("lookup_outcome_message"),
        }


class TelnyxLookupProvider(HttpPhoneProvider):
    id = "telnyx"
    name = "Telnyx Number Lookup"
    env_keys = ("TELNYX_API_KEY",)
    auth_kind = "bearer"
    auth_env = ("TELNYX_API_KEY",)
    url_template = "https://api.telnyx.com/v2/number_lookup/{number}?type=carrier"
    capabilities = ("validity", "country", "carrier_current", "number_type", "portability")
    cost_per_lookup = 0.002
    docs_url = "https://developers.telnyx.com/docs/api/v2/numbers"

    def _map_response(self, payload):
        data = payload.get("data") or {}
        carrier = data.get("carrier") or {}
        portability = data.get("portability") or {}
        return {
            "country": data.get("country_code"),
            "national_format": data.get("national_format"),
            "carrier_current": carrier.get("name"),
            "number_type": carrier.get("type"),
            "portable": portability.get("portable"),
            "ported": portability.get("ported"),
            "portability_status": portability.get("status"),
        }


class TelesignPhoneIdProvider(HttpPhoneProvider):
    id = "telesign"
    name = "Telesign Phone ID"
    env_keys = ("TELESIGN_CUSTOMER_ID", "TELESIGN_API_KEY")
    auth_kind = "basic"
    auth_env = ("TELESIGN_CUSTOMER_ID", "TELESIGN_API_KEY")
    url_template = "https://rest-ww.telesign.com/v1/phoneid/{number}"
    method = "POST"
    capabilities = ("validity", "carrier_current", "number_type", "region", "fraud_risk")
    cost_per_lookup = 0.006
    docs_url = "https://developer.telesign.com/enterprise/docs/phone-id-overview"

    def _map_response(self, payload):
        numbering = payload.get("numbering") or {}
        original = numbering.get("original_carrier") or {}
        cleansed = numbering.get("cleansed_carrier") or {}
        phone_type = payload.get("phone_type") or {}
        location = payload.get("location") or {}
        return {
            "carrier_original": original.get("name"),
            "carrier_current": cleansed.get("name"),
            "number_type": phone_type.get("description"),
            "region": location.get("city") or location.get("state"),
            "country": location.get("country_code"),
        }


class AbstractPhoneProvider(HttpPhoneProvider):
    id = "abstract"
    name = "Abstract Phone Validation"
    env_keys = ("ABSTRACT_PHONE_API_KEY",)
    url_template = "https://phonevalidation.abstractapi.com/v1/?phone={number}"
    capabilities = ("validity", "country", "number_type", "carrier_current", "region")
    cost_per_lookup = 0.004
    docs_url = "https://docs.abstract.com/reference/phone-validation-api"

    def _url(self, e164: str) -> str:
        key = os.environ.get("ABSTRACT_PHONE_API_KEY", "")
        return f"https://phonevalidation.abstractapi.com/v1/?api_key={key}&phone={e164}"

    def _map_response(self, payload):
        country = payload.get("country") or {}
        fmt = payload.get("format") or {}
        return {
            "valid": payload.get("valid"),
            "country": country.get("name"),
            "country_code": country.get("prefix"),
            "international_format": fmt.get("international"),
            "national_format": fmt.get("national"),
            "region": payload.get("location"),
            "carrier_current": payload.get("carrier"),
            "number_type": payload.get("type"),
        }


PROVIDERS: tuple[PhoneProvider, ...] = (
    LocalValidationProvider(),
    NumverifyProvider(),
    IPQualityScorePhoneProvider(),
    TwilioLookupProvider(),
    VonageNumberInsightProvider(),
    TelnyxLookupProvider(),
    TelesignPhoneIdProvider(),
    AbstractPhoneProvider(),
)


def get_provider(provider_id: str) -> PhoneProvider | None:
    return next((p for p in PROVIDERS if p.id == provider_id), None)


def list_providers() -> list[dict[str, Any]]:
    return [p.descriptor() for p in PROVIDERS]
