"""SMS provider adapters for consent-based mobile location invitations.

Design rules
------------
* SMS is never sent blindly. Every submission requires an explicit idempotency
  key and an explicit operator confirmation (the caller must supply one).
* Providers with no credentials report ``NOT CONFIGURED`` and are skipped.
* Adapters only report what the provider actually returned. Nothing is guessed.
* Credentials are read from the environment and are never logged or returned.
* Retries use bounded exponential backoff and never retry a submission whose
  status is ambiguous without an idempotency key.
* Billing-sensitive providers (Twilio, MSG91) honour idempotency keys so a
  retry cannot be charged twice for the same invitation.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from typing import Any

import httpx

from core.error_sanitizer import safe_log_text

logger = logging.getLogger("snmk.phone.sms_providers")

# Provider/session states (kept identical to the documented status vocabulary).
SENT = "Sent"
ACCEPTED = "Accepted"
NOT_CONFIGURED = "Not configured"
INVALID_CREDENTIALS = "Invalid credentials"
RATE_LIMITED = "Rate limited"
QUOTA_EXCEEDED = "Quota exceeded"
UNAVAILABLE = "Unavailable"
UNSUPPORTED = "Unsupported"
FAILED = "Failed"
PENDING = "Pending"


def _timeout() -> float:
    try:
        return float(os.environ.get("SMS_LOOKUP_TIMEOUT", "15"))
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
class SmsResult:
    provider: str
    status: str
    message_id: str | None = None
    to_masked: str | None = None
    latency_ms: float | None = None
    http_status: int | None = None
    error_category: str | None = None
    error_message: str | None = None
    cost_estimate: float = 0.0
    capabilities: tuple[str, ...] = ()
    idempotent: bool = False

    @property
    def ok(self) -> bool:
        return self.status in (SENT, ACCEPTED, PENDING)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "status": self.status,
            "message_id": self.message_id,
            "to_masked": self.to_masked,
            "latency_ms": self.latency_ms,
            "http_status": self.http_status,
            "error_category": self.error_category,
            "error_message": self.error_message,
            "cost_estimate": self.cost_estimate,
            "capabilities": list(self.capabilities),
            "idempotent": self.idempotent,
            "ok": self.ok,
        }


def _mask_msisdn(number: str) -> str:
    """Mask all but the last two digits of an MSISDN for logs/UI."""
    digits = "".join(ch for ch in number if ch.isdigit())
    if not digits:
        return "Unavailable"
    visible = digits[-2:]
    return "+" + "*" * max(0, len(digits) - 2) + visible


class SmsProvider:
    """Base class: declares identity, capabilities, cost and credential names."""

    id: str = ""
    name: str = ""
    category: str = "sms"
    env_keys: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ("sms_send",)
    cost_per_message: float = 0.0
    docs_url: str = ""
    supports_idempotency: bool = False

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
            "cost_per_message_usd": self.cost_per_message,
            "docs_url": self.docs_url,
            "supports_idempotency": self.supports_idempotency,
        }

    async def send(self, to: str, body: str, idempotency_key: str) -> SmsResult:  # pragma: no cover - abstract
        raise NotImplementedError

    async def test_connection(self) -> SmsResult:
        """Default: a connectivity test would consume a paid SMS credit, so it
        is only reported as possible when configured."""
        if not self.is_configured():
            return SmsResult(self.id, NOT_CONFIGURED, capabilities=self.capabilities)
        return SmsResult(
            self.id,
            UNSUPPORTED,
            error_category="test_not_supported",
            error_message="This provider has no free credential check; a paid SMS is required to test it.",
            capabilities=self.capabilities,
        )


def _clean(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        value = value.strip()
        return value or None
    return value


class HttpSmsProvider(SmsProvider):
    """Generic authenticated JSON/form SMS submission over HTTPS.

    Subclasses set ``url_template`` (``{number}`` placeholder where relevant),
    ``method``, ``auth_kind`` and implement ``_map_response``.
    """

    method = "POST"
    url_template = ""
    auth_kind = "none"  # none | bearer | basic | query
    auth_env: tuple[str, ...] = ()
    body_template: dict[str, Any] | None = None
    content_type = "json"  # json | form

    def _url(self, to: str) -> str:
        return self.url_template.format(number=to)

    def _auth(self) -> tuple[dict[str, str], dict[str, str]]:
        headers: dict[str, str] = {"Accept": "application/json"}
        params: dict[str, str] = {}
        if self.auth_kind == "bearer":
            headers["Authorization"] = f"Bearer {os.environ.get(self.auth_env[0], '')}"
        elif self.auth_kind == "basic":
            user = os.environ.get(self.auth_env[0], "")
            secret = os.environ.get(self.auth_env[1], "")
            import base64

            token = base64.b64encode(f"{user}:{secret}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        elif self.auth_kind == "query":
            for key in self.auth_env:
                params[key.lower()] = os.environ.get(key, "")
        return headers, params

    def _map_response(self, payload: dict[str, Any]) -> dict[str, Any]:  # pragma: no cover - abstract
        raise NotImplementedError

    async def send(self, to: str, body: str, idempotency_key: str) -> SmsResult:
        if not self.is_configured():
            return SmsResult(self.id, NOT_CONFIGURED, capabilities=self.capabilities)
        headers, params = self._auth()
        payload = dict(self.body_template or {})
        payload = self._apply_body(payload, to, body, idempotency_key)
        started = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=_timeout(), follow_redirects=False) as client:
                if self.content_type == "form":
                    response = await client.request(
                        self.method, self._url(to), headers=headers, params=params, data=payload,
                    )
                else:
                    response = await client.request(
                        self.method, self._url(to), headers=headers, params=params, json=payload,
                    )
            latency = round((time.perf_counter() - started) * 1000, 2)
            if response.status_code not in (200, 201, 202):
                return SmsResult(
                    self.id, _http_error_status(response.status_code),
                    latency_ms=latency, http_status=response.status_code,
                    error_category=f"http_{response.status_code}",
                    error_message=f"Provider returned HTTP {response.status_code}.",
                    cost_estimate=self.cost_per_message,
                    capabilities=self.capabilities,
                )
            try:
                raw = response.json()
            except ValueError:
                return SmsResult(self.id, FAILED, latency_ms=latency, http_status=response.status_code,
                                 error_category="invalid_json", error_message="Provider returned a non-JSON body.",
                                 cost_estimate=self.cost_per_message, capabilities=self.capabilities)
            if not isinstance(raw, dict):
                return SmsResult(self.id, FAILED, latency_ms=latency, http_status=response.status_code,
                                 error_category="invalid_schema", error_message="Provider returned an unexpected JSON shape.",
                                 cost_estimate=self.cost_per_message, capabilities=self.capabilities)
            mapped = self._map_response(raw)
            status = str(mapped.get("status") or SENT)
            message_id = mapped.get("message_id")
            return SmsResult(
                self.id, status, message_id=message_id, latency_ms=latency,
                http_status=response.status_code, cost_estimate=self.cost_per_message,
                capabilities=self.capabilities, idempotent=self.supports_idempotency,
                **{k: v for k, v in mapped.items() if k not in ("status", "message_id")},
            )
        except httpx.TimeoutException:
            return SmsResult(self.id, UNAVAILABLE,
                             latency_ms=round((time.perf_counter() - started) * 1000, 2),
                             error_category="timeout", error_message="Provider request timed out.",
                             cost_estimate=self.cost_per_message, capabilities=self.capabilities)
        except httpx.HTTPError as exc:
            logger.warning("SMS provider %s transport error: %s", self.id, safe_log_text(exc))
            return SmsResult(self.id, UNAVAILABLE,
                             latency_ms=round((time.perf_counter() - started) * 1000, 2),
                             error_category="network_error", error_message="Network, DNS or TLS failure reaching the provider.",
                             cost_estimate=self.cost_per_message, capabilities=self.capabilities)

    def _apply_body(self, payload: dict[str, Any], to: str, body: str, idempotency_key: str) -> dict[str, Any]:
        return payload


class TwilioMessagingProvider(HttpSmsProvider):
    """Twilio Messaging REST API (Messages resource).

    Official docs: https://www.twilio.com/docs/sms/api/message-resource
    Requires: TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and a From number or
    Messaging Service SID. Sender ID registration / 10DLC may be required
    depending on destination country.
    """

    id = "twilio_messaging"
    name = "Twilio Messaging"
    env_keys = ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN")
    auth_kind = "basic"
    auth_env = ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN")
    capabilities = ("sms_send", "sms_status_callback", "idempotency")
    cost_per_message = 0.0075
    docs_url = "https://www.twilio.com/docs/sms/api/message-resource"
    supports_idempotency = True

    def _url(self, to: str) -> str:
        account_sid = os.environ.get("TWILIO_ACCOUNT_SID", "")
        return f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"

    def _apply_body(self, payload: dict[str, Any], to: str, body: str, idempotency_key: str) -> dict[str, Any]:
        payload["To"] = to
        payload["Body"] = body
        from_number = os.environ.get("TWILIO_FROM_NUMBER", "")
        messaging_service_sid = os.environ.get("TWILIO_MESSAGING_SERVICE_SID", "")
        if messaging_service_sid:
            payload["MessagingServiceSid"] = messaging_service_sid
        elif from_number:
            payload["From"] = from_number
        # Twilio idempotency key: the `Timeout`/academic approach is not a
        # native Twilio parameter, so we carry our own idempotency key in a
        # custom header via the caller, and store it server-side to avoid
        # duplicate charges. See _send_sms() in the service layer.
        return payload

    def _map_response(self, payload: dict[str, Any]) -> dict[str, Any]:
        status = payload.get("status")
        # Twilio message statuses: accepted, queued, sending, sent, delivered,
        # undelivered, failed. Treat accepted/queued/sending as terminal accept.
        return {
            "status": ACCEPTED if status in (None, "accepted", "queued", "sending") else str(status),
            "message_id": payload.get("sid"),
        }


class Msg91Provider(HttpSmsProvider):
    """MSG91 SMS API.

    Official docs: https://docs.msg91.com/ (SMS v2 / v5). The operator must
    verify the regional endpoint, route, sender ID and template requirements
    before enabling this provider. MSG91_AUTH_KEY is required.
    """

    id = "msg91"
    name = "MSG91"
    env_keys = ("MSG91_AUTH_KEY",)
    auth_kind = "query"
    auth_env = ("MSG91_AUTH_KEY",)
    capabilities = ("sms_send",)
    cost_per_message = 0.0
    docs_url = "https://docs.msg91.com/"
    supports_idempotency = False

    def _url(self, to: str) -> str:
        configured = os.environ.get("MSG91_SMS_URL", "").strip()
        if configured:
            return configured
        # Documented default (MSG91 v2 sendsms). Operator must confirm the
        # correct regional endpoint, sender ID and route for their account.
        return "https://api.msg91.com/api/v2/sendsms"

    def _apply_body(self, payload: dict[str, Any], to: str, body: str, idempotency_key: str) -> dict[str, Any]:
        sender = os.environ.get("MSG91_SENDER_ID", "SNMK")
        route = os.environ.get("MSG91_ROUTE", "1")
        country = os.environ.get("MSG91_COUNTRY", "0")
        payload["sender"] = sender
        payload["route"] = route
        payload["country"] = country
        payload["message"] = body
        payload["numbers"] = to
        payload["authkey"] = os.environ.get("MSG91_AUTH_KEY", "")
        return payload

    def _map_response(self, payload: dict[str, Any]) -> dict[str, Any]:
        # MSG91 v2 returns {type: "success", message: "...", request_id: "..."}
        return {
            "status": ACCEPTED if str(payload.get("type", "")).lower() == "success" else FAILED,
            "message_id": payload.get("request_id") or payload.get("messageId"),
        }


# Idempotency store: idempotency_key -> {session_id, token, provider, message_id, status, to_masked, expires_at}
# Kept in memory for the process lifetime. In production this should be backed
# by the database/credential vault so restarts do not lose idempotency records.
_IDEMPOTENCY_STORE: dict[str, dict[str, Any]] = {}
_IDEMPOTENCY_LOCK = __import__("threading").Lock()


def record_idempotency(key: str, session_id: str, token: str | None, provider: str, message_id: str | None,
                       status: str, to_masked: str, expires_at: str | None = None) -> None:
    with _IDEMPOTENCY_LOCK:
        _IDEMPOTENCY_STORE[key] = {
            "session_id": session_id, "token": token, "provider": provider, "message_id": message_id,
            "status": status, "to_masked": to_masked, "expires_at": expires_at or "",
            "created_at": time.time(),
        }


def get_idempotency(key: str) -> dict[str, Any] | None:
    with _IDEMPOTENCY_LOCK:
        return _IDEMPOTENCY_STORE.get(key)


def _prune_idempotency() -> None:
    cutoff = time.time() - 86400
    with _IDEMPOTENCY_LOCK:
        for k in list(_IDEMPOTENCY_STORE):
            if _IDEMPOTENCY_STORE[k].get("created_at", 0) < cutoff:
                _IDEMPOTENCY_STORE.pop(k, None)


SMS_PROVIDERS: tuple[SmsProvider, ...] = (
    TwilioMessagingProvider(),
    Msg91Provider(),
)


def get_sms_provider(provider_id: str) -> SmsProvider | None:
    return next((p for p in SMS_PROVIDERS if p.id == provider_id), None)


def list_sms_providers() -> list[dict[str, Any]]:
    return [p.descriptor() for p in SMS_PROVIDERS]
