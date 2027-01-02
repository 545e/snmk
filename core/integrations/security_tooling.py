"""
SNMK - Security tooling & service adapters
==========================================

API-backed integrations for the unified Tool Integration Registry:

* IP intelligence (IP2Location.io, legacy IPInfoDB),
* Slack notifications,
* Bettercap lab sensor (local REST API),
* Security Headers API,
* Snyk.

Every adapter performs a real, documented request in
:meth:`test_connection`. Missing credentials are reported as
``NOT_CONFIGURED``; they are never treated as connected.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import time
from typing import Any

import httpx

from core.app_security import redact_sensitive_evidence
from core.error_sanitizer import safe_error
from core.integrations.base import BaseIntegrationAdapter
from core.integrations.endpoint_policy import (
    EndpointPolicyError,
    validate_integration_endpoint,
)
from core.tls_policy import client_kwargs

_GEO_ACCURACY_NOTE = (
    "IP geolocation is approximate (often city-level or worse) and is never "
    "proof of a person's physical location. It is kept separate from image EXIF GPS."
)


def _latency(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)


_SENSITIVE_EVENT_KEY = re.compile(
    r"(pass(word)?|user(name)?|token|secret|hash|cookie|authorization|credential)", re.IGNORECASE
)


def _redact_event(value: Any, depth: int = 0) -> Any:
    """Drops credential-bearing fields and redacts strings from Bettercap events."""
    if depth > 5:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {
            key: _redact_event(item, depth + 1)
            for key, item in value.items()
            if not _SENSITIVE_EVENT_KEY.search(str(key))
        }
    if isinstance(value, (list, tuple)):
        return [_redact_event(item, depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return redact_sensitive_evidence(value[:500]) or ""
    return value


class IP2LocationAdapter(BaseIntegrationAdapter):
    provider_id = "ip2location"
    display_name = "IP2Location.io"
    category = "ip_intelligence"
    description = "IP geolocation, ASN, ISP and network intelligence (successor to the IPInfoDB registration API)."
    documentation_url = "https://www.ip2location.io/documentation"
    required_permissions = ["API Key"]
    setup_instructions = (
        "1. Register at https://www.ip2location.io/.\n"
        "2. Copy your API key from the dashboard.\n"
        "3. Paste it here (or set IP2LOCATION_API_KEY)."
    )
    api_base = "https://api.ip2location.io"

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [{"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "IP2Location API key"}]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = (credentials.get("api_key") or "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "IP2Location API key missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            base = validate_integration_endpoint(endpoint_url or self.api_base, provider_id=self.provider_id)
            async with httpx.AsyncClient(**client_kwargs(timeout=8.0)) as client:
                res = await client.get(base, params={"key": api_key, "ip": "8.8.8.8"})
            latency = _latency(start)
            if res.status_code == 200:
                data = res.json()
                return {
                    "success": True, "status": "CONNECTED",
                    "message": f"IP2Location responded for 8.8.8.8 ({data.get('country_code') or 'unknown country'}).",
                    "latency_ms": latency,
                }
            if res.status_code in (401, 403):
                return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid IP2Location API key.", "latency_ms": latency}
            return {"success": False, "status": "ERROR", "message": f"IP2Location returned HTTP {res.status_code}.", "latency_ms": latency}
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "message": safe_error("Endpoint blocked.", exc), "latency_ms": 0}
        except Exception as exc:  # noqa: BLE001 - sanitized
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("IP intelligence provider is unreachable.", exc), "latency_ms": _latency(start)}

    async def lookup(self, ip: str, api_key: str) -> dict[str, Any]:
        """Normalized IP intelligence result for one address."""
        ipaddress.ip_address(ip)  # validates the input, raises ValueError
        async with httpx.AsyncClient(**client_kwargs(timeout=8.0)) as client:
            res = await client.get(self.api_base, params={"key": api_key, "ip": ip})
        if res.status_code != 200:
            raise ValueError(f"IP2Location returned HTTP {res.status_code}.")
        data = res.json()
        return {
            "provider": self.provider_id,
            "ip": data.get("ip", ip),
            "country": data.get("country_name"),
            "country_code": data.get("country_code"),
            "region": data.get("region_name"),
            "city": data.get("city_name"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "timezone": data.get("time_zone"),
            "asn": data.get("asn"),
            "organization": data.get("as"),
            "isp": data.get("isp"),
            "accuracy_note": _GEO_ACCURACY_NOTE,
        }


class IPInfoDBAdapter(BaseIntegrationAdapter):
    provider_id = "ipinfodb"
    display_name = "IPInfoDB (legacy)"
    category = "ip_intelligence"
    description = "Legacy IP geolocation API. New registrations moved to IP2Location.io; use it only if your existing account still works."
    documentation_url = "https://www.ipinfodb.com/api"
    required_permissions = ["API Key"]
    setup_instructions = (
        "This is the legacy IPInfoDB API. IPInfoDB registration has moved to "
        "IP2Location.io - prefer the IP2Location integration for new accounts. "
        "Paste an existing IPInfoDB key only if it still authenticates."
    )
    api_base = "https://api.ipinfodb.com/v3/ip-city/"

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [{"key": "api_key", "label": "Legacy API Key", "type": "password", "required": True, "placeholder": "IPInfoDB key"}]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = (credentials.get("api_key") or "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "IPInfoDB API key missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            base = validate_integration_endpoint(endpoint_url or self.api_base, provider_id=self.provider_id)
            async with httpx.AsyncClient(**client_kwargs(timeout=8.0)) as client:
                res = await client.get(base, params={"key": api_key, "ip": "8.8.8.8", "format": "json"})
            latency = _latency(start)
            if res.status_code != 200:
                return {"success": False, "status": "ERROR", "message": f"IPInfoDB returned HTTP {res.status_code}.", "latency_ms": latency}
            data = res.json()
            if str(data.get("statusCode", "")).upper() == "OK":
                return {"success": True, "status": "CONNECTED", "message": "Legacy IPInfoDB API responded.", "latency_ms": latency}
            return {
                "success": False, "status": "AUTHENTICATION_FAILED" if "key" in str(data).lower() else "ERROR",
                "message": f"IPInfoDB: {data.get('statusMessage') or 'unexpected response'}.",
                "latency_ms": latency,
            }
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "message": safe_error("Endpoint blocked.", exc), "latency_ms": 0}
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("IP intelligence provider is unreachable.", exc), "latency_ms": _latency(start)}


class SlackAdapter(BaseIntegrationAdapter):
    provider_id = "slack"
    display_name = "Slack Notifications"
    category = "notification"
    description = "Security notifications via the official Slack Web API or an incoming webhook."
    documentation_url = "https://api.slack.com/messaging/webhooks"
    required_permissions = ["Incoming webhook or chat:write bot scope"]
    setup_instructions = (
        "Option A (webhook): create an Incoming Webhook at https://api.slack.com/apps and paste its URL.\n"
        "Option B (bot): create a bot token with chat:write and paste it."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "webhook_url", "label": "Incoming Webhook URL", "type": "password", "required": False, "placeholder": "https://hooks.slack.com/services/..."},
            {"key": "bot_token", "label": "Bot Token (optional)", "type": "password", "required": False, "placeholder": "xoxb-..."},
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        bot_token = (credentials.get("bot_token") or "").strip()
        webhook_url = (credentials.get("webhook_url") or endpoint_url or "").strip()
        if not bot_token and not webhook_url:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Set a Slack webhook URL or bot token.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(**client_kwargs(timeout=8.0)) as client:
                if bot_token:
                    res = await client.post("https://slack.com/api/auth.test", headers={"Authorization": f"Bearer {bot_token}"})
                    latency = _latency(start)
                    data = res.json()
                    if data.get("ok"):
                        return {"success": True, "status": "CONNECTED", "message": f"Slack bot authenticated for team '{data.get('team')}'.", "latency_ms": latency}
                    return {"success": False, "status": "AUTHENTICATION_FAILED", "message": f"Slack: {data.get('error') or 'invalid token'}.", "latency_ms": latency}
                safe_url = validate_integration_endpoint(webhook_url, provider_id=self.provider_id)
                res = await client.post(safe_url, json={"text": "SNMK connectivity test: Slack notifications are configured."})
                latency = _latency(start)
                if res.status_code == 200 and res.text.strip() == "ok":
                    return {"success": True, "status": "CONNECTED", "message": "Slack webhook accepted a test message.", "latency_ms": latency}
                return {"success": False, "status": "ERROR", "message": f"Slack webhook returned HTTP {res.status_code}.", "latency_ms": latency}
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "message": safe_error("Endpoint blocked.", exc), "latency_ms": 0}
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Slack is unreachable.", exc), "latency_ms": _latency(start)}

    async def send(self, credentials: dict[str, str], text: str, blocks: list[dict[str, Any]] | None = None) -> bool:
        """Sends a notification (never includes secrets or evidence)."""
        payload: dict[str, Any] = {"text": text}
        if blocks:
            payload["blocks"] = blocks
        bot_token = (credentials.get("bot_token") or "").strip()
        webhook_url = (credentials.get("webhook_url") or "").strip()
        try:
            async with httpx.AsyncClient(**client_kwargs(timeout=8.0)) as client:
                if bot_token:
                    res = await client.post(
                        "https://slack.com/api/chat.postMessage",
                        headers={"Authorization": f"Bearer {bot_token}"},
                        json={**payload, "channel": credentials.get("channel") or "#security"},
                    )
                    return bool(res.json().get("ok"))
                safe_url = validate_integration_endpoint(webhook_url, provider_id=self.provider_id)
                res = await client.post(safe_url, json=payload)
                return res.status_code == 200
        except Exception:  # noqa: BLE001 - notification failure must not break the caller
            return False


class BettercapAdapter(BaseIntegrationAdapter):
    provider_id = "bettercap"
    display_name = "Bettercap Lab Sensor"
    category = "network_security"
    description = "Authorized passive network discovery and event collection from a local Bettercap REST API."
    documentation_url = "https://www.bettercap.org/modules/core/"
    required_permissions = ["REST API access (local)"]
    setup_instructions = (
        "1. Run Bettercap on an isolated lab interface.\n"
        "2. Set api.rest.username / api.rest.password and bind the API to localhost.\n"
        "3. Provide the endpoint (e.g. http://127.0.0.1:8081), username and password."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "endpoint_url", "label": "REST Endpoint", "type": "url", "required": True, "placeholder": "http://127.0.0.1:8081"},
            {"key": "username", "label": "API Username", "type": "text", "required": True, "placeholder": "user"},
            {"key": "password", "label": "API Password", "type": "password", "required": True, "placeholder": "password"},
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        url = (endpoint_url or credentials.get("endpoint_url") or "").rstrip("/")
        username = (credentials.get("username") or "").strip()
        password = (credentials.get("password") or "").strip()
        if not url or not username or not password:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Endpoint, username and password are required.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            # A local lab sensor legitimately lives on loopback / a private LAN.
            url = validate_integration_endpoint(url, provider_id=self.provider_id, allow_private_addresses=True)
            async with httpx.AsyncClient(**client_kwargs(timeout=8.0)) as client:
                res = await client.get(f"{url}/api/session", auth=(username, password))
            latency = _latency(start)
            if res.status_code == 200:
                return {"success": True, "status": "CONNECTED", "message": "Bettercap REST API responded.", "latency_ms": latency, "mode": "passive"}
            if res.status_code in (401, 403):
                return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid Bettercap credentials.", "latency_ms": latency}
            return {"success": False, "status": "ERROR", "message": f"Bettercap returned HTTP {res.status_code}.", "latency_ms": latency}
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "message": safe_error("Endpoint blocked.", exc), "latency_ms": 0}
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Bettercap is unreachable.", exc), "latency_ms": _latency(start)}

    @staticmethod
    def _base_url(credentials: dict[str, str]) -> tuple[str, tuple[str, str]]:
        url = (credentials.get("endpoint_url") or "").rstrip("/")
        username = (credentials.get("username") or "").strip()
        password = (credentials.get("password") or "").strip()
        if not url or not username or not password:
            raise ValueError("Bettercap endpoint, username and password are required.")
        url = validate_integration_endpoint(url, provider_id="bettercap", allow_private_addresses=True)
        return url, (username, password)

    async def get_session(self, credentials: dict[str, str]) -> dict[str, Any]:
        """Returns the passive session information from the lab sensor."""
        url, auth = self._base_url(credentials)
        async with httpx.AsyncClient(**client_kwargs(timeout=8.0)) as client:
            res = await client.get(f"{url}/api/session", auth=auth)
        if res.status_code != 200:
            raise ValueError(f"Bettercap returned HTTP {res.status_code}.")
        data = res.json()
        return {
            "interface": (data.get("interface") or {}).get("name") if isinstance(data.get("interface"), dict) else data.get("interface"),
            "gateway": data.get("gateway"),
            "version": data.get("version"),
            "mode": "passive",
        }

    async def fetch_events(self, credentials: dict[str, str], limit: int = 100) -> list[dict[str, Any]]:
        """Fetches and redacts Bettercap events (captured credentials never leave)."""
        url, auth = self._base_url(credentials)
        async with httpx.AsyncClient(**client_kwargs(timeout=8.0)) as client:
            res = await client.get(f"{url}/api/events", auth=auth)
        if res.status_code != 200:
            raise ValueError(f"Bettercap returned HTTP {res.status_code}.")
        raw = res.json()
        events = raw if isinstance(raw, list) else []
        out = []
        for event in events[: max(1, min(limit, 500))]:
            if not isinstance(event, dict):
                continue
            out.append({
                "tag": str(event.get("tag") or "event")[:80],
                "time": event.get("time"),
                "data": _redact_event(event.get("data")),
            })
        return out


class LocalSecurityHeadersAdapter(BaseIntegrationAdapter):
    provider_id = "local_security_headers"
    display_name = "SNMK Local Security Headers Analyzer"
    category = "web_security"
    description = "FREE local, offline HTTP security header analyzer (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy). Replaces discontinued SecurityHeaders.com API."
    documentation_url = "https://owasp.org/www-project-secure-headers/"
    required_permissions = []
    setup_instructions = (
        "Free Local Mode — no API key required.\n"
        "Open Web Security Headers in SNMK and paste raw HTTP response headers from an authorized assessment."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return []

    async def test_connection(self, credentials: dict[str, str] | None = None, endpoint_url: str | None = None) -> dict[str, Any]:
        start = time.perf_counter()
        from core.web_security.manual_import import analyze_manual_headers
        sample = analyze_manual_headers(
            "HTTP/1.1 200 OK\nX-Content-Type-Options: nosniff\nReferrer-Policy: strict-origin-when-cross-origin",
            target_url="https://self-check.local/",
        )
        ok = (not sample["empty"]) and isinstance(sample.get("score"), int)
        return {
            "success": ok,
            "status": "CONNECTED" if ok else "ERROR",
            "message": "Free Local Mode ready — local analyzer operational with zero external calls." if ok else "Local header analyzer self-check failed.",
            "latency_ms": _latency(start),
        }


class SecurityHeadersAdapter(BaseIntegrationAdapter):
    provider_id = "securityheaders"
    display_name = "Security Headers API (Discontinued)"
    category = "web_security"
    description = "DISCONTINUED external API (securityheaders.com). Use SNMK Local Security Headers Analyzer (Free Local Mode, no API key required) instead."
    documentation_url = "https://securityheaders.com/api/"
    required_permissions = ["Discontinued"]
    setup_instructions = (
        "DISCONTINUED: The SecurityHeaders.com subscription API has been discontinued.\n"
        "Use 'SNMK Local Security Headers Analyzer' (Free Local Mode, zero API key required) instead."
    )
    api_base = "https://api.securityheaders.com/"

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [{"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "Security Headers API key"}]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        return {
            "success": False,
            "status": "DISCONTINUED",
            "message": "SecurityHeaders.com API is discontinued. Use SNMK Local Security Headers Analyzer (Free Keyless) instead.",
            "latency_ms": 0,
        }

    async def scan(self, api_key: str, target: str, follow_redirects: bool = True) -> dict[str, Any]:
        """Runs a documented scan and returns the graded summary."""
        async with httpx.AsyncClient(**client_kwargs(timeout=20.0)) as client:
            res = await client.get(
                self.api_base,
                params={"q": target, "hide": "on", "followRedirects": "on" if follow_redirects else "off"},
                headers={"x-api-key": api_key},
            )
        if res.status_code != 200:
            raise ValueError(f"Security Headers API returned HTTP {res.status_code}.")
        data = res.json()
        summary = data.get("summary", {})
        return {
            "provider": self.provider_id,
            "site": summary.get("site"),
            "grade": summary.get("grade"),
            "grade_cap": summary.get("gradeCap"),
            "ip": summary.get("ip"),
            "timestamp": summary.get("timestamp"),
            "header_grades": summary.get("headers", {}),
            "missing_headers": data.get("missingHeaders", []),
            "validation_errors": data.get("validationErrors", {}),
        }


class SnykAdapter(BaseIntegrationAdapter):
    provider_id = "snyk"
    display_name = "Snyk"
    category = "code_security"
    description = "Developer security platform: Open Source (SCA), Code (SAST), Container and IaC."
    documentation_url = "https://docs.snyk.io/"
    required_permissions = ["API token (read)", "CLI authenticated"]
    setup_instructions = (
        "1. Create an API token at https://app.snyk.io/account.\n"
        "2. Paste it here (or set SNYK_TOKEN).\n"
        "3. Install the CLI with 'npm install -g snyk' for local scans."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [{"key": "api_token", "label": "API Token", "type": "password", "required": True, "placeholder": "Snyk API token"}]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        token = (credentials.get("api_token") or "").strip()
        if not token:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Snyk API token missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(**client_kwargs(timeout=10.0)) as client:
                res = await client.get("https://api.snyk.io/v1/user/me", headers={"Authorization": f"token {token}"})
            latency = _latency(start)
            if res.status_code == 200:
                data = res.json()
                cli = shutil.which("snyk") or shutil.which("snyk.exe") or shutil.which("snyk.cmd")
                return {
                    "success": True, "status": "CONNECTED",
                    "message": f"Snyk authenticated as {data.get('username') or data.get('email') or 'user'}. CLI: {'available' if cli else 'not installed'}.",
                    "latency_ms": latency,
                    "details": {"cli_available": bool(cli), "cli_path": cli},
                }
            if res.status_code in (401, 403):
                return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid Snyk API token.", "latency_ms": latency}
            return {"success": False, "status": "ERROR", "message": f"Snyk returned HTTP {res.status_code}.", "latency_ms": latency}
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Snyk is unreachable.", exc), "latency_ms": _latency(start)}


class ZapAdapter(BaseIntegrationAdapter):
    provider_id = "owasp_zap"
    display_name = "OWASP ZAP"
    category = "web_security"
    description = "Dynamic application security testing through the ZAP daemon JSON API (passive by default)."
    documentation_url = "https://www.zaproxy.org/docs/api/"
    required_permissions = ["API Key"]
    setup_instructions = (
        "1. Start ZAP in daemon mode on an isolated host.\n"
        "2. Set a strong API key (zap.sh -daemon -config api.key=<key>).\n"
        "3. Provide the API URL (e.g. http://127.0.0.1:8080) and the key."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_url", "label": "API URL", "type": "url", "required": True, "placeholder": "http://127.0.0.1:8080"},
            {"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "ZAP API key"},
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_url = (endpoint_url or credentials.get("api_url") or "").strip()
        api_key = (credentials.get("api_key") or "").strip()
        if not api_url or not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "ZAP API URL and key are required.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            from core.integrations.zap_client import ZapClient

            info = await ZapClient(api_url, api_key).status()
            return {
                "success": True, "status": "CONNECTED",
                "message": f"ZAP {info.get('version')} responded (passive records pending: {info.get('passive_records_pending', 0)}).",
                "latency_ms": _latency(start),
                "details": info,
            }
        except Exception as exc:  # noqa: BLE001 - sanitized
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("ZAP is unreachable.", exc), "latency_ms": _latency(start)}
