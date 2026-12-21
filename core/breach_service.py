"""Breach Exposure provider adapter (Have I Been Pwned).

Only the public breach catalogue is fetched in this checkout. Personal account
checks and verified-domain summaries stay disabled until the deployment has a
verified account mailbox, a HIBP subscription and a local domain authorization
record. No personal identifier is ever sent by the public catalogue request.

Safety rules
------------
* Fixed HTTPS origin, no redirects, bounded response size and timeout.
* Provider text is untrusted: HTML is stripped and only plain text is returned.
* A provider failure is reported as a failure, never as zero incidents.
* The API key is read server-side and never included in the catalogue request.
"""

from __future__ import annotations

import os
import re
import time
from datetime import datetime, timezone
from typing import Any

import httpx

HIBP_ORIGIN = "https://haveibeenpwned.com"
HIBP_API = HIBP_ORIGIN + "/api/v3"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
CATALOGUE_MIN_REFRESH_SECONDS = 60

_cache: dict[str, Any] = {"incidents": None, "fetched_at": None}
_last_refresh_monotonic = 0.0


class BreachProviderError(Exception):
    """Provider failure with a stable, non-sensitive code."""

    def __init__(self, code: str, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retry_after = retry_after


def _env_on(name: str, default: str = "false") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


def catalogue_enabled() -> bool:
    return _env_on("BREACH_CATALOGUE_ENABLED", "true")


def self_check_enabled() -> bool:
    return _env_on("BREACH_SELF_CHECK_ENABLED", "false")


def domain_summary_enabled() -> bool:
    return _env_on("BREACH_DOMAIN_SUMMARY_ENABLED", "false")


def api_key_configured() -> bool:
    return bool((os.environ.get("HIBP_API_KEY") or "").strip())


def user_agent() -> str:
    raw = (os.environ.get("HIBP_USER_AGENT") or "SNMK-ExposureReview").strip()
    # Header-injection guard: a User-Agent is one line.
    return re.sub(r"[\r\n\x00]", "", raw)[:200] or "SNMK-ExposureReview"


def _timeout_seconds() -> float:
    try:
        value = float(os.environ.get("PROVIDER_TIMEOUT_SECONDS", "8"))
    except ValueError:
        value = 8.0
    return min(max(value, 1.0), 30.0)


def capabilities() -> dict[str, Any]:
    """Redacted capability report. Performs no provider call."""
    self_reason = None
    if not self_check_enabled():
        self_reason = "BREACH_SELF_CHECK_ENABLED is false."
    elif not api_key_configured():
        self_reason = "HIBP_API_KEY is not configured."
    else:
        self_reason = "No verified account mailbox is available for the signed-in account."

    domain_reason = None
    if not domain_summary_enabled():
        domain_reason = "BREACH_DOMAIN_SUMMARY_ENABLED is false."
    elif not api_key_configured():
        domain_reason = "HIBP_API_KEY is not configured."
    else:
        domain_reason = "No locally authorized tenant domain is registered."

    return {
        "provider": "Have I Been Pwned",
        "provider_url": HIBP_ORIGIN,
        "attribution": "Source: Have I Been Pwned (https://haveibeenpwned.com/). Breach summaries are CC BY 4.0.",
        "catalogue": {"enabled": catalogue_enabled(), "requires_key": False},
        "self_check": {
            "enabled": bool(self_check_enabled() and api_key_configured() and not self_reason),
            "requires_verified_email": True,
            "reason": self_reason,
        },
        "domain_summary": {
            "enabled": bool(domain_summary_enabled() and api_key_configured() and not domain_reason),
            "requires_verified_domain": True,
            "reason": domain_reason,
        },
        "personal_export_enabled": _env_on("BREACH_PERSONAL_EXPORT_ENABLED", "false"),
        "cached_catalogue_fetched_at": _cache.get("fetched_at"),
    }


def _strip_html(value: Any) -> str:
    text = re.sub(r"<[^>]*>", " ", str(value or ""))
    text = re.sub(r"&[a-zA-Z#0-9]+;", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:4000]


def _bounded_int(value: Any) -> int | None:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return None


def _normalize_incident(raw: dict[str, Any]) -> dict[str, Any]:
    data_classes = [str(c)[:120] for c in (raw.get("DataClasses") or []) if isinstance(c, (str, int))][:50]
    return {
        "name": str(raw.get("Name") or "")[:200],
        "title": _strip_html(raw.get("Title"))[:300],
        "domain": str(raw.get("Domain") or "")[:253],
        "breach_date": str(raw.get("BreachDate") or "")[:20],
        "added_date": str(raw.get("AddedDate") or "")[:40],
        "modified_date": str(raw.get("ModifiedDate") or "")[:40],
        "pwn_count": _bounded_int(raw.get("PwnCount")),
        "data_classes": data_classes,
        "is_verified": bool(raw.get("IsVerified")),
        "is_sensitive": bool(raw.get("IsSensitive")),
        "description": _strip_html(raw.get("Description")),
        "reports_phone_numbers": any("phone" in c.lower() for c in data_classes),
    }


async def fetch_public_catalogue(force: bool = False) -> dict[str, Any]:
    """Fetch and normalize the public breach catalogue.

    The request contains no account, email, phone, contact, coordinate or
    Telegram identifier. Callers must explicitly refresh; nothing is fetched on
    page open.
    """
    global _last_refresh_monotonic
    if not catalogue_enabled():
        raise BreachProviderError("disabled", "Public breach catalogue access is disabled.")
    now = time.monotonic()
    if not force and _cache.get("incidents") is not None:
        return {"incidents": _cache["incidents"], "fetched_at": _cache["fetched_at"], "cached": True}
    wait = CATALOGUE_MIN_REFRESH_SECONDS - (now - _last_refresh_monotonic)
    if _last_refresh_monotonic and wait > 0:
        raise BreachProviderError("rate_limited", "Catalogue refresh is throttled locally.", int(wait) + 1)

    headers = {"User-Agent": user_agent(), "Accept": "application/json"}
    url = HIBP_API + "/breaches"
    try:
        async with httpx.AsyncClient(timeout=_timeout_seconds(), follow_redirects=False, headers=headers) as client:
            async with client.stream("GET", url) as response:
                if response.status_code == 429:
                    retry = response.headers.get("Retry-After")
                    raise BreachProviderError("rate_limited", "The provider rate limit was reached.",
                                              int(retry) if str(retry or "").isdigit() else None)
                if response.status_code in (401, 403):
                    raise BreachProviderError("access_denied", "The provider refused access.")
                if response.status_code >= 500:
                    raise BreachProviderError("unavailable", "The provider is temporarily unavailable.")
                if response.status_code != 200:
                    raise BreachProviderError("provider_error", "The provider returned an unexpected status.")
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        raise BreachProviderError("response_too_large", "The provider response exceeded the size limit.")
                    chunks.append(chunk)
        import json
        payload = json.loads(b"".join(chunks).decode("utf-8", "replace"))
        if not isinstance(payload, list):
            raise BreachProviderError("malformed", "The provider returned malformed catalogue data.")
        incidents = [_normalize_incident(item) for item in payload if isinstance(item, dict)]
    except httpx.TimeoutException as exc:
        raise BreachProviderError("unavailable", "The provider request timed out.") from exc
    except httpx.HTTPError as exc:
        raise BreachProviderError("unavailable", "The provider could not be reached.") from exc
    except ValueError as exc:
        raise BreachProviderError("malformed", "The provider returned malformed catalogue data.") from exc

    fetched_at = datetime.now(timezone.utc).isoformat()
    _cache["incidents"] = incidents
    _cache["fetched_at"] = fetched_at
    _last_refresh_monotonic = time.monotonic()
    return {"incidents": incidents, "fetched_at": fetched_at, "cached": False}


def reset_catalogue_cache() -> None:
    """Test helper: clears the in-memory public catalogue cache."""
    global _last_refresh_monotonic
    _cache["incidents"] = None
    _cache["fetched_at"] = None
    _last_refresh_monotonic = 0.0
