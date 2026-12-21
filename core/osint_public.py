"""Allowlisted public OSINT adapters (Wikidata, GeoNames).

Only public organization and geography facts are retrieved. Queries that look
like a phone number, email address or other personal identifier are rejected
before any provider is contacted. Provider text is untrusted and returned as
plain data with a constructed source link.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any

import httpx

WIKIDATA_API = "https://www.wikidata.org/w/api.php"
GEONAMES_API = "https://secure.geonames.org/searchJSON"
MAX_QUERY_LENGTH = 200
MAX_RESULTS = 10
USER_AGENT = "SNMK-PublicOSINT/1.0 (authorized organization and place lookup)"


def _env_on(name: str) -> bool:
    return os.environ.get(name, "false").strip().lower() in ("1", "true", "yes", "on")


def _timeout() -> float:
    try:
        value = float(os.environ.get("PROVIDER_TIMEOUT_SECONDS", "8"))
    except ValueError:
        value = 8.0
    return min(max(value, 1.0), 30.0)


def geonames_username() -> str:
    return (os.environ.get("GEONAMES_USERNAME") or "").strip()


def wikidata_enabled() -> bool:
    return _env_on("WIKIDATA_ENABLED")


def geonames_enabled() -> bool:
    return _env_on("GEONAMES_ENABLED") and bool(geonames_username())


def provider_status() -> dict[str, Any]:
    """Redacted status. Performs no provider call."""
    return {
        "wikidata": {
            "enabled": wikidata_enabled(),
            "name": "Wikidata",
            "homepage": "https://www.wikidata.org/",
            "requires_username": False,
        },
        "geonames": {
            "enabled": geonames_enabled(),
            "name": "GeoNames",
            "homepage": "https://www.geonames.org/",
            "requires_username": True,
            "username_configured": bool(geonames_username()),
        },
        "note": "Public organization and place facts only. No personal enrichment or target reconnaissance.",
    }


class OsintQueryError(ValueError):
    """Input is not a public organization/reference/place query."""


class OsintProviderError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def clean_query(raw: str) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(raw or "")).strip()
    text = re.sub(r"\s+", " ", text)
    if not text:
        raise OsintQueryError("A public organization, official reference or place is required.")
    if len(text) > MAX_QUERY_LENGTH:
        raise OsintQueryError("Query is too long.")
    digits = sum(ch.isdigit() for ch in text)
    if text.startswith("+") or digits >= 7 or "@" in text:
        raise OsintQueryError("Enter an organization, official reference or place - not a phone number or personal identifier.")
    return text


def _fact(provider: str, subject: str, value: str, source_url: str, query_type: str,
          extra: dict[str, Any] | None = None) -> dict[str, Any]:
    fact = {
        "subject": subject[:300],
        "value": value[:1000],
        "provider": provider,
        "source_url": source_url,
        "query_type": query_type,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "verification_basis": "Public provider record (not independently verified by SNMK)",
        "retention": "transient",
    }
    if extra:
        fact.update(extra)
    return fact


async def _get_json(url: str, params: dict[str, Any]) -> Any:
    try:
        async with httpx.AsyncClient(timeout=_timeout(), follow_redirects=False,
                                     headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
            response = await client.get(url, params=params)
    except httpx.TimeoutException as exc:
        raise OsintProviderError("timeout", "The public provider timed out.") from exc
    except httpx.HTTPError as exc:
        raise OsintProviderError("unavailable", "The public provider could not be reached.") from exc
    if response.status_code == 429:
        raise OsintProviderError("rate_limited", "The public provider rate limit was reached.")
    if response.status_code >= 500:
        raise OsintProviderError("unavailable", "The public provider is temporarily unavailable.")
    if response.status_code != 200:
        raise OsintProviderError("provider_error", "The public provider returned an unexpected status.")
    try:
        return response.json()
    except ValueError as exc:
        raise OsintProviderError("malformed", "The public provider returned malformed data.") from exc


async def search_wikidata(query: str) -> list[dict[str, Any]]:
    if not wikidata_enabled():
        raise OsintProviderError("disabled", "Wikidata is disabled.")
    payload = await _get_json(WIKIDATA_API, {
        "action": "wbsearchentities", "search": query, "language": "en", "uselang": "en",
        "format": "json", "limit": MAX_RESULTS, "type": "item",
    })
    results = []
    for item in (payload.get("search") or [])[:MAX_RESULTS]:
        if not isinstance(item, dict):
            continue
        qid = str(item.get("id") or "")
        if not re.fullmatch(r"[QPL]\d+", qid):
            continue
        label = str(item.get("label") or qid)
        description = str(item.get("description") or "No public description")
        results.append(_fact("Wikidata", label, description,
                             f"https://www.wikidata.org/wiki/{qid}",
                             "public_organization_or_place", {"provider_record_id": qid}))
    return results


async def search_geonames(query: str) -> list[dict[str, Any]]:
    if not geonames_enabled():
        raise OsintProviderError("disabled", "GeoNames is disabled or has no username.")
    payload = await _get_json(GEONAMES_API, {
        "q": query, "maxRows": MAX_RESULTS, "username": geonames_username(),
        "style": "FULL", "featureClass": "P",
    })
    results = []
    for item in (payload.get("geonames") or [])[:MAX_RESULTS]:
        if not isinstance(item, dict):
            continue
        geo_id = str(item.get("geonameId") or "")
        if not geo_id.isdigit():
            continue
        place = ", ".join(part for part in [
            str(item.get("name") or ""), str(item.get("adminName1") or ""), str(item.get("countryName") or "")
        ] if part)
        value = f"{place} ({item.get('fcodeName') or 'place'})"
        results.append(_fact("GeoNames", str(item.get("name") or geo_id), value,
                             f"https://www.geonames.org/{geo_id}",
                             "public_place", {"provider_record_id": geo_id}))
    return results
