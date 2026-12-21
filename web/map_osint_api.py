"""MAP public OSINT API for organizations and geographic places.

Only allowlisted providers are called. Queries are independent from the Mobile
Number, Email, Telegram, location and breach workflows, and phone-number-like
inputs are rejected before any request leaves the server.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from core.app_security import require_role
from core.osint_public import (
    OsintProviderError,
    OsintQueryError,
    clean_query,
    geonames_enabled,
    provider_status,
    search_geonames,
    search_wikidata,
    wikidata_enabled,
)

router = APIRouter(prefix="/api/map", tags=["MAP Public OSINT"],
                   dependencies=[Depends(require_role(["admin", "operator"]))])

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class OsintRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=200)
    providers: list[str] = Field(default_factory=list, max_length=2)


def _select_providers(requested: list[str], kind: str) -> list[str]:
    allowed = {"wikidata", "geonames"}
    chosen = [p for p in requested if p in allowed] if requested else (["wikidata", "geonames"] if kind == "geography" else ["wikidata"])
    if not chosen:
        raise HTTPException(status_code=422, detail={"code": "no_provider", "message": "Select an allowlisted provider."})
    enabled = {"wikidata": wikidata_enabled(), "geonames": geonames_enabled()}
    if not any(enabled[p] for p in chosen):
        raise HTTPException(status_code=503, detail={"code": "provider_not_configured",
                                                    "message": "The selected public provider is not enabled."})
    return [p for p in chosen if enabled[p]]


async def _run(kind: str, body: OsintRequest, response: Response) -> dict[str, Any]:
    response.headers.update(_NO_STORE)
    try:
        query = clean_query(body.query)
    except OsintQueryError as exc:
        raise HTTPException(status_code=422, detail={"code": "invalid_query", "message": str(exc)}) from None
    providers = _select_providers(body.providers, kind)
    results: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    for provider in providers:
        try:
            if provider == "wikidata":
                results.extend(await search_wikidata(query))
            elif provider == "geonames":
                results.extend(await search_geonames(query))
        except OsintProviderError as exc:
            if exc.code == "disabled":
                failures.append({"provider": provider, "code": exc.code})
                continue
            raise HTTPException(status_code=503 if exc.code != "rate_limited" else 429,
                                detail={"code": exc.code, "message": exc.message}) from None
    return {
        "query_type": kind,
        "providers": providers,
        "results": results,
        "failures": failures,
        "attribution": "Public facts from Wikidata (CC0) and GeoNames (CC BY 4.0). Provider records are not independently verified by SNMK.",
        "limitations": [
            "Results describe public organization or place records, not a person's identity or location.",
            "The query is not stored and no phone number, email address or coordinate is sent to the providers.",
            "Coordinates from place records are not plotted on the device map.",
        ],
    }


@router.get("/osint/status")
async def osint_status(response: Response) -> dict[str, Any]:
    response.headers.update(_NO_STORE)
    return provider_status()


@router.post("/osint/organization")
async def osint_organization(body: OsintRequest, response: Response) -> dict[str, Any]:
    return await _run("organization", body, response)


@router.post("/osint/geography")
async def osint_geography(body: OsintRequest, response: Response) -> dict[str, Any]:
    return await _run("geography", body, response)
