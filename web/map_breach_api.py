"""MAP Breach Exposure API.

Public catalogue access is separate from account checks. Personal checks are
accepted only for the signed-in account's verified mailbox and are disabled
until that verification and a HIBP key exist. Domain summaries require a local
tenant-domain authorization record, which this checkout does not have.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict

from core.app_security import require_role
from core.breach_service import (
    BreachProviderError,
    capabilities,
    domain_summary_enabled,
    fetch_public_catalogue,
    self_check_enabled,
)

router = APIRouter(prefix="/api/map", tags=["MAP Breach Exposure"],
                   dependencies=[Depends(require_role(["admin", "operator"]))])

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class CatalogueRefreshRequest(BaseModel):
    """Empty on purpose: the public catalogue accepts no personal input."""

    model_config = ConfigDict(extra="forbid")


class SelfCheckRequest(BaseModel):
    """Explicit confirmation only. The subject is resolved server-side."""

    model_config = ConfigDict(extra="forbid")

    confirm: bool = False


class DomainSummaryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain_id: str


def _refusal(status_code: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"code": code, "status": code, "message": message})


@router.get("/breaches/status")
async def breaches_status(response: Response) -> dict[str, Any]:
    response.headers.update(_NO_STORE)
    return capabilities()


@router.post("/breaches/catalogue/refresh")
async def breaches_catalogue_refresh(response: Response, body: CatalogueRefreshRequest | None = None) -> dict[str, Any]:
    response.headers.update(_NO_STORE)
    try:
        data = await fetch_public_catalogue(force=True)
    except BreachProviderError as exc:
        headers = dict(_NO_STORE)
        if exc.retry_after:
            headers["Retry-After"] = str(exc.retry_after)
        raise HTTPException(status_code=503 if exc.code != "rate_limited" else 429,
                            detail={"code": exc.code, "status": exc.code, "message": exc.message},
                            headers=headers)
    incidents = data["incidents"]
    phone_incidents = [i for i in incidents if i["reports_phone_numbers"]]
    return {
        "provider": "Have I Been Pwned",
        "provider_url": "https://haveibeenpwned.com/",
        "attribution": "Source: Have I Been Pwned. Breach summaries are CC BY 4.0; summaries here are shortened.",
        "fetched_at": data["fetched_at"],
        "cached": data["cached"],
        "incident_count": len(incidents),
        "incidents_reporting_phone_numbers": len(phone_incidents),
        "notice": "Public incident information only. No account was checked, and a phone-number category never identifies which number was involved.",
        "incidents": incidents,
    }


@router.post("/breaches/self/check")
async def breaches_self_check(body: SelfCheckRequest, response: Response) -> dict[str, Any]:
    response.headers.update(_NO_STORE)
    if body.confirm is not True:
        raise _refusal(400, "confirmation_required", "Explicit confirmation is required for this check.")
    if not self_check_enabled():
        raise _refusal(503, "provider_not_configured", "Personal breach checks are disabled in this deployment.")
    # Even when enabled, the subject must be the current account's verified
    # mailbox. This checkout has no verified mailbox, so no provider call is made.
    raise _refusal(403, "verification_required", "The signed-in account has no verified mailbox.")


@router.post("/breaches/domain/summary")
async def breaches_domain_summary(body: DomainSummaryRequest, response: Response) -> dict[str, Any]:
    response.headers.update(_NO_STORE)
    if not domain_summary_enabled():
        raise _refusal(503, "provider_not_configured", "Verified-domain summaries are disabled in this deployment.")
    # No local authorization record exists for any tenant domain in this
    # checkout, so the same generic refusal is returned for every domain ID.
    raise _refusal(403, "not_authorized", "No authorized domain is available for this workspace.")
