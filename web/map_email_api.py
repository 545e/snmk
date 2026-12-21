"""MAP Email workflow API: local syntax validation and account-email state.

The format checker is key-free and never performs DNS, SMTP, provider or breach
lookups. The account panel reports the real state of the signed-in account; this
deployment has no registered mailbox or mail transport, so verification is
reported as unavailable instead of being simulated.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from core.app_security import authenticate_request, require_role
from core.email_validation import validate_email_syntax

router = APIRouter(prefix="/api/map", tags=["MAP Email"],
                   dependencies=[Depends(require_role(["admin", "operator"]))])

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class EmailRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=1, max_length=320)


@router.post("/email/validate")
async def email_validate(body: EmailRequest, response: Response) -> dict[str, Any]:
    """Local syntax check for exactly one mailbox. No email is sent."""
    response.headers.update(_NO_STORE)
    result = validate_email_syntax(body.email)
    result["processes_locally"] = True
    return result


@router.get("/email/me")
async def email_me(request: Request, response: Response) -> dict[str, Any]:
    """Reports the signed-in account's registered mailbox state.

    There is no account-email registry or authenticated mail transport in this
    checkout, so no address is claimed and no verification challenge is offered.
    """
    response.headers.update(_NO_STORE)
    ctx = authenticate_request(request)
    return {
        "identity": ctx.identity,
        "registered_email_masked": None,
        "verification_status": "no_registered_email",
        "verified_at": None,
        "verification_available": False,
        "resend_available": False,
        "resend_cooldown_seconds": 0,
        "breach_check_available": False,
        "reason": "This account has no registered email and no authenticated mail transport is configured.",
    }
