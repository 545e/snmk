"""SNMK V4.5 Email Security & Data Breach Intelligence FastAPI router.

All responses set Cache-Control: private, no-store so sensitive email results
are never cached. Never includes email addresses in URL paths or logs.
"""

from __future__ import annotations

import os
from typing import Any, Literal

from fastapi import APIRouter, Response
from pydantic import BaseModel, ConfigDict, Field

from core.email_security import service as svc

email_security_router = APIRouter(prefix="/api/email-security", tags=["SNMK V4.5 Email Security"])


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"


class EmailInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(default="", max_length=320)


class BreachCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=1, max_length=320)
    consent: bool = False
    ownership_verified: bool = False


class HeaderAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    headers: str = Field(default="", max_length=100_000)


class PhishingCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(default="", max_length=50_000)


class ChecklistRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    completed_ids: list[str] = Field(default_factory=list, max_length=50)


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["json", "markdown", "csv"] = "json"
    payload: dict[str, Any] = Field(default_factory=dict)


@email_security_router.get("/status")
def email_security_status(response: Response) -> dict[str, Any]:
    _no_store(response)
    hibp_enabled = os.environ.get("HIBP_ENABLED", "false").lower() in ("1", "true", "yes")
    has_key = bool(os.environ.get("HIBP_API_KEY", "").strip())
    return {
        "enabled": os.environ.get("EMAIL_SECURITY_ENABLED", "true").lower() in ("1", "true", "yes"),
        "external_lookups_enabled": os.environ.get("EMAIL_EXTERNAL_LOOKUPS_ENABLED", "false").lower() in ("1", "true", "yes"),
        "require_ownership": os.environ.get("EMAIL_REQUIRE_OWNERSHIP", "true").lower() in ("1", "true", "yes"),
        "require_consent": os.environ.get("EMAIL_REQUIRE_CONSENT", "true").lower() in ("1", "true", "yes"),
        "store_results": os.environ.get("EMAIL_STORE_RESULTS", "false").lower() in ("1", "true", "yes"),
        "mask_addresses": os.environ.get("EMAIL_MASK_ADDRESSES", "true").lower() in ("1", "true", "yes"),
        "hibp_status": "CONFIGURED" if (hibp_enabled and has_key) else "NOT_CONFIGURED",
        "free_mode_available": True,
        "official_hibp_url": "https://haveibeenpwned.com/",
    }


@email_security_router.get("/providers")
def email_security_providers(response: Response) -> dict[str, Any]:
    _no_store(response)
    hibp_enabled = os.environ.get("HIBP_ENABLED", "false").lower() in ("1", "true", "yes")
    has_key = bool(os.environ.get("HIBP_API_KEY", "").strip())
    return {
        "providers": [
            {
                "id": "hibp",
                "name": "Have I Been Pwned (API v3)",
                "category": "Email Security",
                "status": "CONFIGURED" if (hibp_enabled and has_key) else "NOT_CONFIGURED",
                "api_required": True,
                "official_url": "https://haveibeenpwned.com/API/v3",
                "note": "" if (hibp_enabled and has_key) else "Set HIBP_ENABLED=true and HIBP_API_KEY to enable authorized breach lookups.",
            },
            {
                "id": "local_validator",
                "name": "Local Syntax & Typo Validator",
                "category": "Email Security",
                "status": "READY",
                "api_required": False,
                "official_url": "https://github.com/JoshData/python-email-validator",
            },
        ]
    }


@email_security_router.post("/validate")
def email_security_validate(body: EmailInput, response: Response) -> dict[str, Any]:
    _no_store(response)
    return svc.validate_email_address(body.email)


@email_security_router.post("/suggest")
def email_security_suggest(body: EmailInput, response: Response) -> dict[str, Any]:
    _no_store(response)
    raw = body.email.strip()
    domain = raw.rsplit("@", 1)[-1] if "@" in raw else raw
    typo = svc.detect_domain_typo(domain)
    return {"suggestion": typo}


@email_security_router.post("/check-breaches")
async def email_security_check_breaches(body: BreachCheckRequest, response: Response) -> dict[str, Any]:
    _no_store(response)
    return await svc.check_hibp_breaches(
        body.email,
        consent=body.consent,
        ownership_verified=body.ownership_verified,
    )


@email_security_router.post("/analyze-headers")
def email_security_analyze_headers(body: HeaderAnalysisRequest, response: Response) -> dict[str, Any]:
    _no_store(response)
    return svc.analyze_headers(body.headers)


@email_security_router.post("/phishing-check")
def email_security_phishing_check(body: PhishingCheckRequest, response: Response) -> dict[str, Any]:
    _no_store(response)
    return svc.check_phishing_indicators(body.message)


@email_security_router.post("/recommendations")
def email_security_recommendations(body: ChecklistRequest, response: Response) -> dict[str, Any]:
    _no_store(response)
    return {"recommendations": svc.generate_recommendations({})}


@email_security_router.get("/checklist")
def email_security_get_checklist(response: Response) -> dict[str, Any]:
    _no_store(response)
    return svc.build_checklist([])


@email_security_router.post("/checklist")
def email_security_update_checklist(body: ChecklistRequest, response: Response) -> dict[str, Any]:
    _no_store(response)
    return svc.build_checklist(body.completed_ids)


@email_security_router.post("/report")
def email_security_report(body: ReportRequest, response: Response) -> dict[str, Any]:
    _no_store(response)
    return svc.build_report(body.payload, fmt=body.format)


from pathlib import Path  # noqa: E402
from fastapi import File, HTTPException, UploadFile  # noqa: E402


@email_security_router.post("/eml/analyze")
async def email_security_analyze_eml(
    response: Response,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    """Safe, read-only local .eml upload analyzer with bounded size limit."""
    _no_store(response)
    max_mb = max(1, min(int(os.environ.get("SNMK_EMAIL_MAX_UPLOAD_MB", "5")), 25))
    max_bytes = max_mb * 1024 * 1024
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail=f"EML exceeds SNMK_EMAIL_MAX_UPLOAD_MB limit ({max_mb} MB).")
        chunks.append(chunk)
    safe_name = Path(file.filename or "message.eml").name[:120]
    return svc.analyze_eml_bytes(b"".join(chunks), filename=safe_name)
