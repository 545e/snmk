"""REST API for the Mobile Intelligence Center and consent-based location sharing.

All routes require the platform's normal authentication/role dependency.
Secrets are never returned; results are masked; the location-sharing router is
separate from phone intelligence and disabled by default.
"""

from __future__ import annotations

import csv
import io
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from core.app_security import require_role
from web.map_workspace import router as workspace_router
from core.phone import providers as provider_module
from core.phone.agents import list_agents
from core.phone.service import (
    PhoneAuthorizationError,
    PhoneDisabledError,
    PhoneRateLimitError,
    phone_service,
)
from core.phone.store import phone_store

router = APIRouter(prefix="/api/phone", tags=["Mobile Intelligence"],
                   dependencies=[Depends(require_role(["admin", "operator"]))])
router.include_router(workspace_router)
location_router = APIRouter(prefix="/api/location", tags=["Consent-based location sharing"],
                            dependencies=[Depends(require_role(["admin", "operator"]))])


class NumberRequest(BaseModel):
    number: str = Field(min_length=3, max_length=32)
    region: str | None = Field(default=None, max_length=2)


class LookupRequest(NumberRequest):
    authorization_ref: str | None = Field(default=None, max_length=200)
    providers: list[str] | None = None
    use_ai: bool = True


class ProviderTestRequest(BaseModel):
    provider: str = Field(min_length=1, max_length=50)


class ConsentRequest(BaseModel):
    subject: str = Field(min_length=1, max_length=200)
    scope: str = Field(default="temporary device location sharing", max_length=300)


class ShareRequest(BaseModel):
    consent_id: str = Field(min_length=1, max_length=80)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    accuracy: float | None = Field(default=None, ge=0, le=100000)


class RevokeRequest(BaseModel):
    session_id: str | None = None
    consent_id: str | None = None


def _handle(exc: Exception) -> HTTPException:
    if isinstance(exc, PhoneDisabledError):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, PhoneAuthorizationError):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, PhoneRateLimitError):
        return HTTPException(status_code=429, detail=str(exc))
    return HTTPException(status_code=500, detail="Phone intelligence lookup failed.")


@router.post("/validate")
async def validate_phone(body: NumberRequest) -> dict[str, Any]:
    """Offline validation/formatting only - never contacts a provider."""
    return phone_service.validate(body.number, body.region)


@router.post("/lookup")
async def lookup_phone(body: LookupRequest) -> dict[str, Any]:
    """Runs the authorized multi-stage lookup and persists the permitted result.

    One number per request: bulk enumeration is rejected at the API boundary
    (a list is not accepted) and rate limited per operator.
    """
    try:
        return await phone_service.lookup(
            body.number, body.region, authorization_ref=body.authorization_ref,
            actor="api_operator", requested_providers=body.providers, use_ai=body.use_ai,
        )
    except Exception as exc:  # noqa: BLE001 - mapped to an HTTP error below
        raise _handle(exc) from exc


@router.get("/results/{lookup_id}")
async def get_result(lookup_id: str) -> dict[str, Any]:
    stored = phone_store.get_result(lookup_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Lookup result not found.")
    phone_store.audit(lookup_id, "RESULT_READ", "api_operator", "Result read through the API")
    # Never expose the encrypted raw-number column through the API.
    stored.pop("raw_number_encrypted", None)
    return stored


@router.get("/history")
async def history(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                  search: str | None = Query(None, max_length=100)) -> dict[str, Any]:
    items, total = phone_store.list_history(limit=limit, offset=offset, search=search)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.delete("/results/{lookup_id}")
async def delete_result(lookup_id: str) -> dict[str, Any]:
    if not phone_store.delete_result(lookup_id):
        raise HTTPException(status_code=404, detail="Lookup result not found.")
    return {"deleted": True, "lookup_id": lookup_id}


@router.get("/providers")
async def providers() -> dict[str, Any]:
    health = phone_store.get_provider_health()
    items = []
    for descriptor in provider_module.list_providers():
        entry = dict(descriptor)
        entry["health"] = health.get(descriptor["id"], {"status": "Unknown"})
        items.append(entry)
    return {"providers": items, "usage": phone_store.get_usage()}


@router.get("/providers/health")
async def providers_health() -> dict[str, Any]:
    return {
        "health": phone_store.get_provider_health(),
        "configured": [p.id for p in provider_module.PROVIDERS if p.is_configured()],
        "not_configured": [p.id for p in provider_module.PROVIDERS if not p.is_configured()],
    }


@router.post("/providers/test")
async def test_provider(body: ProviderTestRequest) -> dict[str, Any]:
    provider = provider_module.get_provider(body.provider)
    if not provider:
        raise HTTPException(status_code=404, detail="Unknown provider.")
    result = await provider.test_connection()
    return result.to_dict()


@router.get("/agents")
async def agents() -> dict[str, Any]:
    return {"agents": list_agents(), "count": len(list_agents())}


@router.get("/agents/status")
async def agents_status(lookup_id: str | None = None, limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    tasks = phone_store.list_agent_tasks(lookup_id=lookup_id, limit=limit)
    counts: dict[str, int] = {}
    for task in tasks:
        counts[task["status"]] = counts.get(task["status"], 0) + 1
    return {"tasks": tasks, "counts": counts}


@router.get("/jobs/{job_id}")
async def get_job(job_id: str) -> dict[str, Any]:
    job = phone_store.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")
    return job


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(job_id: str) -> dict[str, Any]:
    if not phone_store.cancel_job(job_id):
        raise HTTPException(status_code=409, detail="Job is not running or does not exist.")
    return {"cancelled": True, "job_id": job_id}


def _render_report(stored: dict[str, Any], fmt: str) -> tuple[str, str, str]:
    """Returns (media_type, body, extension) for a stored result."""
    report = {
        "report_id": f"rpt_{uuid.uuid4().hex[:10]}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": "SNMK Mobile Intelligence Center",
        "lookup_id": stored.get("lookup_id"),
        "masked_number": stored.get("masked_number"),
        "authorization_ref": stored.get("authorization_ref"),
        "validation": {"country": stored.get("country_name"), "country_code": stored.get("country_code"),
                       "number_type": stored.get("number_type")},
        "telecom": {"carrier_original": stored.get("carrier_original"),
                    "carrier_current": stored.get("carrier_current"),
                    "region": stored.get("region"), "timezone": stored.get("timezone"),
                    "portability": stored.get("portability_json")},
        "confidence": {"level": stored.get("confidence_level"), "score": stored.get("confidence_score")},
        "risk": {"level": stored.get("risk_level")},
        "ai_analysis": {"summary": stored.get("ai_summary"), "provider": stored.get("ai_provider"),
                        "model": stored.get("ai_model"), "status": stored.get("ai_status")},
        "provider_comparison": stored.get("provider_summary"),
        "geography": stored.get("geolocation_json"),
        "verification": stored.get("verification_json"),
        "limitations": ("Numbering-plan geography only. No subscriber identity, address or device "
                        "location is derived from a phone number. Provider data may be incomplete."),
    }
    if fmt == "json":
        return "application/json", json.dumps(report, indent=2, default=str), "json"
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["field", "value"])

        def _safe_cell(value: Any) -> Any:
            # Spreadsheet formula injection: untrusted provider text starting
            # with = + - @ would be executed as a formula when opened.
            if isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
                return "'" + value
            return value

        for section, value in report.items():
            if isinstance(value, dict):
                for key, inner in value.items():
                    writer.writerow([f"{section}.{key}", _safe_cell(inner)])
            else:
                writer.writerow([section, _safe_cell(value)])
        return "text/csv", buffer.getvalue(), "csv"
    if fmt == "markdown":
        md = [
            f"# SNMK Mobile Intelligence Report {report['report_id']}", "",
            f"Generated: {report['generated_at']}",
            f"Masked number: `{report['masked_number']}`",
            f"Authorization reference: {report['authorization_ref'] or 'none'}", "",
            "## Validation", f"- Country: {report['validation']['country']} ({report['validation']['country_code']})",
            f"- Number type: {report['validation']['number_type']}", "",
            "## Telecom metadata", f"- Original carrier: {report['telecom']['carrier_original']}",
            f"- Current carrier: {report['telecom']['carrier_current']}",
            f"- Numbering-plan region: {report['telecom']['region']}",
            f"- Timezone: {report['telecom']['timezone']}", "",
            f"## Confidence: {report['confidence']['level']} ({report['confidence']['score']})",
            f"## Risk: {report['risk']['level']}", "",
            "## AI analysis", f"_{report['ai_analysis']['provider']} / {report['ai_analysis']['model']} "
            f"({report['ai_analysis']['status']})_", "", str(report['ai_analysis']['summary']), "",
            "## Limitations", report["limitations"],
        ]
        return "text/markdown", "\n".join(md), "md"
    md = _render_report(stored, "markdown")[1]
    escaped = (md.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    html = ("<!doctype html><html><head><meta charset='utf-8'><title>SNMK Mobile Intelligence Report</title>"
            "<style>body{font-family:system-ui;max-width:900px;margin:2rem auto;padding:0 1rem;line-height:1.5}"
            "pre{background:#f4f6f8;padding:1rem;white-space:pre-wrap}</style></head><body><pre>"
            f"{escaped}</pre></body></html>")
    return "text/html", html, "html"


@router.get("/reports/{lookup_id}")
async def get_report(lookup_id: str, fmt: str = Query("json", pattern="^(json|csv|markdown|html)$")) -> Response:
    stored = phone_store.get_result(lookup_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Lookup result not found.")
    media_type, body, ext = _render_report(stored, fmt)
    phone_store.save_report_record(f"rpt_{uuid.uuid4().hex[:10]}", lookup_id, ext)
    phone_store.audit(lookup_id, "REPORT_GENERATED", "api_operator", f"format={ext}")
    return Response(content=body, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="snmk_mobile_{lookup_id}.{ext}"'})


# ---------------------------------------------------------------------------
# Consent-based location sharing (separate module, disabled by default)
# ---------------------------------------------------------------------------

def _sharing_enabled() -> None:
    if os.environ.get("LOCATION_SHARING_ENABLED", "false").lower() not in ("1", "true", "yes"):
        raise HTTPException(status_code=503,
                            detail="Location sharing is disabled (LOCATION_SHARING_ENABLED=false).")


@location_router.post("/consent")
async def create_consent(body: ConsentRequest) -> dict[str, Any]:
    _sharing_enabled()
    if os.environ.get("LOCATION_CONSENT_REQUIRED", "true").lower() not in ("1", "true", "yes"):
        raise HTTPException(status_code=409, detail="Consent is required for this deployment.")
    consent_id = f"consent_{uuid.uuid4().hex[:12]}"
    phone_store.create_consent(consent_id, body.subject, body.scope)
    ttl = int(os.environ.get("LOCATION_SESSION_TTL_MINUTES", "15"))
    return {"consent_id": consent_id, "subject": body.subject, "scope": body.scope,
            "ttl_minutes": ttl, "note": "Consent must be renewed after it expires and can be revoked at any time."}


@location_router.post("/share")
async def share_location(body: ShareRequest) -> dict[str, Any]:
    _sharing_enabled()
    if os.environ.get("LOCATION_BACKGROUND_TRACKING", "false").lower() in ("1", "true", "yes"):
        raise HTTPException(status_code=409, detail="Background tracking is not supported by design.")
    if not phone_store.consent_active(body.consent_id):
        raise HTTPException(status_code=403, detail="Consent is missing, expired or revoked.")
    session_id = f"loc_{uuid.uuid4().hex[:12]}"
    expires = phone_store.create_session(session_id, body.consent_id, body.latitude,
                                        body.longitude, body.accuracy)
    return {"session_id": session_id, "expires_at": expires, "shared": True,
            "note": "One temporary reading. Tracking continues only if the user shares again."}


@location_router.get("/session/{session_id}")
async def get_session(session_id: str) -> dict[str, Any]:
    _sharing_enabled()
    session = phone_store.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found.")
    if not session["active"]:
        raise HTTPException(status_code=410, detail="Session expired or was revoked.")
    return session


@location_router.post("/revoke")
async def revoke(body: RevokeRequest) -> dict[str, Any]:
    _sharing_enabled()
    if not body.session_id and not body.consent_id:
        raise HTTPException(status_code=400, detail="Provide session_id and/or consent_id.")
    result = {"session_revoked": False, "consent_revoked": False}
    if body.session_id:
        result["session_revoked"] = phone_store.revoke_session(body.session_id)
    if body.consent_id:
        result["consent_revoked"] = phone_store.revoke_consent(body.consent_id)
    return result
