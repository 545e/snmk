"""MAP Mobile Number & consent-based location API.

Extends the existing MAP router namespace (``/api/map``) with number metadata,
an authorized contact directory and consent-based location sharing.

Privacy boundaries
------------------
* Numbers arrive only in request bodies - never in URLs - and are masked in
  every response and log.
* Personal records require ownership + consent checks and are masked unless an
  admin explicitly reveals them.
* A number alone never grants access to a record; unauthorized lookups get the
  same generic response as a missing record.
* Location sharing is authenticated, consent-based, expiring and revocable.
"""

from __future__ import annotations

import csv
import io
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from core.app_security import authenticate_request, require_role
from core.map_mobile_store import (
    contact_masked_summary,
    directory_enabled,
    map_mobile_store,
)
from core.phone.providers import PROVIDERS
from core.phone.store import phone_store
from core.phone.validation import mask_number, validate_number

import phonenumbers
from core.telegram_link import (
    LINK_TTL_SECONDS,
    telegram_enabled,
    telegram_link_store,
)

def _no_store(response: Response) -> None:
    """Sensitive personal/location responses must never be cached."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


router = APIRouter(prefix="/api/map", tags=["MAP Mobile Intelligence"],
                   dependencies=[Depends(require_role(["admin", "operator"])), Depends(_no_store)])


class NumberRequest(BaseModel):
    number: str = Field(min_length=1, max_length=32)
    region: str | None = Field(default=None, max_length=2)


class AuthorizedRecordRequest(NumberRequest):
    reveal: bool = False


class ContactRequest(BaseModel):
    number: str = Field(min_length=3, max_length=32)
    region: str | None = Field(default=None, max_length=2)
    full_name: str | None = Field(default=None, max_length=200)
    parent_name: str | None = Field(default=None, max_length=200)
    alternate_phone: str | None = Field(default=None, max_length=32)
    email: str | None = Field(default=None, max_length=200)
    organization: str | None = Field(default=None, max_length=200)
    department: str | None = Field(default=None, max_length=200)
    designation: str | None = Field(default=None, max_length=200)
    address: str | None = Field(default=None, max_length=500)
    city: str | None = Field(default=None, max_length=120)
    district: str | None = Field(default=None, max_length=120)
    state: str | None = Field(default=None, max_length=120)
    country: str | None = Field(default=None, max_length=120)
    postal_code: str | None = Field(default=None, max_length=20)
    notes: str | None = Field(default=None, max_length=500)
    consent_status: str = Field(default="PENDING", max_length=30)
    consent_expiry: str | None = Field(default=None, max_length=40)


class ContactUpdate(BaseModel):
    organization: str | None = None
    department: str | None = None
    designation: str | None = None
    city: str | None = None
    district: str | None = None
    state: str | None = None
    country: str | None = None
    postal_code: str | None = None
    notes: str | None = None
    full_name: str | None = None
    email: str | None = None
    address: str | None = None
    verification_status: str | None = None
    consent_status: str | None = None
    consent_expiry: str | None = None


class ShareRequest(BaseModel):
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    accuracy: float | None = Field(default=None, ge=0, le=100000)
    duration_seconds: int = Field(default=0, ge=0, le=3600)
    purpose: str = Field(default="Temporary location sharing with the SNMK operator", max_length=300)


class CoordinatesRequest(BaseModel):
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)


class ReportRequest(NumberRequest):
    include_authorized_record: bool = False
    fmt: str = Field(default="json", pattern="^(json|csv|pdf)$")


class SavedLocationRequest(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    accuracy: float | None = Field(default=None, ge=0, le=100000)


# ---- Telegram models ---------------------------------------------------
# Strict schemas: no payload from one workflow is accepted by another.
class TelegramConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: str = Field(min_length=3, max_length=80)


class TelegramStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: str = Field(default="map_mobile_link", max_length=120)


# Service-only callback router: no SNMK role dependency, but every request
# must carry Telegram's secret header (validated below).
telegram_service_router = APIRouter(prefix="/api/map/telegram", tags=["Telegram service callback"])


def _workspace(request: Request) -> str:
    return request.headers.get("X-Workspace-Id") or "ws_default"


@router.post("/telegram/link/start")
async def telegram_link_start(body: TelegramStartRequest, request: Request) -> dict[str, Any]:
    """Creates an authenticated, single-use link challenge (digest persisted)."""
    if not telegram_enabled():
        raise HTTPException(status_code=503, detail="Telegram is not enabled (TELEGRAM_ENABLED=false).")
    actor, _ = _actor(request)
    challenge = telegram_link_store.create_challenge(actor, _workspace(request), body.purpose)
    bot = os.environ.get("TELEGRAM_BOT_USERNAME", "")
    challenge["bot_username_configured"] = bool(bot)
    if bot:
        challenge["deep_link"] = f"https://t.me/{bot}?start={challenge['start_parameter']}"
    challenge["instructions"] = ("Open the SNMK bot in a private chat and send /connect "
                                 f"{challenge['start_parameter'][:6]}... (the full parameter is shown once), "
                                 "then confirm here.")
    return challenge


@router.get("/telegram/link/status")
async def telegram_link_status(request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    status = telegram_link_store.link_status(actor, _workspace(request))
    status.update({
        "enabled": telegram_enabled(),
        "mode": os.environ.get("TELEGRAM_MODE", "polling"),
        "webhook_configured": bool(os.environ.get("TELEGRAM_WEBHOOK_URL")),
        "bot_token_configured": bool(os.environ.get("TELEGRAM_BOT_TOKEN")),
        "link_ttl_seconds": LINK_TTL_SECONDS,
        "note": "Linking proves control of the chat for this interaction; it is not identity or location consent.",
    })
    return status


@router.post("/telegram/link/confirm")
async def telegram_link_confirm(body: TelegramConfirmRequest, request: Request) -> dict[str, Any]:
    """The original signed-in user confirms the chat that claimed the challenge."""
    actor, _ = _actor(request)
    result = telegram_link_store.confirm(body.challenge_id, actor, _workspace(request))
    if not result["ok"]:
        raise HTTPException(status_code=409, detail=f"Link confirmation refused: {result['reason']}.")
    return result


@router.delete("/telegram/link")
async def telegram_link_delete(request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    removed = telegram_link_store.unlink(actor, _workspace(request))
    return {"unlinked": removed, "note": "Pending challenges were cleared. Dependent grants must be revoked separately."}


@router.post("/telegram/test")
async def telegram_test_connection() -> dict[str, Any]:
    """Explicit getMe check. Never returns the token; no call when unconfigured."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    if not token:
        return {"status": "Not configured", "detail": "TELEGRAM_BOT_TOKEN is not set."}
    import httpx
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(f"https://api.telegram.org/bot{token}/getMe")
        if resp.status_code != 200:
            return {"status": "Failed", "detail": f"Telegram returned HTTP {resp.status_code}."}
        data = resp.json()
        if not data.get("ok"):
            return {"status": "Failed", "detail": "Telegram rejected the token."}
        bot = data.get("result") or {}
        return {"status": "Connected", "bot_username": bot.get("username"), "bot_id": bot.get("id")}
    except httpx.HTTPError as exc:
        return {"status": "Unavailable", "detail": type(exc).__name__}


@telegram_service_router.post("/webhook")
async def telegram_webhook(request: Request) -> dict[str, Any]:
    """Narrow service callback: secret-validated, size-bounded, deduplicated.

    Exchanges no operator data; binds a pending link challenge from a private chat.
    """
    import hmac
    import json

    if not telegram_enabled():
        raise HTTPException(status_code=404, detail="Not found.")
    secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "")
    if not secret:
        raise HTTPException(status_code=503, detail="Webhook secret is not configured.")
    supplied = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(supplied, secret):
        raise HTTPException(status_code=403, detail="Invalid callback secret.")

    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > 1_000_000:
        raise HTTPException(status_code=413, detail="Update too large.")
    raw = await request.body()
    if len(raw) > 1_000_000:
        raise HTTPException(status_code=413, detail="Update too large.")
    try:
        update = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(status_code=400, detail="Malformed update.") from None
    if not isinstance(update, dict) or "update_id" not in update:
        raise HTTPException(status_code=400, detail="Malformed update.")
    if not telegram_link_store.dedupe_update(update["update_id"]):
        return {"ok": True, "duplicate": True}

    message = update.get("message") or {}
    chat = message.get("chat") or {}
    sender = message.get("from") or {}
    text = str(message.get("text") or "")
    if chat.get("type") != "private":
        return {"ok": True, "ignored": "not a private chat"}
    for command in ("/start", "/connect"):
        if text.startswith(command + " "):
            token = text.split(" ", 1)[1].strip()
            result = telegram_link_store.bind_pending(token, str(chat.get("id")), str(sender.get("id")))
            # The update content is never logged; the caller's chat stays pending
            # until the signed-in SNMK user confirms it.
            return {"ok": True, "link": result["reason"]}
    return {"ok": True, "ignored": "unsupported command"}


def _actor(request: Request) -> tuple[str, str]:
    ctx = authenticate_request(request)
    return ctx.identity, ctx.role


def _metadata(raw: str, region: str | None) -> dict[str, Any]:
    v = validate_number(raw, region)
    return {
        "valid": v["valid"], "possible": v["possible"], "error": v["error"],
        "e164_masked": mask_number(v["e164"]),
        "international_format": v["international"], "national_format": v["national"],
        "country_name": v["country_name"], "iso_country": v["iso_country"],
        "country_code": v["country_code"], "number_type": v["number_type"],
        "is_mobile": v["is_mobile"], "is_landline": v["is_landline"],
        "is_voip": v["is_voip"], "is_toll_free": v["is_toll_free"],
        "original_carrier": v["original_carrier"],
        "numbering_plan_region": v["region_description"],
        "timezones": v["timezones"], "formatting_notes": v["formatting_notes"],
        "metadata_source": "libphonenumber via the phonenumbers package",
        "metadata_version": phonenumbers.__version__,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "limitations": [
            "A valid pattern does not prove the number is active, reachable or owned by anyone.",
            "Original carrier metadata can be stale after mobile number portability.",
            "Numbering-plan geography does not establish the subscriber's current location.",
            "Shared calling codes can span several countries, and some number types are non-geographic.",
        ],
    }


def _number_e164(raw: str, region: str | None) -> str | None:
    v = validate_number(raw, region)
    return v["e164"] if v["valid"] else None


@router.post("/mobile/validate")
async def mobile_validate(body: NumberRequest, response: Response) -> dict[str, Any]:
    """Validates a number locally and returns permitted metadata.

    Only the local libphonenumber metadata is consulted: no provider, network,
    directory, breach, Telegram, geocoding, map-tile or geolocation request.
    """
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return _metadata(body.number, body.region)


@router.post("/mobile/metadata")
async def mobile_metadata(body: NumberRequest) -> dict[str, Any]:
    """Numbering-plan metadata only (no directory access, no external provider)."""
    data = _metadata(body.number, body.region)
    data["providers"] = _provider_status()
    return data


@router.post("/mobile/authorized-record")
async def authorized_record(body: AuthorizedRecordRequest, request: Request) -> dict[str, Any]:
    """Returns an authorized contact record with ownership and consent checks."""
    actor, role = _actor(request)
    generic = {"found": False, "record": None,
               "message": "No authorized record is available for this request."}
    if not directory_enabled():
        map_mobile_store.audit(actor, "AUTHORIZED_RECORD_LOOKUP", None, "DENIED", "directory disabled")
        return {**generic, "directory": "disabled"}
    e164 = _number_e164(body.number, body.region)
    if not e164:
        raise HTTPException(status_code=422, detail="Invalid phone number.")
    records = map_mobile_store.find_by_number(e164, owner=actor)
    map_mobile_store.audit(actor, "AUTHORIZED_RECORD_LOOKUP", "directory",
                           "ALLOWED" if records else "NOT_FOUND", f"records={len(records)}")
    if not records:
        # Same response whether the number is unknown or owned by someone else.
        return generic
    record = records[0]
    consent_ok = str(record.get("consent_status") or "").upper() == "GRANTED"
    expiry = record.get("consent_expiry")
    if consent_ok and expiry:
        try:
            parsed = datetime.fromisoformat(expiry)
            now = datetime.now(timezone.utc)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            consent_ok = parsed > now
        except ValueError:
            consent_ok = False
    if not consent_ok:
        return {**generic, "consent": "missing_or_expired"}
    summary = contact_masked_summary(record)
    reveal_allowed = bool(body.reveal) and role == "admin"
    if reveal_allowed:
        revealed = map_mobile_store.reveal(record)
        for key in ("full_name", "parent_name", "alternate_phone", "email", "address"):
            summary[key] = revealed.get(key)
        map_mobile_store.audit(actor, "AUTHORIZED_RECORD_REVEAL", record["id"], "ALLOWED", "admin reveal")
    return {"found": True, "record": summary,
            "reveal_requires_admin": not reveal_allowed,
            "consent": "granted"}


@router.post("/contacts", status_code=201)
async def create_contact(body: ContactRequest, request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    if not directory_enabled():
        raise HTTPException(status_code=503, detail="Authorized directory is disabled (MOBILE_DIRECTORY_ENABLED / HMAC key).")
    v = validate_number(body.number, body.region)
    if not v["valid"]:
        raise HTTPException(status_code=422, detail=v["error"] or "Invalid phone number.")
    data = body.model_dump()
    data["primary_phone_e164"] = v["e164"]
    data["primary_phone_masked"] = mask_number(v["e164"])
    data.pop("number", None)
    created = map_mobile_store.create_contact(data, owner=actor, org="org_default")
    map_mobile_store.audit(actor, "CONTACT_CREATE", created["id"], "ALLOWED", "authorized contact")
    return created


@router.get("/contacts")
async def list_contacts(request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    rows = map_mobile_store.list_contacts(owner=actor)
    return {"total": len(rows), "contacts": [contact_masked_summary(r) for r in rows]}


@router.patch("/contacts/{record_id}")
async def update_contact(record_id: str, body: ContactUpdate, request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not map_mobile_store.update_contact(record_id, actor, updates):
        raise HTTPException(status_code=404, detail="Record not found.")
    map_mobile_store.audit(actor, "CONTACT_UPDATE", record_id, "ALLOWED", ",".join(sorted(updates)))
    return {"updated": True, "id": record_id}


@router.delete("/contacts/{record_id}")
async def delete_contact(record_id: str, request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    if not map_mobile_store.delete_contact(record_id, actor):
        raise HTTPException(status_code=404, detail="Record not found.")
    map_mobile_store.audit(actor, "CONTACT_DELETE", record_id, "ALLOWED", "soft deleted")
    return {"deleted": True, "id": record_id}


@router.post("/location/share")
async def share_location(body: ShareRequest, request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    if os.environ.get("LOCATION_SHARING_ENABLED", "false").lower() not in ("1", "true", "yes"):
        raise HTTPException(status_code=503, detail="Location sharing is disabled (LOCATION_SHARING_ENABLED=false).")
    consent_id = f"consent_{uuid.uuid4().hex[:12]}"
    phone_store.create_consent(consent_id, actor, body.purpose)
    ttl_seconds = body.duration_seconds if body.duration_seconds > 0 else None
    session_id = f"loc_{uuid.uuid4().hex[:12]}"
    expires = phone_store.create_session(session_id, consent_id, body.latitude, body.longitude,
                                        body.accuracy, ttl_seconds=ttl_seconds)
    map_mobile_store.audit(actor, "LOCATION_SHARE", session_id, "ALLOWED", "consent-based one-shot reading")
    return {"session_id": session_id, "consent_id": consent_id, "expires_at": expires,
            "note": "One temporary reading. Share again to update; revoke at any time."}


@router.get("/location/sessions/{session_id}")
async def get_location_session(session_id: str) -> dict[str, Any]:
    session = phone_store.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found.")
    if not session["active"]:
        raise HTTPException(status_code=410, detail="Session expired or was revoked.")
    return session


@router.delete("/location/sessions/{session_id}")
async def revoke_location_session(session_id: str) -> dict[str, Any]:
    if not phone_store.revoke_session(session_id):
        raise HTTPException(status_code=404, detail="Active session not found.")
    return {"revoked": True, "session_id": session_id}


@router.post("/location/coordinates")
async def validate_coordinates(body: CoordinatesRequest) -> dict[str, Any]:
    lat, lon = body.latitude, body.longitude
    hemisphere_ns = "N" if lat >= 0 else "S"
    hemisphere_ew = "E" if lon >= 0 else "W"
    return {"valid": True, "latitude": lat, "longitude": lon,
            "display": f"{abs(lat):.5f}\u00b0 {hemisphere_ns}, {abs(lon):.5f}\u00b0 {hemisphere_ew}",
            "geojson": {"type": "Point", "coordinates": [lon, lat]},
            "note": "Coordinates are only shown where a user or authorized record supplied them."}


@router.get("/mobile/providers/status")
async def providers_status() -> dict[str, Any]:
    return _provider_status()


@router.post("/locations", status_code=201)
async def save_location(body: SavedLocationRequest, request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    created = map_mobile_store.save_location(body.label, body.latitude, body.longitude,
                                             body.accuracy, owner=actor, org="org_default")
    map_mobile_store.audit(actor, "SAVED_LOCATION_CREATE", created["id"], "ALLOWED", body.label[:100])
    return created


@router.get("/locations")
async def list_locations(request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    rows = map_mobile_store.list_locations(owner=actor)
    return {"total": len(rows), "locations": rows}


@router.delete("/locations/{location_id}")
async def delete_location(location_id: str, request: Request) -> dict[str, Any]:
    actor, _ = _actor(request)
    if not map_mobile_store.delete_location(location_id, owner=actor):
        raise HTTPException(status_code=404, detail="Saved location not found.")
    map_mobile_store.audit(actor, "SAVED_LOCATION_DELETE", location_id, "ALLOWED", "soft deleted")
    return {"deleted": True, "id": location_id}


def _provider_status() -> dict[str, Any]:
    local = {"id": "local", "name": "Local Phone Metadata (libphonenumber)", "configured": True,
             "available": True, "cost": "free"}
    external = [{"id": p.id, "name": p.name, "configured": p.is_configured(),
                 "available": p.is_configured(), "cost_per_lookup_usd": p.cost_per_lookup}
                for p in PROVIDERS if p.id != "local"]
    return {
        "local": local,
        "external": external,
        "directory": {"enabled": directory_enabled()},
        "map": {"provider": os.environ.get("MAP_PROVIDER", "leaflet"),
                "tile_url": os.environ.get("MAP_TILE_URL", "") or "https://tile.openstreetmap.org/{z}/{x}/{y}.png"},
        "location_sharing": {"enabled": os.environ.get("LOCATION_SHARING_ENABLED", "false").lower() in ("1", "true", "yes")},
    }


@router.post("/mobile/report")
async def mobile_report(body: ReportRequest, request: Request) -> Response:
    actor, _ = _actor(request)
    metadata = _metadata(body.number, body.region)
    record = None
    if body.include_authorized_record and directory_enabled():
        e164 = _number_e164(body.number, body.region)
        if e164:
            found = map_mobile_store.find_by_number(e164, owner=actor)
            if found and str(found[0].get("consent_status") or "").upper() == "GRANTED":
                record = contact_masked_summary(found[0])
    report = {
        "report_id": f"mrep_{uuid.uuid4().hex[:10]}",
        "title": "SNMK Mobile Number Information Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": actor,
        "number": metadata["e164_masked"],
        "metadata": metadata,
        "authorized_record": record,
        "data_sources": ["libphonenumber (local)"] + (["authorized directory"] if record else []),
        "limitations": metadata["limitations"] + [
            "No subscriber identity, address or live device location is derived from a phone number.",
        ],
    }
    map_mobile_store.audit(actor, "MOBILE_REPORT", report["report_id"], "ALLOWED", f"format={body.fmt}")
    if body.fmt == "json":
        import json
        return Response(content=json.dumps(report, indent=2, default=str), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{report["report_id"]}.json"'})
    if body.fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["field", "value"])
        for key, value in metadata.items():
            writer.writerow([key, value if not isinstance(value, (dict, list)) else "; ".join(map(str, value)) if isinstance(value, list) else value])
        return Response(content=buffer.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{report["report_id"]}.csv"'})
    # PDF
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, title=report["title"])
    styles = getSampleStyleSheet()
    story = [Paragraph(report["title"], styles["Title"]), Spacer(1, 10)]
    story.append(Paragraph(f"Report {report['report_id']} - generated {report['generated_at']}", styles["Normal"]))
    story.append(Paragraph(f"Masked number: {report['number']}", styles["Normal"]))
    story.append(Spacer(1, 8))
    for key in ("country_name", "country_code", "number_type", "original_carrier",
                "numbering_plan_region", "timezones", "international_format"):
        story.append(Paragraph(f"<b>{key}</b>: {metadata.get(key)}", styles["Normal"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Limitations", styles["Heading3"]))
    for limitation in report["limitations"]:
        story.append(Paragraph(f"- {limitation}", styles["Normal"]))
    doc.build(story)
    return Response(content=buffer.getvalue(), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{report["report_id"]}.pdf"'})


@router.get("/mobile/audit")
async def mobile_audit(limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    rows = map_mobile_store.list_audit(limit=limit)
    return {"total": len(rows), "audit": rows}
