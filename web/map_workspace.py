"""MAP workspace. Included under the authenticated phone router."""

import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from core.app_security import require_role
from web.map_telegram import private_router


def checked():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


_guard = threading.Lock()
_windows = {}
operator = Depends(require_role(["admin", "operator"]))
admin = Depends(require_role(["admin"]))


def limit(
    request: Request,
    response: Response,
    ctx=operator,
):
    response.headers["Cache-Control"] = "private, no-store"
    if request.method == "POST" and request.headers.get("x-snmk-map") != "1":
        raise HTTPException(403, "Use the MAP workspace")
    now = time.monotonic()
    with _guard:
        for key in list(_windows):
            if _windows[key][-1] < now - 60:
                del _windows[key]
        path = request.url.path
        if path == "/api/map/email/validate":
            path = "/api/phone/workspace/email"
        q = _windows.setdefault((ctx.identity, path), deque())
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= 20:
            raise HTTPException(429, "Try again later")
        q.append(now)


router = APIRouter(prefix="/workspace", dependencies=[Depends(limit)])


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Mobile(Input):
    number: str = Field(max_length=40)
    region: str = Field(pattern="^[A-Z]{2}$")


class Email(Input):
    address: str = Field(max_length=320)


class Search(Input):
    query: str = Field(min_length=2, max_length=90)
    source: str = Field(pattern="^(wikidata|geonames)$")


@router.get("/regions")
def regions():
    import phonenumbers as pn

    return {
        region: pn.country_code_for_region(region)
        for region in sorted(pn.SUPPORTED_REGIONS)
    }


@router.post("/mobile")
def mobile(body: Mobile):
    try:
        import phonenumbers as pn
        from phonenumbers import carrier, geocoder
        from phonenumbers import timezone as zones
    except ImportError as exc:
        raise HTTPException(
            503,
            "Mobile numbering library 'phonenumbers' is not installed in this Python environment. Start SNMK with E:\\SNMK\\venv\\Scripts\\python.exe or install phonenumbers.",
        ) from exc

    if body.region not in pn.SUPPORTED_REGIONS or not re.fullmatch(
        r" *\+?[0-9() .-]+", body.number
    ):
        raise HTTPException(422, "Check number")
    try:
        number = pn.parse(body.number, body.region)
    except pn.NumberParseException:
        raise HTTPException(422, "Check number") from None
    if not pn.is_possible_number(number):
        raise HTTPException(422, "Impossible number")
    valid = pn.is_valid_number(number)
    kind = (
        pn.PhoneNumberType.to_string(pn.number_type(number))
        .replace("_", " ")
        .capitalize()
    )
    country = geocoder.country_name_for_number(number, "en") if valid else ""
    area = geocoder.description_for_number(number, "en") if valid else ""
    tz = (
        [z for z in zones.time_zones_for_number(number) if z != "Etc/Unknown"]
        if valid
        else []
    )
    def _mask(value: str) -> str:
        """Keep the last two digits so the format is readable but not the number."""
        positions = [m.start() for m in re.finditer(r"\d", value)]
        keep = set(positions[-2:])
        return "".join(
            ch if not ch.isdigit() or i in keep else "\u2022"
            for i, ch in enumerate(value)
        )

    international = _mask(pn.format_number(number, pn.PhoneNumberFormat.INTERNATIONAL))
    national = _mask(pn.format_number(number, pn.PhoneNumberFormat.NATIONAL))
    return {
        "status": "Valid format" if valid else "Possible length only",
        "valid": valid,
        "possible": pn.is_possible_number(number),
        "country": country,
        "region": pn.region_code_for_number(number) or body.region,
        "calling_code": "+" + str(number.country_code),
        "kind": kind,
        "carrier": carrier.name_for_number(number, "en") if valid else "",
        "area": area if area != country else "",
        "zones": ", ".join(tz),
        "international": international,
        "national": national,
        "masked": "+"
        + str(number.country_code)
        + " •••• "
        + str(number.national_number)[-2:],
        "version": pn.__version__,
        "checked": checked(),
    }


email_compat_router = APIRouter(dependencies=[Depends(limit)])


class LegacyEmail(Input):
    address: str = Field(max_length=320, validation_alias=AliasChoices("address", "email"))


@email_compat_router.post("/api/map/email/validate", include_in_schema=False)
def validate_legacy_email(body: LegacyEmail):
    return email(Email(address=body.address))


@router.post("/email")
def email(body: Email):
    from email_validator import EmailNotValidError, validate_email

    if re.search(r"[\x00-\x1f\x7f]", body.address):
        raise HTTPException(422, "Control character")
    try:
        parsed = validate_email(
            body.address.strip(" "),
            check_deliverability=False,
            allow_display_name=False,
        )
    except EmailNotValidError:
        raise HTTPException(422, "Invalid or unsupported email format") from None
    return {
        "masked": "•••@" + parsed.domain,
        "domain": parsed.domain,
        "ascii": parsed.ascii_domain,
        "international": parsed.smtputf8,
        "checked": checked(),
    }


def enabled(name):
    return os.getenv(name, "false").lower() == "true"


@router.get("/status")
def status():
    return {
        "Telegram": bool(
            enabled("TELEGRAM_ENABLED") and os.getenv("TELEGRAM_BOT_TOKEN")
        ),
        "Wikidata": enabled("WIKIDATA_ENABLED"),
        "GeoNames": bool(
            enabled("GEONAMES_ENABLED") and os.getenv("GEONAMES_USERNAME")
        ),
        "HIBP public catalogue": os.getenv("BREACH_CATALOGUE_ENABLED", "true").lower()
        == "true",
    }


async def public_json(url, params):
    try:
        async with httpx.AsyncClient(
            timeout=8,
            follow_redirects=False,
            headers={"User-Agent": "SNMK-MAP/3 (https://github.com/545e/snmk)"},
        ) as client, client.stream("GET", url, params=params) as res:
            if res.status_code == 429:
                raise HTTPException(429, "Provider limit reached")
            res.raise_for_status()
            raw = bytearray()
            async for chunk in res.aiter_bytes():
                raw.extend(chunk)
                if len(raw) > 5_000_000:
                    raise HTTPException(502, "Response too large")
        import json

        return json.loads(raw)
    except (httpx.HTTPError, ValueError):
        raise HTTPException(502, "Provider unavailable") from None


@router.post("/public")
async def public(body: Search):
    q = body.query.strip()
    if (
        len(q) < 2
        or not any(c.isalpha() for c in q)
        or re.search(r"[@:/\x00-\x1f]|\d{5}", q)
    ):
        raise HTTPException(422, "Use an organization or place name")
    wiki = body.source == "wikidata"
    source = "Wikidata" if wiki else "GeoNames"
    if not status()[source]:
        raise HTTPException(503, "Provider disabled")
    if wiki:
        payload = await public_json(
            "https://www.wikidata.org/w/api.php",
            {
                "action": "wbsearchentities",
                "format": "json",
                "language": "en",
                "search": q,
                "limit": 8,
            },
        )
    else:
        payload = await public_json(
            "https://secure.geonames.org/searchJSON",
            {"q": q, "maxRows": 8, "username": os.getenv("GEONAMES_USERNAME")},
        )
    rows = (
        payload.get("search" if wiki else "geonames")
        if isinstance(payload, dict)
        else None
    )
    if not isinstance(rows, list):
        raise HTTPException(502, "Malformed provider response")
    results = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        code = str(r.get("id" if wiki else "geonameId", ""))
        if not re.fullmatch(r"Q\d+" if wiki else r"\d+", code):
            continue
        results.append(
            {
                "title": r.get("label" if wiki else "name"),
                "description": r.get("description" if wiki else "countryName"),
                "url": (
                    "https://www.wikidata.org/wiki/"
                    if wiki
                    else "https://www.geonames.org/"
                )
                + code,
            }
        )
    return {"source": source, "checked": checked(), "results": results}


def _bot_call(method, data=None):
    # Avoid HTTP client debug logs containing the token-bearing Bot API path.
    import http.client
    import json

    from core.app_security import is_auth_required

    if not is_auth_required() or not status()["Telegram"]:
        raise HTTPException(403, "Authenticated admin required")
    token = os.environ["TELEGRAM_BOT_TOKEN"]
    if not re.fullmatch(r"[0-9]+:[a-zA-Z0-9_-]+", token):
        raise HTTPException(503, "Invalid configuration")
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=8)
    try:
        conn.request(
            "POST",
            "/bot" + token + "/" + method,
            json.dumps(data or {}),
            {"Content-Type": "application/json"},
        )
        payload = json.loads(conn.getresponse().read(1_000_000))
        if payload["ok"]:
            return payload["result"]
    except (OSError, http.client.HTTPException):
        # Telegram embeds the token in the URL. Do not propagate transport details.
        raise HTTPException(502, "Telegram connection failed") from None
    except (ValueError, TypeError, KeyError):
        raise HTTPException(502, "Invalid Telegram response") from None
    finally:
        conn.close()
    raise HTTPException(502, "Bot test failed")


@router.post("/telegram/test")
def test_bot(ctx=admin):
    result = _bot_call("getMe")
    if (
        isinstance(result, dict)
        and result.get("is_bot")
        and re.fullmatch(r"[A-Za-z0-9_]+", result.get("username", ""))
    ):
        return {"username": result["username"]}
    raise HTTPException(502, "Invalid bot")


router.include_router(private_router(_bot_call))


@router.post("/catalogue")
async def catalogue():
    if not status()["HIBP public catalogue"]:
        raise HTTPException(503, "Disabled")
    rows = await public_json("https://haveibeenpwned.com/api/v3/breaches", {})
    if not isinstance(rows, list) or not all(
        isinstance(r, dict) and isinstance(r.get("DataClasses"), list) for r in rows
    ):
        raise HTTPException(502, "Malformed provider response")
    keys = [
        "Title",
        "Domain",
        "BreachDate",
        "AddedDate",
        "ModifiedDate",
        "PwnCount",
        "IsVerified",
        "DataClasses",
    ]
    return {
        "checked": checked(),
        "results": [{k: r.get(k) for k in keys} for r in rows],
    }
