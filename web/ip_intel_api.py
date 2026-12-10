"""
SNMK IP Intelligence API
========================
Normalized IP geolocation/ASN lookups. Prefers the configured IP2Location
integration, then falls back to the native multi-feed geolocation engine.
IP intelligence is always labelled as approximate and kept separate from
image EXIF GPS.
"""

from __future__ import annotations

import ipaddress
import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role

router = APIRouter(prefix="/api/ip-intelligence", tags=["IP Intelligence"])

ACCURACY_NOTE = (
    "IP geolocation is approximate (ISP allocation, often city-level) and is "
    "not proof of a person's physical location. It is separate from image EXIF GPS."
)


class IPLookupRequest(BaseModel):
    ip: str = Field(..., min_length=2, max_length=64)


def _ip2location_key() -> str:
    key = os.environ.get("IP2LOCATION_API_KEY", "").strip()
    if key:
        return key
    try:
        from core.integrations.registry import integration_registry

        creds = integration_registry.get_active_credential("ip2location") or {}
        return (creds.get("api_key") or "").strip()
    except Exception:
        return ""


def _ipinfodb_key() -> str:
    key = os.environ.get("IPINFO_API_KEY", "").strip()
    if key:
        return key
    try:
        from core.integrations.registry import integration_registry

        creds = integration_registry.get_active_credential("ipinfodb") or {}
        return (creds.get("api_key") or "").strip()
    except Exception:
        return ""


@router.get("/providers")
async def list_providers() -> dict[str, Any]:
    """Reports which IP intelligence providers have credentials configured."""
    providers = [
        {"id": "ip2location", "name": "IP2Location.io", "configured": bool(_ip2location_key()), "accuracy_note": ACCURACY_NOTE},
        {"id": "ipinfodb", "name": "IPInfoDB (legacy)", "configured": bool(_ipinfodb_key()), "accuracy_note": ACCURACY_NOTE},
        {"id": "native_geo", "name": "SNMK native geo engine (ipinfo.io / ip-api.com)", "configured": True, "accuracy_note": ACCURACY_NOTE},
    ]
    return {"providers": providers, "configured": [p["id"] for p in providers if p["configured"]]}


@router.post("/lookup", dependencies=[Depends(require_role(["admin", "operator"]))])
async def lookup_ip(req: IPLookupRequest) -> dict[str, Any]:
    """Looks up one public IP address through the best configured provider."""
    try:
        address = ipaddress.ip_address(req.ip.strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="A valid IPv4 or IPv6 address is required.") from exc
    if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved or address.is_multicast:
        raise HTTPException(status_code=400, detail="Only public IP addresses can be looked up.")

    key = _ip2location_key()
    if key:
        from core.integrations.security_tooling import IP2LocationAdapter

        try:
            result = await IP2LocationAdapter().lookup(str(address), key)
            result["accuracy_note"] = ACCURACY_NOTE
            return result
        except Exception as exc:  # noqa: BLE001 - fall back to the native engine, report why
            fallback_reason = f"IP2Location lookup failed ({exc.__class__.__name__}); used native engine."
    else:
        fallback_reason = "IP2Location is not configured; used native engine."

    from core.network.geo_engine import geo_engine

    info = await geo_engine.lookup_ip_geolocation(str(address))
    payload = info.model_dump() if hasattr(info, "model_dump") else dict(info)
    payload["provider"] = "native_geo"
    payload["accuracy_note"] = ACCURACY_NOTE
    payload["fallback_reason"] = fallback_reason
    return payload
