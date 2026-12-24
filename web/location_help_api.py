"""Read-only capabilities and constrained help for MAP's local location feature."""
from __future__ import annotations

import asyncio
import json
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

Topic = Literal["secure_context", "permission_denied", "location_unavailable", "accuracy", "calling_code", "privacy"]
GUIDES = {
    "secure_context": ("secure_origin", "browser_support"),
    "permission_denied": ("check_permission", "respect_denial"),
    "location_unavailable": ("check_device_location", "retry_once"),
    "accuracy": ("accuracy_estimate", "avoid_overclaim"),
    "calling_code": ("numbering_plan", "no_lookup"),
    "privacy": ("local_memory", "clear_location"),
}
ADVICE = {
    "secure_origin": "Open the local location panel in a secure browser context on an authorized deployment.",
    "browser_support": "Use a browser supporting the Geolocation API. The panel will report when browser location is unavailable.",
    "check_permission": "Check your browser's site permission for location. Request again only if you choose to grant it.",
    "respect_denial": "Leave the location panel blank when permission is denied; use the Clear button to discard a previous reading.",
    "check_device_location": "Check whether location services are enabled on the device you are using.",
    "retry_once": "Try the location button again when your own device has a better location signal.",
    "accuracy_estimate": "The accuracy value is a browser-reported estimate, not a guarantee of physical position.",
    "avoid_overclaim": "Interpret the coordinate grid together with the reported accuracy; it has no geographic basemap.",
    "numbering_plan": "Calling codes identify numbering plans. Some regions share a code.",
    "no_lookup": "A calling code cannot identify a subscriber, current carrier, or live location.",
    "local_memory": "The location panel keeps the reading in page memory and does not send coordinates or phone numbers to an API.",
    "clear_location": "Use Clear location to remove the displayed reading and discard any pending response.",
}
AI_SYSTEM = ("Choose one permitted help ID. Return exactly a JSON object with one advice_id field. "
             "Do not use tools, look up people or numbers, request location data or provide tracking instructions.")
_ai_slots = asyncio.Semaphore(2)


class AdviceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: Topic
    use_ai: bool = False


def get_location_client():
    from core.llm_client import llm_client
    return llm_client


def _configured(client) -> bool:
    try:
        status = client.get_status()
        return status.get("mode") == "llm_assisted" and status.get("has_api_key") is True
    except Exception:
        return False


async def safe_advice(request: AdviceRequest, client) -> dict:
    permitted = GUIDES[request.topic]
    result = {"topic": request.topic, "mode": "local_guidance", "ai_status": "not_requested",
              "advice_id": permitted[0], "guidance": ADVICE[permitted[0]]}
    if not request.use_ai:
        return result
    if not _configured(client):
        result["ai_status"] = "not_configured"
        return result
    result["ai_status"] = "unavailable"
    try:
        await asyncio.wait_for(_ai_slots.acquire(), timeout=1)
    except (asyncio.TimeoutError, TimeoutError):
        return result
    try:
        payload = {"topic": request.topic, "permitted_advice": {key: ADVICE[key] for key in permitted}}
        answer = await asyncio.wait_for(client.reason(
            prompt=json.dumps(payload), system_instruction=AI_SYSTEM, use_rag=False,
            session_id=None), timeout=20)
        if not isinstance(answer, str) or len(answer) > 512:
            return result
        data = json.loads(answer)
        if not isinstance(data, dict) or set(data) != {"advice_id"} or data["advice_id"] not in permitted:
            return result
        selected = data["advice_id"]
        result.update(mode="ai_selected_guidance", ai_status="provider_selected",
                      advice_id=selected, guidance=ADVICE[selected])
        return result
    except Exception:
        # Never expose upstream exceptions, provider URLs, arbitrary model output, or keys.
        return result
    finally:
        _ai_slots.release()


def create_location_help_router(auth_dependency) -> APIRouter:
    router = APIRouter(prefix="/local-location/help", tags=["Local location help"],
                       dependencies=[Depends(auth_dependency)])

    @router.get("/capabilities")
    async def capabilities(client=Depends(get_location_client)):
        return {
            "location": "browser_permission_required",
            "coordinate_storage": "browser_page_memory_only",
            "calling_codes": "numbering_region_only",
            "phone_lookup": False,
            "ai_configured": _configured(client),
            "topics": list(GUIDES),
        }

    @router.post("/advise")
    async def advise(request: AdviceRequest, client=Depends(get_location_client)):
        return await safe_advice(request, client)

    return router
