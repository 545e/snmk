"""Privacy-preserving public HIBP breach awareness integration."""
from __future__ import annotations

import time
from typing import Any

import httpx

from core.integrations.base import BaseIntegrationAdapter


class HIBPAdapter(BaseIntegrationAdapter):
    provider_id = "hibp"
    display_name = "Have I Been Pwned"
    category = "threat_intel"
    description = "Public breach awareness and service health. No personal data lookup."
    documentation_url = "https://haveibeenpwned.com/API/v3"
    required_permissions = ["Public API access; no API key required"]
    setup_instructions = (
        "Add this integration and select Test Connection to check the public breach feed. "
        "For personal exposure checks, visit https://haveibeenpwned.com/. "
        "For authorized business domain monitoring, use https://haveibeenpwned.com/Dashboard. "
        "For password screening, use https://haveibeenpwned.com/Passwords. "
        "A connected feed is not evidence that your account or domain is compromised."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return []

    async def test_connection(
        self, credentials: dict[str, str], endpoint_url: str | None = None
    ) -> dict[str, Any]:
        # Never forward stored credentials or accept a user-controlled endpoint.
        start = time.perf_counter()

        def result(success: bool, status: str, message: str, **extra: Any) -> dict[str, Any]:
            return {
                "success": success,
                "status": status,
                "message": message,
                "latency_ms": int((time.perf_counter() - start) * 1000),
                **extra,
            }

        try:
            async with httpx.AsyncClient(
                timeout=8.0, follow_redirects=False, trust_env=False
            ) as client:
                response = await client.get(
                    "https://haveibeenpwned.com/api/v3/latestBreach",
                    headers={"User-Agent": "SNMK-Breach-Awareness/1.0", "Accept": "application/json"},
                )
        except httpx.RequestError:
            return result(False, "UNREACHABLE", "HIBP public feed could not be reached.")
        if response.status_code == 429:
            return result(False, "ERROR", "HIBP rate limit reached; try again later.")
        if response.status_code != 200:
            return result(False, "ERROR", f"HIBP returned HTTP {response.status_code}.")
        try:
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError("Unexpected response")
            added = data.get("AddedDate")
            if not isinstance(added, str) or not added:
                raise ValueError("Missing added date")
            from datetime import datetime
            parsed = datetime.fromisoformat(added.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("Missing timezone")
        except (ValueError, TypeError):
            return result(False, "ERROR", "HIBP returned an unexpected response.")
        return result(
            True, "CONNECTED", "HIBP public breach feed is reachable.",
            details={
                "source": "Have I Been Pwned",
                "latest_breach_added_at": parsed.isoformat(),
                "classification": "public_breach_awareness",
                "account_compromise_confirmed": False,
            },
        )
