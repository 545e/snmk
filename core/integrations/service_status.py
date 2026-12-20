"""Public service health checks for defensive operational triage."""
from __future__ import annotations

import time
from typing import Any

import httpx

from core.integrations.base import BaseIntegrationAdapter


class PublicServiceStatusAdapter(BaseIntegrationAdapter):
    category = "security_tooling"
    required_permissions = ["Public status API; no credentials"]
    status_url: str

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return []

    async def test_connection(
        self, credentials: dict[str, str], endpoint_url: str | None = None
    ) -> dict[str, Any]:
        start = time.perf_counter()

        def outcome(success: bool, status: str, message: str, **extra: Any) -> dict[str, Any]:
            return {
                "success": success, "status": status, "message": message,
                "latency_ms": int((time.perf_counter() - start) * 1000), **extra,
            }

        try:
            async with httpx.AsyncClient(
                timeout=8.0, follow_redirects=False, trust_env=False
            ) as client:
                response = await client.get(
                    self.status_url,
                    headers={
                        "Accept": "application/json",
                        "User-Agent": "SNMK-ServiceHealth/1.0 (+https://github.com/545e/snmk)",
                    },
                )
        except httpx.RequestError:
            return outcome(False, "UNREACHABLE", "Public status endpoint unreachable.")
        if response.status_code == 429:
            return outcome(False, "ERROR", "Provider rate limit reached; retry later.")
        if response.status_code != 200:
            return outcome(False, "ERROR", f"Public status endpoint returned HTTP {response.status_code}.")
        try:
            data = response.json()
            indicator = data["status"]["indicator"]
            if not isinstance(indicator, str) or indicator not in {
                "none", "minor", "major", "critical", "maintenance"
            }:
                raise ValueError("Unknown status indicator")
        except (ValueError, TypeError, KeyError):
            return outcome(False, "ERROR", "Unexpected public status response.")
        labels = {
            "none": "No incident indicated by provider",
            "minor": "Minor service disruption reported",
            "major": "Major service disruption reported",
            "critical": "Critical service disruption reported",
            "maintenance": "Maintenance reported",
        }
        return outcome(
            indicator == "none",
            "CONNECTED" if indicator == "none" else "DEGRADED",
            labels[indicator] + ". This is vendor-reported availability, not a security finding.",
            details={"classification": "vendor_availability", "indicator": indicator,
                     "feed_reachable": True},
        )


class GitHubStatusAdapter(PublicServiceStatusAdapter):
    provider_id = "github_status"
    display_name = "GitHub Service Health"
    description = "Check GitHub-reported service disruptions before troubleshooting CI or Git operations."
    documentation_url = "https://www.githubstatus.com/api"
    status_url = "https://www.githubstatus.com/api/v2/status.json"
    setup_instructions = "Add and test without credentials. Review https://www.githubstatus.com/ for incident details."


class CloudflareStatusAdapter(PublicServiceStatusAdapter):
    provider_id = "cloudflare_status"
    display_name = "Cloudflare Service Health"
    description = "Check Cloudflare-reported availability before troubleshooting CDN or DNS incidents."
    documentation_url = "https://www.cloudflarestatus.com/api"
    status_url = "https://www.cloudflarestatus.com/api/v2/status.json"
    setup_instructions = "Add and test without credentials. Review https://www.cloudflarestatus.com/ for incident details."
