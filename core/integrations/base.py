"""
SWA AI — Base Integration Adapter
Provides the foundational contract, validation, rate limiting, and connection testing interface
for all external tools, platforms, threat feeds, and cloud services.
"""

from __future__ import annotations

import abc
from typing import Any, Literal

HealthStatus = Literal[
    "NOT_CONFIGURED", "CONFIGURED", "CONNECTED", "AUTHENTICATION_FAILED",
    "RATE_LIMITED", "UNREACHABLE", "FAILED", "DISABLED", "DEGRADED"
]

HEALTH_STATUSES: frozenset[str] = frozenset({
    "NOT_CONFIGURED", "CONFIGURED", "CONNECTED", "AUTHENTICATION_FAILED",
    "RATE_LIMITED", "UNREACHABLE", "FAILED", "DISABLED", "DEGRADED"
})


def normalize_health_result(result: dict[str, Any] | None) -> dict[str, Any]:
    """Return a stable, bounded provider health response."""
    raw = dict(result or {})
    status = str(raw.get("status") or "").upper()
    success = bool(raw.get("success"))
    if status not in HEALTH_STATUSES:
        status = "CONNECTED" if success else "FAILED"
    raw["status"] = status
    raw["success"] = status == "CONNECTED"
    raw["message"] = str(raw.get("message") or status.replace("_", " ").title())[:500]
    raw["latency_ms"] = raw.get("latency_ms") if isinstance(raw.get("latency_ms"), (int, float)) else None
    return raw


class BaseIntegrationAdapter(abc.ABC):
    """Abstract base class for all third-party tool and API adapters."""

    provider_id: str
    display_name: str
    category: str  # threat_intel, siem_edr, vulnerability_scanner, cloud, ai_provider, ticketing
    description: str
    documentation_url: str
    required_permissions: list[str]
    setup_instructions: str

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}

    @abc.abstractmethod
    def get_credential_fields(self) -> list[dict[str, Any]]:
        """Returns metadata for credentials required by this provider."""

    @abc.abstractmethod
    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        """
        Executes a live health check or lightweight probe against the provider API.
        Returns:
            {
                "success": bool,
                "status": "CONNECTED" | "AUTHENTICATION_FAILED" | "UNREACHABLE" | "NOT_CONFIGURED",
                "message": str,
                "latency_ms": int,
                "details": dict
            }
        """
