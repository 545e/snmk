"""
SNMK - OWASP ZAP API client
===========================

Talks to a running ZAP daemon over its documented JSON API. Nothing here
assumes ZAP is running: every call performs a real request and failures are
reported as failures.

Safety defaults:

* passive operations (version, alerts, spider) are scope-checked by the API
  layer;
* active scanning requires explicit authorization and a lab-authorized target
  (enforced in :mod:`web.zap_api`);
* destructive ZAP endpoints (shutdown, script upload, ...) are never exposed.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlencode

import httpx

from core.error_sanitizer import safe_error
from core.integrations.endpoint_policy import (
    EndpointPolicyError,
    validate_integration_endpoint,
)
from core.tls_policy import client_kwargs

__all__ = ["ZapClient", "ZapError"]

SEVERITY_MAP = {
    "3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO",
    "High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "INFO",
}


class ZapError(RuntimeError):
    """Raised when ZAP is unreachable or returns an invalid response."""


class ZapClient:
    """Minimal, read-mostly client for the ZAP JSON API."""

    def __init__(self, api_url: str, api_key: str = "", *, transport: httpx.AsyncBaseTransport | None = None):
        self._transport = transport
        try:
            self.api_url = validate_integration_endpoint(
                api_url, provider_id="owasp_zap", allow_private_addresses=True
            ).rstrip("/")
        except EndpointPolicyError as exc:
            raise ZapError(safe_error("ZAP endpoint is not permitted.", exc)) from exc
        self.api_key = api_key or ""

    @classmethod
    def from_environment(cls, *, transport: httpx.AsyncBaseTransport | None = None) -> "ZapClient":
        api_url = os.environ.get("ZAP_API_URL", "").strip()
        api_key = os.environ.get("ZAP_API_KEY", "").strip()
        if not api_url or not api_key:
            creds: dict[str, str] = {}
            try:
                from core.integrations.registry import integration_registry

                creds = integration_registry.get_active_credential("owasp_zap") or {}
            except Exception:  # noqa: BLE001 - the integration registry is optional here
                creds = {}
            api_url = api_url or creds.get("api_url", "")
            api_key = api_key or creds.get("api_key", "")
        if not api_url:
            raise ZapError("ZAP is not configured. Set ZAP_API_URL and ZAP_API_KEY (or the OWASP ZAP integration).")
        if not api_key:
            raise ZapError("A ZAP API key is required.")
        return cls(api_url, api_key, transport=transport)

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        query = {k: v for k, v in (params or {}).items() if v is not None}
        query["apikey"] = self.api_key
        url = f"{self.api_url}/JSON{path}?{urlencode(query)}"
        try:
            async with httpx.AsyncClient(
                **client_kwargs(timeout=15.0), transport=self._transport
            ) as client:
                response = await client.get(url)
        except Exception as exc:  # noqa: BLE001 - reported as unreachable
            raise ZapError(safe_error("ZAP is unreachable.", exc)) from exc
        if response.status_code != 200:
            raise ZapError(f"ZAP returned HTTP {response.status_code}.")
        try:
            data = response.json()
        except ValueError as exc:
            raise ZapError("ZAP returned a non-JSON response (wrong API URL?).") from exc
        if isinstance(data, dict) and "code" in data and "message" in data:
            raise ZapError(f"ZAP API error: {data.get('message')}")
        return data

    async def version(self) -> str:
        data = await self._get("/core/view/version/")
        return str(data.get("version") or "unknown")

    async def status(self) -> dict[str, Any]:
        """Real connectivity probe. Raises ZapError when not reachable."""
        version = await self.version()
        records = await self._get("/pscan/view/recordsToScan/")
        return {
            "connected": True,
            "version": version,
            "passive_records_pending": int(records.get("recordsToScan") or 0),
        }

    async def alerts(self, baseurl: str | None = None, start: int = 0, count: int = 100) -> list[dict[str, Any]]:
        data = await self._get("/core/view/alerts/", {"baseurl": baseurl, "start": start, "count": count})
        out = []
        for alert in data.get("alerts", []) or []:
            risk = str(alert.get("risk") or alert.get("riskdesc") or "")
            out.append({
                "alert_id": alert.get("pluginId") or alert.get("id"),
                "name": alert.get("name") or alert.get("alert"),
                "risk": risk,
                "severity": SEVERITY_MAP.get(risk.split(" ")[0], "INFO"),
                "confidence": alert.get("confidence"),
                "url": alert.get("url"),
                "method": alert.get("method"),
                "parameter": alert.get("param"),
                "evidence": alert.get("evidence"),
                "description": (alert.get("description") or "")[:2000],
                "solution": (alert.get("solution") or "")[:1000],
                "cwe_id": alert.get("cweid"),
                "wasc_id": alert.get("wascid"),
                "reference": (alert.get("reference") or "")[:1000],
            })
        return out

    async def spider(self, target_url: str) -> dict[str, Any]:
        data = await self._get("/spider/action/scan/", {"url": target_url})
        return {"scan_id": data.get("scan"), "target": target_url}

    async def spider_status(self, scan_id: str) -> dict[str, Any]:
        data = await self._get("/spider/view/status/", {"scanId": scan_id})
        return {"scan_id": scan_id, "progress": int(data.get("status") or 0)}

    async def active_scan(self, target_url: str) -> dict[str, Any]:
        """Starts an active scan. Callers must enforce authorization first."""
        data = await self._get("/ascan/action/scan/", {"url": target_url, "recurse": "false"})
        return {"scan_id": data.get("scan"), "target": target_url, "mode": "active"}
