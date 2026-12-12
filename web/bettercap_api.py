"""
SNMK Bettercap API
==================
Passive session information and redacted event collection from an authorized
Bettercap lab sensor. Active modules (spoofing, MITM, injection) are not
exposed.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from core.app_security import require_role
from core.database import db
from core.integrations.security_tooling import BettercapAdapter

router = APIRouter(prefix="/api/bettercap", tags=["Bettercap Lab Sensor"])


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ensure_tables() -> None:
    # CREATE TABLE IF NOT EXISTS is cheap and idempotent; keeping it stateless
    # avoids a module-level mutable flag.
    with db.get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS bettercap_events (
                id TEXT PRIMARY KEY,
                tag TEXT,
                event_time TEXT,
                data_json TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _credentials() -> dict[str, str]:
    endpoint = os.environ.get("BETTERCAP_ENDPOINT", "").strip()
    username = os.environ.get("BETTERCAP_USERNAME", "").strip()
    password = os.environ.get("BETTERCAP_PASSWORD", "").strip()
    if endpoint and username and password:
        return {"endpoint_url": endpoint, "username": username, "password": password}
    creds: dict[str, str] = {}
    try:
        from core.integrations.registry import integration_registry

        creds = integration_registry.get_active_credential("bettercap") or {}
    except Exception:  # noqa: BLE001 - the integration registry is optional here
        creds = {}
    if creds.get("endpoint_url") and creds.get("username") and creds.get("password"):
        return creds
    raise HTTPException(
        status_code=400,
        detail="Bettercap is not configured. Set BETTERCAP_ENDPOINT/USERNAME/PASSWORD or the Bettercap integration.",
    )


@router.get("/status")
async def bettercap_status() -> dict[str, Any]:
    from core.scanner_integrations import ScannerIntegrations

    inventory = ScannerIntegrations.get_tool_inventory().get("bettercap", {})
    try:
        _credentials()
        configured = True
    except HTTPException:
        configured = False
    return {
        "tool_id": "bettercap",
        "installed": bool(inventory.get("installed")),
        "binary_path": inventory.get("binary_path"),
        "version": inventory.get("version"),
        "configured": configured,
        "connected": False,  # only a real session/test request may claim connected
        "mode": "passive",
        "note": "Active modules are intentionally not exposed; use the test/connection actions to verify the sensor.",
    }


@router.post("/session", dependencies=[Depends(require_role(["admin", "operator"]))])
async def bettercap_session() -> dict[str, Any]:
    credentials = _credentials()
    try:
        return await BettercapAdapter().get_session(credentials)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - sanitized failure
        from core.error_sanitizer import safe_error

        raise HTTPException(status_code=502, detail=safe_error("Bettercap request failed.", exc)) from exc


@router.get("/events", dependencies=[Depends(require_role(["admin", "operator"]))])
async def bettercap_events(limit: int = 100) -> dict[str, Any]:
    """Fetches (redacted) events from the sensor and stores them for history."""
    credentials = _credentials()
    try:
        events = await BettercapAdapter().fetch_events(credentials, limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        from core.error_sanitizer import safe_error

        raise HTTPException(status_code=502, detail=safe_error("Bettercap request failed.", exc)) from exc

    _ensure_tables()
    stored = 0
    now = _utc_now()
    with db.get_connection() as conn:
        for event in events:
            data_json = json.dumps(event.get("data"), default=str)
            digest = hashlib.sha256(f"{event.get('tag')}|{event.get('time')}|{data_json}".encode("utf-8")).hexdigest()[:24]
            cursor = conn.execute(
                "INSERT OR IGNORE INTO bettercap_events (id, tag, event_time, data_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (f"bce_{digest}", event.get("tag"), str(event.get("time") or ""), data_json, now),
            )
            stored += cursor.rowcount or 0
        conn.commit()
    return {"fetched": len(events), "stored": stored, "events": events}


@router.get("/events/history", dependencies=[Depends(require_role(["admin", "operator"]))])
async def bettercap_event_history(limit: int = 100, tag: str | None = None) -> dict[str, Any]:
    _ensure_tables()
    with db.get_connection() as conn:
        conn.row_factory = sqlite3.Row
        if tag:
            rows = conn.execute(
                "SELECT * FROM bettercap_events WHERE tag = ? ORDER BY created_at DESC LIMIT ?",
                (tag, max(1, min(limit, 500))),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM bettercap_events ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
    history = [dict(row) for row in rows]
    return {"total": len(history), "events": history}
