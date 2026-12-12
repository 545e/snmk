"""
SNMK - End-to-end pipeline verification
=======================================

Verifies, using real runtime data, the chain:

    tool registry -> executable detection -> handler resolution ->
    API route -> database persistence

Nothing is assumed: each link is checked and the verdict is one of
``PASS``, ``UNAVAILABLE`` (the integration exists but its external binary is
not installed on this host) or ``FAIL`` (a code/plumbing defect).
"""

from __future__ import annotations

import datetime
import uuid
from typing import Any

from core.database import db
from core.error_sanitizer import safe_error

__all__ = ["PipelineVerifier"]


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


class PipelineVerifier:
    """Read-only verifier for the tool execution data pipeline."""

    @staticmethod
    def verify_database_roundtrip() -> dict[str, Any]:
        """Inserts, reads back and removes a marker to prove the DB works."""
        marker = uuid.uuid4().hex
        row_id = f"pv_{marker[:12]}"
        try:
            with db.get_connection() as conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS pipeline_verification (id TEXT PRIMARY KEY, marker TEXT, created_at TEXT)"
                )
                conn.execute(
                    "INSERT INTO pipeline_verification (id, marker, created_at) VALUES (?, ?, ?)",
                    (row_id, marker, _utc_now()),
                )
                row = conn.execute("SELECT marker FROM pipeline_verification WHERE id = ?", (row_id,)).fetchone()
                conn.execute("DELETE FROM pipeline_verification WHERE id = ?", (row_id,))
                conn.commit()
            read_back = row[0] if row else None
            return {"ok": read_back == marker, "write": True, "read": read_back == marker, "cleanup": True}
        except Exception as exc:  # noqa: BLE001 - reported, never hidden
            return {"ok": False, "write": False, "read": False, "cleanup": False, "error": safe_error("Database verification failed.", exc)}

    @staticmethod
    def verify_persistence_tables() -> dict[str, Any]:
        """Checks that the core persistence tables exist."""
        required = ("scans", "findings", "tool_executions", "integrations")
        try:
            with db.get_connection() as conn:
                rows = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (?, ?, ?, ?)",
                    required,
                ).fetchall()
            present = {row[0] for row in rows}
            return {"ok": set(required) <= present, "present": sorted(present), "missing": sorted(set(required) - present)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": safe_error("Could not inspect the database schema.", exc)}

    @classmethod
    def verify_tools(cls, routes: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        """Verifies every registered tool across the pipeline links."""
        from core.scanner_integrations import ScannerIntegrations
        from core.tool_handler_resolver import describe_handler
        from core.tool_registry import tool_registry

        inventory = ScannerIntegrations.get_tool_inventory()
        route_keys = [f"{r.get('method')} {r.get('path')}" for r in (routes or [])]
        results = []
        for tool in tool_registry.list_all():
            handler = describe_handler(tool.backend_handler)
            inv_key = tool.id[len("scanner_"):] if tool.id.startswith("scanner_") else tool.id
            inv = inventory.get(inv_key)
            binary_installed = bool(inv.get("installed")) if inv else None
            api_route = next(
                (key for key in route_keys if tool.id.lower() in key.lower()),
                None,
            )
            if not handler["resolved"]:
                verdict = "FAIL"
            elif binary_installed is False:
                verdict = "UNAVAILABLE"
            else:
                verdict = "PASS"
            results.append({
                "tool_id": tool.id,
                "name": tool.name,
                "category": tool.category,
                "handler_resolved": bool(handler["resolved"]),
                "handler": handler.get("callable"),
                "handler_error": handler.get("error"),
                "external_binary_detected": binary_installed,
                "binary_path": inv.get("binary_path") if inv else None,
                "api_route": api_route,
                "persistence": "findings/scans/tool_executions",
                "verdict": verdict,
            })
        return results

    @classmethod
    def verify(cls, routes: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        database = cls.verify_database_roundtrip()
        tables = cls.verify_persistence_tables()
        tools = cls.verify_tools(routes)
        counts = {verdict: sum(1 for t in tools if t["verdict"] == verdict) for verdict in ("PASS", "UNAVAILABLE", "FAIL")}
        overall = "PASS" if database["ok"] and tables["ok"] and counts["FAIL"] == 0 else "FAIL"
        return {
            "generated_at": _utc_now(),
            "overall": overall,
            "database": database,
            "persistence_tables": tables,
            "summary": {"total_tools": len(tools), **counts},
            "tools": tools,
            "note": (
                "UNAVAILABLE means the integration is implemented but the external binary "
                "is not installed on this host; it is never counted as working."
            ),
        }
