"""Persistence for compliance controls, finding mappings and evidence links.

Additive tables on the platform database; nothing existing is migrated.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from core.database import db

logger = logging.getLogger("snmk.compliance.store")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ComplianceStore:
    def __init__(self, database=None):
        self.db = database or db
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        statements = [
            """CREATE TABLE IF NOT EXISTS compliance_controls (
                id INTEGER PRIMARY KEY AUTOINCREMENT, framework TEXT NOT NULL DEFAULT 'CUSTOM',
                control_id TEXT NOT NULL, title TEXT NOT NULL, description TEXT,
                match_cwe TEXT, match_owasp TEXT, created_at TEXT NOT NULL,
                UNIQUE(framework, control_id))""",
            """CREATE TABLE IF NOT EXISTS finding_compliance (
                finding_id TEXT NOT NULL, framework TEXT NOT NULL, control_id TEXT NOT NULL,
                status TEXT NOT NULL, assessed_at TEXT NOT NULL,
                PRIMARY KEY (finding_id, framework, control_id))""",
            """CREATE TABLE IF NOT EXISTS compliance_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL,
                framework TEXT, control_id TEXT, evidence_ref TEXT NOT NULL,
                created_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS idx_finding_compliance_framework ON finding_compliance (framework, control_id)",
            "CREATE INDEX IF NOT EXISTS idx_compliance_controls_framework ON compliance_controls (framework)",
        ]
        with self.db.get_connection() as conn:
            for statement in statements:
                conn.execute(statement)
            conn.commit()

    # -- custom controls -------------------------------------------------------
    def add_control(self, control_id: str, title: str, description: str = "",
                    match_cwe: str | None = None, match_owasp: str | None = None,
                    framework: str = "CUSTOM") -> dict[str, Any]:
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT INTO compliance_controls (framework, control_id, title, description,
                        match_cwe, match_owasp, created_at) VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(framework, control_id) DO UPDATE SET title=excluded.title,
                        description=excluded.description, match_cwe=excluded.match_cwe,
                        match_owasp=excluded.match_owasp""",
                (framework, control_id, title, description, match_cwe, match_owasp, _now()))
            conn.commit()
        return self.get_control(control_id, framework) or {}

    def get_control(self, control_id: str, framework: str = "CUSTOM") -> dict[str, Any] | None:
        with self.db.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM compliance_controls WHERE framework = ? AND control_id = ?",
                (framework, control_id)).fetchone()
        return dict(row) if row else None

    def list_controls(self, framework: str = "CUSTOM") -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM compliance_controls WHERE framework = ? ORDER BY control_id",
                (framework,)).fetchall()
        return [dict(r) for r in rows]

    def delete_control(self, control_id: str, framework: str = "CUSTOM") -> bool:
        with self.db.get_connection() as conn:
            cur = conn.execute(
                "DELETE FROM compliance_controls WHERE framework = ? AND control_id = ?",
                (framework, control_id))
            conn.execute(
                "DELETE FROM finding_compliance WHERE framework = ? AND control_id = ?",
                (framework, control_id))
            conn.commit()
        return (cur.rowcount or 0) > 0

    # -- mappings ----------------------------------------------------------------
    def save_mappings(self, mappings: list[dict[str, str]]) -> int:
        with self.db.get_connection() as conn:
            for m in mappings:
                conn.execute(
                    """INSERT INTO finding_compliance (finding_id, framework, control_id, status, assessed_at)
                       VALUES (?,?,?,?,?)
                       ON CONFLICT(finding_id, framework, control_id)
                       DO UPDATE SET status=excluded.status, assessed_at=excluded.assessed_at""",
                    (m["finding_id"], m["framework"], m["control_id"], m["status"], _now()))
            conn.commit()
        return len(mappings)

    def list_mappings(self, finding_id: str | None = None, framework: str | None = None,
                      limit: int = 500) -> list[dict[str, Any]]:
        where, params = [], []
        if finding_id:
            where.append("finding_id = ?")
            params.append(finding_id)
        if framework:
            where.append("framework = ?")
            params.append(framework)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        with self.db.get_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM finding_compliance {clause} ORDER BY assessed_at DESC LIMIT ?",
                [*params, limit]).fetchall()
        return [dict(r) for r in rows]

    def save_evidence(self, finding_id: str, control_id: str, evidence_ref: str,
                      framework: str = "CUSTOM") -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                "INSERT INTO compliance_evidence (finding_id, framework, control_id, evidence_ref, created_at) VALUES (?,?,?,?,?)",
                (finding_id, framework, control_id, evidence_ref, _now()))
            conn.commit()

    def list_evidence(self, finding_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            if finding_id:
                rows = conn.execute(
                    "SELECT * FROM compliance_evidence WHERE finding_id = ? ORDER BY id DESC LIMIT ?",
                    (finding_id, limit)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM compliance_evidence ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


compliance_store = ComplianceStore()
