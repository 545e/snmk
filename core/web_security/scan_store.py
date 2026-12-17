"""Persistence for Web Security Header / Clickjacking scans.

Additive tables on the platform SQLite database (see :mod:`core.database`).
Evidence stores only redacted metadata; the raw response body is never saved.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from core.database import db

logger = logging.getLogger("snmk.websec.store")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


class WebSecurityStore:
    def __init__(self, database=None):
        self.db = database or db
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        statements = [
            """CREATE TABLE IF NOT EXISTS websec_scans (
                scan_id TEXT PRIMARY KEY, assessment_id TEXT, scan_type TEXT NOT NULL,
                profile TEXT, target_url TEXT NOT NULL, final_url TEXT, method TEXT,
                status_code INTEGER, status TEXT NOT NULL, scanner_version TEXT,
                authorization_scope TEXT, lab_mode INTEGER DEFAULT 0,
                idempotency_key TEXT, evidence_sha256 TEXT, limits_json TEXT,
                score INTEGER, grade TEXT,
                error_code TEXT, error_message TEXT, created_at TEXT NOT NULL,
                completed_at TEXT)""",
            """CREATE TABLE IF NOT EXISTS websec_header_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
                header TEXT NOT NULL, status TEXT, value TEXT, risk TEXT, cwe TEXT,
                owasp TEXT, impact TEXT, remediation TEXT, evidence_ref TEXT,
                verification TEXT)""",
            """CREATE TABLE IF NOT EXISTS websec_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
                finding_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
                description TEXT, evidence TEXT, remediation TEXT, cwe TEXT, owasp TEXT,
                confidence TEXT, verification TEXT)""",
            """CREATE TABLE IF NOT EXISTS websec_clickjacking (
                scan_id TEXT PRIMARY KEY, verdict TEXT, header_protection TEXT,
                exploitability TEXT, browser_verified INTEGER DEFAULT 0,
                x_frame_options TEXT, frame_ancestors_json TEXT,
                conflicting_policies INTEGER DEFAULT 0, findings_json TEXT,
                limitations TEXT)""",
            """CREATE TABLE IF NOT EXISTS websec_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
                kind TEXT NOT NULL, content_json TEXT NOT NULL, sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS websec_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT,
                action TEXT NOT NULL, actor TEXT, detail TEXT, created_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS idx_websec_findings_scan ON websec_findings (scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_websec_obs_scan ON websec_header_observations (scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_websec_scans_created ON websec_scans (created_at)",
            "CREATE INDEX IF NOT EXISTS idx_websec_scans_idem ON websec_scans (idempotency_key)",
            "CREATE INDEX IF NOT EXISTS idx_websec_audit_scan ON websec_audit_logs (scan_id)",
        ]
        with self.db.get_connection() as conn:
            for statement in statements:
                conn.execute(statement)
            conn.commit()

    # -- scans -----------------------------------------------------------------
    def create_scan(self, *, scan_id: str, scan_type: str, target_url: str,
                    assessment_id: str | None, profile: str, authorization_scope: str,
                    lab_mode: bool, idempotency_key: str | None, limits: dict[str, Any]) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT INTO websec_scans (scan_id, assessment_id, scan_type, profile,
                    target_url, status, scanner_version, authorization_scope, lab_mode,
                    idempotency_key, limits_json, created_at)
                   VALUES (?,?,?,?,?,'RUNNING',?,?,?,?,?,?)""",
                (scan_id, assessment_id, scan_type, profile, target_url,
                 limits.get("scanner_version"), authorization_scope, int(bool(lab_mode)),
                 idempotency_key, _json(limits), _now()),
            )
            conn.commit()

    def complete_scan(self, scan_id: str, *, final_url: str, method: str, status_code: int | None,
                      evidence_hash: str, observations: list[dict[str, Any]],
                      findings: list[dict[str, Any]], clickjacking: dict[str, Any] | None,
                      evidence_payload: dict[str, Any], score: int, grade: str) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                """UPDATE websec_scans SET final_url = ?, method = ?, status_code = ?,
                    status = 'COMPLETED', evidence_sha256 = ?, score = ?, grade = ?,
                    completed_at = ? WHERE scan_id = ?""",
                (final_url, method, status_code, evidence_hash, score, grade, _now(), scan_id),
            )
            conn.execute("DELETE FROM websec_header_observations WHERE scan_id = ?", (scan_id,))
            for obs in observations:
                conn.execute(
                    """INSERT INTO websec_header_observations (scan_id, header, status, value,
                        risk, cwe, owasp, impact, remediation, evidence_ref, verification)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (scan_id, obs["header"], obs["status"], (obs.get("value") or "")[:1024],
                     obs["risk"], obs.get("cwe"), obs.get("owasp"), obs.get("impact"),
                     obs.get("remediation"), obs.get("evidence_ref"), obs.get("verification")),
                )
            conn.execute("DELETE FROM websec_findings WHERE scan_id = ?", (scan_id,))
            for f in findings:
                conn.execute(
                    """INSERT INTO websec_findings (scan_id, finding_id, title, severity,
                        description, evidence, remediation, cwe, owasp, confidence, verification)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (scan_id, f["finding_id"], f["title"], f["severity"], f.get("description"),
                     f.get("evidence"), f.get("remediation"), f.get("cwe"), f.get("owasp"),
                     f.get("confidence"), f.get("verification")),
                )
            if clickjacking is not None:
                conn.execute(
                    """INSERT OR REPLACE INTO websec_clickjacking (scan_id, verdict,
                        header_protection, exploitability, browser_verified, x_frame_options,
                        frame_ancestors_json, conflicting_policies, findings_json, limitations)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (scan_id, clickjacking.get("verdict"), clickjacking.get("header_protection"),
                     clickjacking.get("exploitability"), int(bool(clickjacking.get("browser_rendering_verified"))),
                     clickjacking.get("x_frame_options"), _json(clickjacking.get("frame_ancestors")),
                     int(bool(clickjacking.get("conflicting_policies"))),
                     _json(clickjacking.get("findings")), clickjacking.get("limitations")),
                )
            conn.execute(
                "INSERT INTO websec_evidence (scan_id, kind, content_json, sha256, created_at) VALUES (?,?,?,?,?)",
                (scan_id, "response_metadata", _json(evidence_payload), evidence_hash, _now()),
            )
            conn.commit()

    def fail_scan(self, scan_id: str, error_code: str, error_message: str) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                """UPDATE websec_scans SET status = 'FAILED', error_code = ?, error_message = ?,
                    completed_at = ? WHERE scan_id = ?""",
                (error_code, error_message[:500], _now(), scan_id),
            )
            conn.commit()

    def cancel_scan(self, scan_id: str) -> bool:
        with self.db.get_connection() as conn:
            cur = conn.execute(
                "UPDATE websec_scans SET status = 'CANCELLED', completed_at = ? WHERE scan_id = ? AND status = 'RUNNING'",
                (_now(), scan_id))
            conn.commit()
        return (cur.rowcount or 0) > 0

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self.db.get_connection() as conn:
            row = conn.execute("SELECT * FROM websec_scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            scan = dict(row)
            scan["observations"] = [dict(r) for r in conn.execute(
                "SELECT * FROM websec_header_observations WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()]
            scan["findings"] = [dict(r) for r in conn.execute(
                "SELECT * FROM websec_findings WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()]
            cj = conn.execute("SELECT * FROM websec_clickjacking WHERE scan_id = ?", (scan_id,)).fetchone()
            scan["clickjacking"] = dict(cj) if cj else None
            ev = conn.execute("SELECT sha256, created_at, content_json FROM websec_evidence WHERE scan_id = ? ORDER BY id DESC LIMIT 1",
                              (scan_id,)).fetchone()
            if ev:
                scan["evidence"] = {"sha256": ev["sha256"], "created_at": ev["created_at"]}
                try:
                    # Redacted response metadata (redirect chain, addresses, headers).
                    scan["evidence_metadata"] = json.loads(ev["content_json"])
                except (TypeError, ValueError):
                    scan["evidence_metadata"] = {}
            else:
                scan["evidence"] = None
                scan["evidence_metadata"] = {}
        for key in ("findings_json", "frame_ancestors_json"):
            if scan.get("clickjacking") and scan["clickjacking"].get(key):
                try:
                    scan["clickjacking"][key] = json.loads(scan["clickjacking"][key])
                except (TypeError, ValueError):
                    # Keep malformed optional JSON from breaking scan history reads.
                    scan["clickjacking"][key] = None
        return scan

    def list_history(self, scan_type: str | None = None, target: str | None = None,
                     limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        where, params = [], []
        if scan_type:
            where.append("scan_type = ?")
            params.append(scan_type)
        if target:
            where.append("target_url LIKE ?")
            params.append(f"%{target}%")
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        with self.db.get_connection() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM websec_scans {clause}", params).fetchone()[0]  # nosec B608 - clause is built only from fixed strings; values are parameterized
            rows = conn.execute(
                f"SELECT scan_id, scan_type, target_url, final_url, status, status_code, score, grade,"  # nosec B608 - fixed SELECT list and table name
                f" evidence_sha256, lab_mode, created_at FROM websec_scans {clause}"
                f" ORDER BY created_at DESC LIMIT ? OFFSET ?", [*params, limit, offset]).fetchall()
        return [dict(r) for r in rows], total

    def previous_completed_scan(self, target_url: str, exclude_scan_id: str) -> dict[str, Any] | None:
        with self.db.get_connection() as conn:
            row = conn.execute(
                """SELECT scan_id FROM websec_scans WHERE target_url = ? AND scan_id != ?
                   AND status = 'COMPLETED' ORDER BY created_at DESC LIMIT 1""",
                (target_url, exclude_scan_id)).fetchone()
        return self.get_scan(row["scan_id"]) if row else None

    def find_idempotent(self, key: str) -> str | None:
        if not key:
            return None
        with self.db.get_connection() as conn:
            row = conn.execute(
                "SELECT scan_id FROM websec_scans WHERE idempotency_key = ? ORDER BY created_at DESC LIMIT 1",
                (key,)).fetchone()
        return row["scan_id"] if row else None

    def delete_scan(self, scan_id: str) -> bool:
        with self.db.get_connection() as conn:
            exists = conn.execute("SELECT 1 FROM websec_scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if not exists:
                return False
            for table in ("websec_header_observations", "websec_findings", "websec_clickjacking", "websec_evidence"):
                conn.execute(f"DELETE FROM {table} WHERE scan_id = ?", (scan_id,))  # nosec B608 - table names come from a fixed tuple
            conn.execute("DELETE FROM websec_scans WHERE scan_id = ?", (scan_id,))
            conn.execute(
                "INSERT INTO websec_audit_logs (scan_id, action, actor, detail, created_at) VALUES (?,?,?,?,?)",
                (scan_id, "DELETE", "api_operator", "Scan and evidence deleted", _now()))
            conn.commit()
        return True

    # -- audit -------------------------------------------------------------------
    def audit(self, scan_id: str | None, action: str, actor: str, detail: str) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                "INSERT INTO websec_audit_logs (scan_id, action, actor, detail, created_at) VALUES (?,?,?,?,?)",
                (scan_id, action, actor, detail[:500], _now()))
            conn.commit()

    def list_audit(self, scan_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            if scan_id:
                rows = conn.execute("SELECT * FROM websec_audit_logs WHERE scan_id = ? ORDER BY id DESC LIMIT ?",
                                    (scan_id, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM websec_audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


websec_store = WebSecurityStore()
