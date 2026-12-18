"""Persistence for the Mobile Intelligence Center.

Reuses the platform's SQLite database and connection pool
(:mod:`core.database`) and adds its tables idempotently. Nothing existing is
migrated or replaced. Raw phone numbers are never stored by default; when
``PHONE_LOOKUP_STORE_RAW_NUMBER=true`` the value is encrypted with the
platform credential vault before it touches the database.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from core.database import db

logger = logging.getLogger("snmk.phone.store")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _maybe_encrypt(value: str | None) -> str | None:
    if not value:
        return value
    try:
        from core.credentials import encrypt_secret_value
        return encrypt_secret_value(value)
    except Exception:  # noqa: BLE001 - never fail a lookup because encryption is unavailable
        logger.warning("Phone data encryption unavailable; value not stored in clear by default.")
        return None


class PhoneStore:
    """CRUD for lookup jobs, results, provider health/usage, agents, consent."""

    def __init__(self, database=None):
        self.db = database or db
        self._ensure_schema()

    # -- schema --------------------------------------------------------------
    def _ensure_schema(self) -> None:
        statements = [
            """CREATE TABLE IF NOT EXISTS phone_lookup_jobs (
                job_id TEXT PRIMARY KEY, lookup_id TEXT NOT NULL, status TEXT NOT NULL,
                requested_by TEXT, created_at TEXT NOT NULL, started_at TEXT,
                completed_at TEXT, error TEXT)""",
            """CREATE TABLE IF NOT EXISTS phone_lookup_results (
                lookup_id TEXT PRIMARY KEY, masked_number TEXT NOT NULL,
                country_code TEXT, country_name TEXT, iso_country TEXT,
                region TEXT, number_type TEXT, carrier_original TEXT,
                carrier_current TEXT, timezone TEXT, portability_json TEXT,
                confidence_level TEXT, confidence_score REAL, risk_level TEXT,
                provider_summary TEXT, ai_summary TEXT, ai_provider TEXT,
                ai_model TEXT, ai_status TEXT, geolocation_json TEXT,
                authorization_ref TEXT, verification_json TEXT,
                raw_number_encrypted TEXT, created_at TEXT NOT NULL,
                expires_at TEXT)""",
            """CREATE TABLE IF NOT EXISTS phone_provider_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT, lookup_id TEXT NOT NULL,
                provider TEXT NOT NULL, status TEXT NOT NULL, latency_ms REAL,
                http_status INTEGER, fields_json TEXT, error_category TEXT,
                error_message TEXT, cost_estimate REAL, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS phone_provider_health (
                provider TEXT PRIMARY KEY, status TEXT NOT NULL, last_success TEXT,
                last_failure TEXT, error_category TEXT, consecutive_failures INTEGER DEFAULT 0,
                updated_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS phone_api_usage (
                provider TEXT NOT NULL, day TEXT NOT NULL, calls INTEGER DEFAULT 0,
                estimated_cost REAL DEFAULT 0, updated_at TEXT NOT NULL,
                PRIMARY KEY (provider, day))""",
            """CREATE TABLE IF NOT EXISTS phone_agent_tasks (
                task_id TEXT PRIMARY KEY, lookup_id TEXT, agent_id TEXT NOT NULL,
                agent_name TEXT NOT NULL, status TEXT NOT NULL, input_json TEXT,
                output_json TEXT, confidence TEXT, started_at TEXT,
                finished_at TEXT, duration_ms REAL, error TEXT)""",
            """CREATE TABLE IF NOT EXISTS phone_agent_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,
                level TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS phone_risk_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT, lookup_id TEXT NOT NULL,
                level TEXT NOT NULL, indicators_json TEXT, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS phone_geographic_metadata (
                id INTEGER PRIMARY KEY AUTOINCREMENT, lookup_id TEXT NOT NULL,
                country TEXT, iso_country TEXT, region TEXT, timezone TEXT,
                source TEXT, confidence TEXT, accuracy_note TEXT, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS phone_authorization_records (
                ref TEXT PRIMARY KEY, operator TEXT, scope TEXT, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS phone_lookup_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, lookup_id TEXT, action TEXT NOT NULL,
                actor TEXT, detail TEXT, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS phone_reports (
                report_id TEXT PRIMARY KEY, lookup_id TEXT NOT NULL, format TEXT NOT NULL,
                created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS location_consent_records (
                consent_id TEXT PRIMARY KEY, subject TEXT NOT NULL, scope TEXT,
                granted_at TEXT NOT NULL, revoked_at TEXT)""",
            """CREATE TABLE IF NOT EXISTS location_sharing_sessions (
                session_id TEXT PRIMARY KEY, consent_id TEXT NOT NULL,
                latitude REAL, longitude REAL, accuracy REAL, shared_at TEXT NOT NULL,
                expires_at TEXT NOT NULL, active INTEGER DEFAULT 1)""",
            "CREATE INDEX IF NOT EXISTS idx_phone_provider_lookup ON phone_provider_results (lookup_id)",
            "CREATE INDEX IF NOT EXISTS idx_phone_results_created ON phone_lookup_results (created_at)",
            "CREATE INDEX IF NOT EXISTS idx_phone_audit_lookup ON phone_lookup_audit_logs (lookup_id)",
            "CREATE INDEX IF NOT EXISTS idx_phone_agent_lookup ON phone_agent_tasks (lookup_id)",
            "CREATE INDEX IF NOT EXISTS idx_location_sessions_consent ON location_sharing_sessions (consent_id)",
        ]
        with self.db.get_connection() as conn:
            for statement in statements:
                conn.execute(statement)
            conn.commit()

    # -- jobs ----------------------------------------------------------------
    def create_job(self, job_id: str, lookup_id: str, requested_by: str) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                "INSERT INTO phone_lookup_jobs (job_id, lookup_id, status, requested_by, created_at, started_at)"
                " VALUES (?, ?, 'RUNNING', ?, ?, ?)",
                (job_id, lookup_id, requested_by, _now(), _now()),
            )
            conn.commit()

    def finish_job(self, job_id: str, status: str, error: str | None = None) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                "UPDATE phone_lookup_jobs SET status = ?, completed_at = ?, error = ? WHERE job_id = ?",
                (status, _now(), error, job_id),
            )
            conn.commit()

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self.db.get_connection() as conn:
            row = conn.execute("SELECT * FROM phone_lookup_jobs WHERE job_id = ?", (job_id,)).fetchone()
        return dict(row) if row else None

    def cancel_job(self, job_id: str) -> bool:
        job = self.get_job(job_id)
        if not job or job["status"] != "RUNNING":
            return False
        self.finish_job(job_id, "CANCELLED", "Cancelled by operator")
        return True

    # -- results -------------------------------------------------------------
    def save_result(self, result: dict[str, Any], raw_number: str | None = None,
                    retention_days: int | None = None) -> None:
        retention = retention_days if retention_days is not None else _retention_days()
        expires = (datetime.now(timezone.utc) + timedelta(days=retention)).isoformat()
        store_raw = os.environ.get("PHONE_LOOKUP_STORE_RAW_NUMBER", "false").lower() in ("1", "true", "yes")
        encrypted_raw = _maybe_encrypt(raw_number) if (store_raw and raw_number) else None
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO phone_lookup_results (
                    lookup_id, masked_number, country_code, country_name, iso_country,
                    region, number_type, carrier_original, carrier_current, timezone,
                    portability_json, confidence_level, confidence_score, risk_level,
                    provider_summary, ai_summary, ai_provider, ai_model, ai_status,
                    geolocation_json, authorization_ref, verification_json,
                    raw_number_encrypted, created_at, expires_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    result["lookup_id"], result["masked_number"], result.get("country_code"),
                    result.get("country_name"), result.get("iso_country"), result.get("region"),
                    result.get("number_type"), result.get("carrier_original"),
                    result.get("carrier_current"), result.get("timezone"),
                    _json(result.get("portability") or {}), result.get("confidence_level"),
                    result.get("confidence_score"), result.get("risk_level"),
                    _json(result.get("provider_summary") or {}), result.get("ai_summary"),
                    result.get("ai_provider"), result.get("ai_model"), result.get("ai_status"),
                    _json(result.get("geolocation") or {}), result.get("authorization_ref"),
                    _json(result.get("verification") or {}), encrypted_raw, _now(), expires,
                ),
            )
            conn.commit()

    def get_result(self, lookup_id: str) -> dict[str, Any] | None:
        with self.db.get_connection() as conn:
            row = conn.execute("SELECT * FROM phone_lookup_results WHERE lookup_id = ?", (lookup_id,)).fetchone()
        if not row:
            return None
        data = dict(row)
        for key in ("portability_json", "provider_summary", "geolocation_json", "verification_json"):
            if data.get(key):
                try:
                    data[key] = json.loads(data[key])
                except ValueError:
                    # Do not expose malformed stored data or sensitive raw values.
                    data[key] = None
                    logger.warning("Stored structured phone result is invalid; field omitted.")
        return data

    def list_history(self, limit: int = 50, offset: int = 0, search: str | None = None) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        where, params = "", []
        if search:
            where = "WHERE masked_number LIKE ? OR country_name LIKE ? OR region LIKE ?"
            like = f"%{search}%"
            params = [like, like, like]
        with self.db.get_connection() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM phone_lookup_results {where}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT lookup_id, masked_number, country_name, region, number_type, carrier_current,"
                f" confidence_level, risk_level, ai_status, created_at FROM phone_lookup_results"
                f" {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [dict(r) for r in rows], total

    def delete_result(self, lookup_id: str) -> bool:
        with self.db.get_connection() as conn:
            existing = conn.execute("SELECT 1 FROM phone_lookup_results WHERE lookup_id = ?", (lookup_id,)).fetchone()
            if not existing:
                return False
            for table in ("phone_provider_results", "phone_risk_assessments",
                          "phone_geographic_metadata", "phone_agent_tasks"):
                conn.execute(f"DELETE FROM {table} WHERE lookup_id = ?", (lookup_id,))
            conn.execute("DELETE FROM phone_lookup_results WHERE lookup_id = ?", (lookup_id,))
            conn.execute(
                "INSERT INTO phone_lookup_audit_logs (lookup_id, action, actor, detail, created_at)"
                " VALUES (?, 'DELETE', 'operator', 'Lookup result deleted by operator', ?)",
                (lookup_id, _now()),
            )
            conn.commit()
        return True

    def purge_expired(self) -> int:
        """Deletes results and location sessions past their expiry."""
        now = _now()
        removed = 0
        with self.db.get_connection() as conn:
            expired = [r[0] for r in conn.execute(
                "SELECT lookup_id FROM phone_lookup_results WHERE expires_at IS NOT NULL AND expires_at < ?", (now,)
            ).fetchall()]
            for lookup_id in expired:
                for table in ("phone_provider_results", "phone_risk_assessments",
                              "phone_geographic_metadata", "phone_agent_tasks"):
                    conn.execute(f"DELETE FROM {table} WHERE lookup_id = ?", (lookup_id,))
                conn.execute("DELETE FROM phone_lookup_results WHERE lookup_id = ?", (lookup_id,))
                removed += 1
            cur = conn.execute(
                "UPDATE location_sharing_sessions SET active = 0 WHERE expires_at < ? AND active = 1", (now,)
            )
            removed += cur.rowcount or 0
            conn.commit()
        return removed

    # -- provider results / health / usage -----------------------------------
    def save_provider_results(self, lookup_id: str, results: list[dict[str, Any]]) -> None:
        with self.db.get_connection() as conn:
            for r in results:
                conn.execute(
                    """INSERT INTO phone_provider_results
                        (lookup_id, provider, status, latency_ms, http_status, fields_json,
                         error_category, error_message, cost_estimate, created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (lookup_id, r["provider"], r["status"], r.get("latency_ms"), r.get("http_status"),
                     _json(r.get("fields") or {}), r.get("error_category"), r.get("error_message"),
                     r.get("cost_estimate") or 0, _now()),
                )
            conn.commit()

    def update_provider_health(self, provider: str, status: str, error_category: str | None = None) -> None:
        success = status == "Connected"
        with self.db.get_connection() as conn:
            row = conn.execute("SELECT consecutive_failures FROM phone_provider_health WHERE provider = ?",
                               (provider,)).fetchone()
            failures = 0 if success else ((row[0] if row else 0) + 1)
            conn.execute(
                """INSERT INTO phone_provider_health (provider, status, last_success, last_failure,
                        error_category, consecutive_failures, updated_at)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(provider) DO UPDATE SET status=excluded.status,
                        last_success=COALESCE(excluded.last_success, phone_provider_health.last_success),
                        last_failure=COALESCE(excluded.last_failure, phone_provider_health.last_failure),
                        error_category=excluded.error_category,
                        consecutive_failures=excluded.consecutive_failures, updated_at=excluded.updated_at""",
                (provider, status, _now() if success else None, None if success else _now(),
                 error_category, failures, _now()),
            )
            conn.commit()

    def get_provider_health(self) -> dict[str, dict[str, Any]]:
        with self.db.get_connection() as conn:
            rows = conn.execute("SELECT * FROM phone_provider_health").fetchall()
        return {r["provider"]: dict(r) for r in rows}

    def record_usage(self, provider: str, cost: float) -> None:
        day = datetime.now(timezone.utc).date().isoformat()
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT INTO phone_api_usage (provider, day, calls, estimated_cost, updated_at)
                   VALUES (?,?,1,?,?)
                   ON CONFLICT(provider, day) DO UPDATE SET calls = calls + 1,
                        estimated_cost = estimated_cost + excluded.estimated_cost,
                        updated_at = excluded.updated_at""",
                (provider, day, float(cost or 0), _now()),
            )
            conn.commit()

    def get_usage(self) -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            rows = conn.execute("SELECT * FROM phone_api_usage ORDER BY day DESC, provider").fetchall()
        return [dict(r) for r in rows]

    # -- agents ---------------------------------------------------------------
    def save_agent_task(self, task: dict[str, Any]) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO phone_agent_tasks
                   (task_id, lookup_id, agent_id, agent_name, status, input_json, output_json,
                    confidence, started_at, finished_at, duration_ms, error)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (task["task_id"], task.get("lookup_id"), task["agent_id"], task["agent_name"],
                 task["status"], _json(task.get("input")), _json(task.get("output")),
                 task.get("confidence"), task.get("started_at"), task.get("finished_at"),
                 task.get("duration_ms"), task.get("error")),
            )
            conn.commit()

    def list_agent_tasks(self, lookup_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            if lookup_id:
                rows = conn.execute("SELECT * FROM phone_agent_tasks WHERE lookup_id = ? ORDER BY started_at DESC LIMIT ?",
                                    (lookup_id, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM phone_agent_tasks ORDER BY started_at DESC LIMIT ?",
                                    (limit,)).fetchall()
        return [dict(r) for r in rows]

    # -- risk / geography ------------------------------------------------------
    def save_risk(self, lookup_id: str, level: str, indicators: list[dict[str, Any]]) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                "INSERT INTO phone_risk_assessments (lookup_id, level, indicators_json, created_at) VALUES (?,?,?,?)",
                (lookup_id, level, _json(indicators), _now()),
            )
            conn.commit()

    def save_geographic(self, lookup_id: str, geo: dict[str, Any]) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT INTO phone_geographic_metadata
                   (lookup_id, country, iso_country, region, timezone, source, confidence, accuracy_note, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (lookup_id, geo.get("country"), geo.get("iso_country"), geo.get("region"),
                 geo.get("timezone"), geo.get("source"), geo.get("confidence"),
                 geo.get("accuracy_note"), _now()),
            )
            conn.commit()

    # -- authorization / audit -----------------------------------------------
    def ensure_authorization(self, ref: str, operator: str, scope: str) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO phone_authorization_records (ref, operator, scope, created_at) VALUES (?,?,?,?)",
                (ref, operator, scope, _now()),
            )
            conn.commit()

    def has_authorization(self, ref: str) -> bool:
        with self.db.get_connection() as conn:
            return conn.execute("SELECT 1 FROM phone_authorization_records WHERE ref = ?", (ref,)).fetchone() is not None

    def audit(self, lookup_id: str | None, action: str, actor: str, detail: str) -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                "INSERT INTO phone_lookup_audit_logs (lookup_id, action, actor, detail, created_at) VALUES (?,?,?,?,?)",
                (lookup_id, action, actor, detail, _now()),
            )
            conn.commit()

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            rows = conn.execute("SELECT * FROM phone_lookup_audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def save_report_record(self, report_id: str, lookup_id: str, fmt: str) -> None:
        with self.db.get_connection() as conn:
            conn.execute("INSERT OR REPLACE INTO phone_reports (report_id, lookup_id, format, created_at) VALUES (?,?,?,?)",
                         (report_id, lookup_id, fmt, _now()))
            conn.commit()

    # -- consent-based location sharing (separate from phone intelligence) ---
    def create_consent(self, consent_id: str, subject: str, scope: str) -> None:
        with self.db.get_connection() as conn:
            conn.execute("INSERT INTO location_consent_records (consent_id, subject, scope, granted_at) VALUES (?,?,?,?)",
                         (consent_id, subject, scope, _now()))
            conn.commit()

    def revoke_consent(self, consent_id: str) -> bool:
        with self.db.get_connection() as conn:
            cur = conn.execute("UPDATE location_consent_records SET revoked_at = ? WHERE consent_id = ? AND revoked_at IS NULL",
                               (_now(), consent_id))
            conn.execute("UPDATE location_sharing_sessions SET active = 0 WHERE consent_id = ?", (consent_id,))
            conn.commit()
        return (cur.rowcount or 0) > 0

    def consent_active(self, consent_id: str) -> bool:
        with self.db.get_connection() as conn:
            row = conn.execute("SELECT revoked_at, granted_at FROM location_consent_records WHERE consent_id = ?",
                               (consent_id,)).fetchone()
            if not row or row["revoked_at"]:
                return False
            granted = datetime.fromisoformat(row["granted_at"])
        ttl = int(os.environ.get("LOCATION_SESSION_TTL_MINUTES", "15"))
        return datetime.now(timezone.utc) - granted < timedelta(minutes=max(1, ttl))

    def create_session(self, session_id: str, consent_id: str, lat: float, lon: float,
                       accuracy: float | None, ttl_seconds: int | None = None) -> str:
        if ttl_seconds is None:
            ttl = int(os.environ.get("LOCATION_SESSION_TTL_MINUTES", "15"))
            ttl_seconds = max(1, ttl) * 60
        maximum = int(os.environ.get("LOCATION_MAX_EXPIRY_SECONDS", "3600"))
        ttl_seconds = max(60, min(int(ttl_seconds), maximum))
        expires = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat()
        with self.db.get_connection() as conn:
            conn.execute(
                "INSERT INTO location_sharing_sessions (session_id, consent_id, latitude, longitude, accuracy, shared_at, expires_at, active)"
                " VALUES (?,?,?,?,?,?,?,1)",
                (session_id, consent_id, lat, lon, accuracy, _now(), expires),
            )
            conn.commit()
        return expires

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self.db.get_connection() as conn:
            row = conn.execute("SELECT * FROM location_sharing_sessions WHERE session_id = ?", (session_id,)).fetchone()
            if not row:
                return None
            data = dict(row)
            if data["active"] and datetime.fromisoformat(data["expires_at"]) < datetime.now(timezone.utc):
                conn.execute("UPDATE location_sharing_sessions SET active = 0 WHERE session_id = ?", (session_id,))
                conn.commit()
                data["active"] = 0
        return data

    def revoke_session(self, session_id: str) -> bool:
        with self.db.get_connection() as conn:
            cur = conn.execute("UPDATE location_sharing_sessions SET active = 0 WHERE session_id = ? AND active = 1",
                               (session_id,))
            conn.commit()
        return (cur.rowcount or 0) > 0


def _retention_days() -> int:
    try:
        return max(1, int(os.environ.get("PHONE_DATA_RETENTION_DAYS", "30")))
    except ValueError:
        return 30


phone_store = PhoneStore()
