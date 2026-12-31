"""Additive, WAL-safe SQLite persistence for SNMK V7.4 Health Center.

All tables use the ``hc_`` prefix and ``CREATE TABLE IF NOT EXISTS`` so no
existing SNMK tables, scans, findings, credentials, or evidence are ever altered.
Tests can inject a disposable temp ``db_path`` to remain 100% isolated.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from core.health_center_v74.models import (
    DiagnosticResult,
    DiagnosticRunRecord,
    RepairExecutionRecord,
    redact_dict,
    redact_text,
    utc_now_iso,
)


def _default_db_path() -> str:
    from core.database import db
    return str(db.db_path)


class HealthCenterStore:
    """Thread-safe SQLite store for diagnostic runs, results, telemetry, repairs, and baselines."""

    def __init__(self, db_path: str | Path | None = None, max_runs_retention: int = 200):
        self._explicit_db_path = str(db_path) if db_path is not None else None
        self._max_runs = max(20, int(max_runs_retention))
        self._lock = threading.RLock()
        self._initialized_path: str | None = None

    @property
    def db_path(self) -> str:
        return self._explicit_db_path or _default_db_path()

    def _connect(self) -> sqlite3.Connection:
        path = self.db_path
        conn = sqlite3.connect(path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 10000")
            conn.execute("PRAGMA foreign_keys = ON")
        except sqlite3.Error:
            conn.close()
            raise
        return conn

    def ensure_tables(self) -> dict[str, Any]:
        """Create additive hc_* tables idempotently."""
        with self._lock:
            path = self.db_path
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS hc_runs (
                        run_id TEXT PRIMARY KEY,
                        workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                        mode TEXT NOT NULL,
                        status TEXT NOT NULL,
                        actor TEXT NOT NULL DEFAULT 'system',
                        started_at TEXT NOT NULL,
                        finished_at TEXT,
                        duration_ms REAL NOT NULL DEFAULT 0,
                        total_checks INTEGER NOT NULL DEFAULT 0,
                        completed_checks INTEGER NOT NULL DEFAULT 0,
                        passed INTEGER NOT NULL DEFAULT 0,
                        warnings INTEGER NOT NULL DEFAULT 0,
                        failed INTEGER NOT NULL DEFAULT 0,
                        blocked INTEGER NOT NULL DEFAULT 0,
                        skipped INTEGER NOT NULL DEFAULT 0,
                        cancelled INTEGER NOT NULL DEFAULT 0,
                        unavailable INTEGER NOT NULL DEFAULT 0,
                        pending INTEGER NOT NULL DEFAULT 0,
                        current_phase TEXT NOT NULL DEFAULT 'idle',
                        current_component TEXT NOT NULL DEFAULT '',
                        current_check TEXT NOT NULL DEFAULT '',
                        target_components_json TEXT NOT NULL DEFAULT '[]',
                        target_checks_json TEXT NOT NULL DEFAULT '[]',
                        application_version TEXT NOT NULL DEFAULT '',
                        git_commit TEXT NOT NULL DEFAULT '',
                        git_branch TEXT NOT NULL DEFAULT '',
                        registry_version TEXT NOT NULL DEFAULT '',
                        frontend_build_id TEXT NOT NULL DEFAULT '',
                        db_schema_version TEXT NOT NULL DEFAULT '',
                        dependency_manifest_hash TEXT NOT NULL DEFAULT '',
                        startup_condition TEXT NOT NULL DEFAULT '',
                        is_startup INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE INDEX IF NOT EXISTS idx_hc_runs_ws_started
                        ON hc_runs(workspace_id, started_at DESC);

                    CREATE TABLE IF NOT EXISTS hc_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        run_id TEXT NOT NULL,
                        workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                        check_id TEXT NOT NULL,
                        component_id TEXT NOT NULL,
                        check_name TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        summary TEXT NOT NULL DEFAULT '',
                        expected_result TEXT NOT NULL DEFAULT '',
                        observed_result TEXT NOT NULL DEFAULT '',
                        sanitized_details_json TEXT NOT NULL DEFAULT '{}',
                        started_at TEXT NOT NULL,
                        finished_at TEXT NOT NULL,
                        duration_ms REAL NOT NULL DEFAULT 0,
                        evidence_reference TEXT NOT NULL DEFAULT '',
                        error_category TEXT NOT NULL DEFAULT '',
                        remediation TEXT NOT NULL DEFAULT '',
                        repair_available INTEGER NOT NULL DEFAULT 0,
                        repair_id TEXT,
                        retry_available INTEGER NOT NULL DEFAULT 1,
                        source TEXT NOT NULL DEFAULT 'live',
                        application_version TEXT NOT NULL DEFAULT '',
                        verification_status TEXT NOT NULL DEFAULT 'verified',
                        blocked_by_json TEXT NOT NULL DEFAULT '[]',
                        optional_config INTEGER NOT NULL DEFAULT 0,
                        affected_modules_json TEXT NOT NULL DEFAULT '[]',
                        UNIQUE(run_id, check_id),
                        FOREIGN KEY(run_id) REFERENCES hc_runs(run_id) ON DELETE CASCADE
                    );
                    CREATE INDEX IF NOT EXISTS idx_hc_results_run
                        ON hc_results(run_id, component_id);
                    CREATE INDEX IF NOT EXISTS idx_hc_results_check
                        ON hc_results(workspace_id, check_id, finished_at DESC);

                    CREATE TABLE IF NOT EXISTS hc_activity_log (
                        event_id TEXT PRIMARY KEY,
                        workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                        run_id TEXT NOT NULL DEFAULT '',
                        component_id TEXT NOT NULL DEFAULT '',
                        check_id TEXT NOT NULL DEFAULT '',
                        event_category TEXT NOT NULL,
                        actor TEXT NOT NULL DEFAULT 'system',
                        description TEXT NOT NULL,
                        timestamp_utc TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_hc_activity_ws_ts
                        ON hc_activity_log(workspace_id, timestamp_utc DESC);

                    CREATE TABLE IF NOT EXISTS hc_repairs (
                        repair_exec_id TEXT PRIMARY KEY,
                        workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                        repair_id TEXT NOT NULL,
                        check_id TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        status TEXT NOT NULL,
                        before_state_json TEXT NOT NULL DEFAULT '{}',
                        after_state_json TEXT NOT NULL DEFAULT '{}',
                        recheck_run_id TEXT NOT NULL DEFAULT '',
                        recheck_status TEXT NOT NULL DEFAULT '',
                        summary TEXT NOT NULL DEFAULT '',
                        started_at TEXT NOT NULL,
                        finished_at TEXT NOT NULL,
                        duration_ms REAL NOT NULL DEFAULT 0
                    );
                    CREATE INDEX IF NOT EXISTS idx_hc_repairs_ws_ts
                        ON hc_repairs(workspace_id, started_at DESC);

                    CREATE TABLE IF NOT EXISTS hc_baselines (
                        baseline_id TEXT PRIMARY KEY,
                        workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                        run_id TEXT NOT NULL,
                        label TEXT NOT NULL,
                        application_version TEXT NOT NULL DEFAULT '',
                        git_commit TEXT NOT NULL DEFAULT '',
                        registry_version TEXT NOT NULL DEFAULT '',
                        frontend_build_id TEXT NOT NULL DEFAULT '',
                        db_schema_version TEXT NOT NULL DEFAULT '',
                        dependency_manifest_hash TEXT NOT NULL DEFAULT '',
                        created_by TEXT NOT NULL DEFAULT 'system',
                        created_at TEXT NOT NULL,
                        is_active INTEGER NOT NULL DEFAULT 1
                    );
                    CREATE INDEX IF NOT EXISTS idx_hc_baselines_ws
                        ON hc_baselines(workspace_id, is_active, created_at DESC);

                    CREATE TABLE IF NOT EXISTS hc_latency_samples (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                        source TEXT NOT NULL,
                        label TEXT NOT NULL DEFAULT '',
                        latency_ms REAL NOT NULL,
                        status TEXT NOT NULL DEFAULT 'ok',
                        timestamp_utc TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_hc_latency_ws_ts
                        ON hc_latency_samples(workspace_id, timestamp_utc DESC);
                    """
                )
                conn.commit()
            self._initialized_path = path
            return {"db_path": path, "tables_ready": True}

    def _ready(self) -> None:
        if self._initialized_path != self.db_path:
            self.ensure_tables()

    def recover_interrupted_runs(self) -> int:
        """Mark any leftover running/paused runs from a prior process as cancelled."""
        self._ready()
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "SELECT run_id, workspace_id FROM hc_runs WHERE status IN ('running', 'paused')"
            )
            rows = cur.fetchall()
            for row in rows:
                conn.execute(
                    """
                    UPDATE hc_runs
                    SET status = 'cancelled', current_phase = 'interrupted',
                        finished_at = ?, pending = 0
                    WHERE run_id = ?
                    """,
                    (now, row["run_id"]),
                )
                self._insert_activity(
                    conn,
                    workspace_id=row["workspace_id"],
                    run_id=row["run_id"],
                    event_category="run_interrupted",
                    actor="system",
                    description="Run was interrupted by a server restart and marked cancelled (never passed).",
                    timestamp_utc=now,
                )
            conn.commit()
            return len(rows)

    def save_run(self, run: DiagnosticRunRecord) -> None:
        self._ready()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hc_runs (
                    run_id, workspace_id, mode, status, actor, started_at, finished_at,
                    duration_ms, total_checks, completed_checks, passed, warnings,
                    failed, blocked, skipped, cancelled, unavailable, pending,
                    current_phase, current_component, current_check,
                    target_components_json, target_checks_json,
                    application_version, git_commit, git_branch, registry_version,
                    frontend_build_id, db_schema_version, dependency_manifest_hash,
                    startup_condition, is_startup
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status=excluded.status,
                    finished_at=excluded.finished_at,
                    duration_ms=excluded.duration_ms,
                    total_checks=excluded.total_checks,
                    completed_checks=excluded.completed_checks,
                    passed=excluded.passed,
                    warnings=excluded.warnings,
                    failed=excluded.failed,
                    blocked=excluded.blocked,
                    skipped=excluded.skipped,
                    cancelled=excluded.cancelled,
                    unavailable=excluded.unavailable,
                    pending=excluded.pending,
                    current_phase=excluded.current_phase,
                    current_component=excluded.current_component,
                    current_check=excluded.current_check,
                    startup_condition=excluded.startup_condition
                """,
                (
                    run.run_id, run.workspace_id, run.mode, run.status, redact_text(run.actor, 120),
                    run.started_at, run.finished_at, round(run.duration_ms, 2),
                    run.total_checks, run.completed_checks, run.passed, run.warnings,
                    run.failed, run.blocked, run.skipped, run.cancelled, run.unavailable, run.pending,
                    redact_text(run.current_phase, 80), redact_text(run.current_component, 80),
                    redact_text(run.current_check, 120),
                    json.dumps(run.target_components), json.dumps(run.target_checks),
                    run.application_version, run.git_commit, run.git_branch, run.registry_version,
                    run.frontend_build_id, run.db_schema_version, run.dependency_manifest_hash,
                    run.startup_condition, 1 if run.is_startup else 0,
                ),
            )
            # Enforce bounded history retention (keep active baselines intact)
            conn.execute(
                """
                DELETE FROM hc_runs
                WHERE workspace_id = ?
                  AND run_id NOT IN (
                      SELECT run_id FROM hc_runs WHERE workspace_id = ?
                      ORDER BY started_at DESC LIMIT ?
                  )
                  AND run_id NOT IN (
                      SELECT run_id FROM hc_baselines WHERE workspace_id = ? AND is_active = 1
                  )
                """,
                (run.workspace_id, run.workspace_id, self._max_runs, run.workspace_id),
            )
            conn.commit()

    def save_result(self, result: DiagnosticResult, workspace_id: str = "ws_default") -> None:
        self._ready()
        safe_details = redact_dict(result.sanitized_details)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hc_results (
                    run_id, workspace_id, check_id, component_id, check_name,
                    status, severity, summary, expected_result, observed_result,
                    sanitized_details_json, started_at, finished_at, duration_ms,
                    evidence_reference, error_category, remediation, repair_available,
                    repair_id, retry_available, source, application_version,
                    verification_status, blocked_by_json, optional_config, affected_modules_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(run_id, check_id) DO UPDATE SET
                    status=excluded.status,
                    severity=excluded.severity,
                    summary=excluded.summary,
                    expected_result=excluded.expected_result,
                    observed_result=excluded.observed_result,
                    sanitized_details_json=excluded.sanitized_details_json,
                    finished_at=excluded.finished_at,
                    duration_ms=excluded.duration_ms,
                    evidence_reference=excluded.evidence_reference,
                    error_category=excluded.error_category,
                    remediation=excluded.remediation,
                    repair_available=excluded.repair_available,
                    repair_id=excluded.repair_id,
                    verification_status=excluded.verification_status,
                    blocked_by_json=excluded.blocked_by_json
                """,
                (
                    result.run_id, workspace_id, result.check_id, result.component_id,
                    redact_text(result.check_name, 160),
                    result.status.value, result.severity.value,
                    redact_text(result.summary, 600),
                    redact_text(result.expected_result, 400),
                    redact_text(result.observed_result, 600),
                    json.dumps(safe_details),
                    result.started_at, result.finished_at, round(result.duration_ms, 2),
                    redact_text(result.evidence_reference, 240),
                    redact_text(result.error_category, 80),
                    redact_text(result.remediation, 800),
                    1 if result.repair_available else 0,
                    result.repair_id,
                    1 if result.retry_available else 0,
                    redact_text(result.source, 40),
                    result.application_version,
                    redact_text(result.verification_status, 40),
                    json.dumps(result.blocked_by),
                    1 if result.optional_config else 0,
                    json.dumps(result.affected_modules),
                ),
            )
            conn.commit()

    def _insert_activity(
        self,
        conn: sqlite3.Connection,
        *,
        workspace_id: str,
        event_category: str,
        actor: str,
        description: str,
        run_id: str = "",
        component_id: str = "",
        check_id: str = "",
        timestamp_utc: str | None = None,
    ) -> dict[str, Any]:
        ev_id = f"ev-{uuid.uuid4().hex[:12]}"
        ts = timestamp_utc or utc_now_iso()
        clean_desc = redact_text(description, 600)
        clean_actor = redact_text(actor, 120)
        conn.execute(
            """
            INSERT INTO hc_activity_log (
                event_id, workspace_id, run_id, component_id, check_id,
                event_category, actor, description, timestamp_utc
            ) VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (ev_id, workspace_id, run_id, component_id, check_id, event_category, clean_actor, clean_desc, ts),
        )
        return {
            "event_id": ev_id,
            "workspace_id": workspace_id,
            "run_id": run_id,
            "component_id": component_id,
            "check_id": check_id,
            "event_category": event_category,
            "actor": clean_actor,
            "description": clean_desc,
            "timestamp_utc": ts,
        }

    def log_activity(
        self,
        *,
        workspace_id: str = "ws_default",
        event_category: str,
        actor: str = "system",
        description: str,
        run_id: str = "",
        component_id: str = "",
        check_id: str = "",
    ) -> dict[str, Any]:
        self._ready()
        with self._lock, self._connect() as conn:
            ev = self._insert_activity(
                conn,
                workspace_id=workspace_id,
                event_category=event_category,
                actor=actor,
                description=description,
                run_id=run_id,
                component_id=component_id,
                check_id=check_id,
            )
            # Cap activity log at 2000 rows per workspace
            conn.execute(
                """
                DELETE FROM hc_activity_log
                WHERE workspace_id = ?
                  AND event_id NOT IN (
                      SELECT event_id FROM hc_activity_log
                      WHERE workspace_id = ?
                      ORDER BY timestamp_utc DESC LIMIT 2000
                  )
                """,
                (workspace_id, workspace_id),
            )
            conn.commit()
            return ev

    def record_latency_sample(
        self,
        *,
        workspace_id: str = "ws_default",
        source: str,
        latency_ms: float,
        label: str = "",
        status: str = "ok",
    ) -> dict[str, Any]:
        self._ready()
        ts = utc_now_iso()
        val = round(max(0.0, float(latency_ms)), 2)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hc_latency_samples (workspace_id, source, label, latency_ms, status, timestamp_utc)
                VALUES (?,?,?,?,?,?)
                """,
                (workspace_id, redact_text(source, 40), redact_text(label, 80), val, redact_text(status, 24), ts),
            )
            conn.execute(
                """
                DELETE FROM hc_latency_samples
                WHERE workspace_id = ?
                  AND id NOT IN (
                      SELECT id FROM hc_latency_samples
                      WHERE workspace_id = ?
                      ORDER BY id DESC LIMIT 180
                  )
                """,
                (workspace_id, workspace_id),
            )
            conn.commit()
        return {"source": source, "label": label, "latency_ms": val, "status": status, "timestamp_utc": ts}

    def get_latency_samples(self, workspace_id: str = "ws_default", limit: int = 60) -> list[dict[str, Any]]:
        self._ready()
        limit = max(1, min(180, int(limit)))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT source, label, latency_ms, status, timestamp_utc
                FROM hc_latency_samples
                WHERE workspace_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (workspace_id, limit),
            ).fetchall()
        items = [dict(r) for r in reversed(rows)]
        return items

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["target_components"] = json.loads(d.pop("target_components_json", "[]") or "[]")
        d["target_checks"] = json.loads(d.pop("target_checks_json", "[]") or "[]")
        d["is_startup"] = bool(d.get("is_startup"))
        return d

    @staticmethod
    def _row_to_result(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d.pop("id", None)
        d.pop("workspace_id", None)
        d["sanitized_details"] = json.loads(d.pop("sanitized_details_json", "{}") or "{}")
        d["blocked_by"] = json.loads(d.pop("blocked_by_json", "[]") or "[]")
        d["affected_modules"] = json.loads(d.pop("affected_modules_json", "[]") or "[]")
        d["repair_available"] = bool(d.get("repair_available"))
        d["retry_available"] = bool(d.get("retry_available"))
        d["optional_config"] = bool(d.get("optional_config"))
        return d

    def get_run(self, run_id: str, workspace_id: str | None = None) -> dict[str, Any] | None:
        self._ready()
        with self._connect() as conn:
            if workspace_id:
                row = conn.execute(
                    "SELECT * FROM hc_runs WHERE run_id = ? AND workspace_id = ?",
                    (run_id, workspace_id),
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM hc_runs WHERE run_id = ?", (run_id,)).fetchone()
            return self._row_to_run(row) if row else None

    def get_run_results(self, run_id: str, workspace_id: str | None = None) -> list[dict[str, Any]]:
        self._ready()
        with self._connect() as conn:
            if workspace_id:
                rows = conn.execute(
                    "SELECT * FROM hc_results WHERE run_id = ? AND workspace_id = ? ORDER BY component_id, check_id",
                    (run_id, workspace_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM hc_results WHERE run_id = ? ORDER BY component_id, check_id",
                    (run_id,),
                ).fetchall()
            return [self._row_to_result(r) for r in rows]

    def list_runs(self, workspace_id: str = "ws_default", limit: int = 30, mode: str | None = None) -> list[dict[str, Any]]:
        self._ready()
        limit = max(1, min(200, int(limit)))
        with self._connect() as conn:
            if mode:
                rows = conn.execute(
                    "SELECT * FROM hc_runs WHERE workspace_id = ? AND mode = ? ORDER BY started_at DESC LIMIT ?",
                    (workspace_id, mode, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM hc_runs WHERE workspace_id = ? ORDER BY started_at DESC LIMIT ?",
                    (workspace_id, limit),
                ).fetchall()
            return [self._row_to_run(r) for r in rows]

    def get_latest_run(self, workspace_id: str = "ws_default", *, exclude_startup: bool = False, complete_only: bool = False) -> dict[str, Any] | None:
        self._ready()
        clauses = ["workspace_id = ?"]
        params: list[Any] = [workspace_id]
        if exclude_startup:
            clauses.append("is_startup = 0")
        if complete_only:
            clauses.append("mode = 'complete' AND status IN ('completed', 'completed_with_warnings')")
        sql = f"SELECT * FROM hc_runs WHERE {' AND '.join(clauses)} ORDER BY started_at DESC LIMIT 1"
        with self._connect() as conn:
            row = conn.execute(sql, tuple(params)).fetchone()
            return self._row_to_run(row) if row else None

    def get_latest_startup_run(self, workspace_id: str = "ws_default") -> dict[str, Any] | None:
        self._ready()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM hc_runs WHERE workspace_id = ? AND is_startup = 1 ORDER BY started_at DESC LIMIT 1",
                (workspace_id,),
            ).fetchone()
            return self._row_to_run(row) if row else None

    def get_latest_results_by_check(self, workspace_id: str = "ws_default") -> dict[str, dict[str, Any]]:
        """Most recent result per check_id in this workspace across runs."""
        self._ready()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT r.* FROM hc_results r
                INNER JOIN (
                    SELECT check_id, MAX(id) AS max_id
                    FROM hc_results
                    WHERE workspace_id = ?
                    GROUP BY check_id
                ) m ON r.id = m.max_id
                """,
                (workspace_id,),
            ).fetchall()
            return {r["check_id"]: self._row_to_result(r) for r in rows}

    def list_activity(
        self,
        workspace_id: str = "ws_default",
        limit: int = 80,
        category: str | None = None,
        run_id: str | None = None,
    ) -> list[dict[str, Any]]:
        self._ready()
        limit = max(1, min(500, int(limit)))
        clauses = ["workspace_id = ?"]
        params: list[Any] = [workspace_id]
        if category:
            clauses.append("event_category = ?")
            params.append(category)
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)
        params.append(limit)
        sql = f"SELECT * FROM hc_activity_log WHERE {' AND '.join(clauses)} ORDER BY timestamp_utc DESC LIMIT ?"
        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    def save_repair(self, rec: RepairExecutionRecord) -> None:
        self._ready()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hc_repairs (
                    repair_exec_id, workspace_id, repair_id, check_id, actor, status,
                    before_state_json, after_state_json, recheck_run_id, recheck_status,
                    summary, started_at, finished_at, duration_ms
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    rec.repair_exec_id, rec.workspace_id, rec.repair_id, rec.check_id,
                    redact_text(rec.actor, 120), rec.status,
                    json.dumps(redact_dict(rec.before_state)),
                    json.dumps(redact_dict(rec.after_state)),
                    rec.recheck_run_id, rec.recheck_status,
                    redact_text(rec.summary, 600),
                    rec.started_at, rec.finished_at, round(rec.duration_ms, 2),
                ),
            )
            conn.commit()

    def list_repairs(self, workspace_id: str = "ws_default", limit: int = 50) -> list[dict[str, Any]]:
        self._ready()
        limit = max(1, min(200, int(limit)))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM hc_repairs WHERE workspace_id = ? ORDER BY started_at DESC LIMIT ?",
                (workspace_id, limit),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["before_state"] = json.loads(d.pop("before_state_json", "{}") or "{}")
                d["after_state"] = json.loads(d.pop("after_state_json", "{}") or "{}")
                out.append(d)
            return out

    def set_baseline(
        self,
        *,
        workspace_id: str = "ws_default",
        run: dict[str, Any],
        label: str,
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Promote a completed non-failed run as the active trusted baseline."""
        self._ready()
        baseline_id = f"base-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE hc_baselines SET is_active = 0 WHERE workspace_id = ? AND is_active = 1",
                (workspace_id,),
            )
            conn.execute(
                """
                INSERT INTO hc_baselines (
                    baseline_id, workspace_id, run_id, label,
                    application_version, git_commit, registry_version,
                    frontend_build_id, db_schema_version, dependency_manifest_hash,
                    created_by, created_at, is_active
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)
                """,
                (
                    baseline_id, workspace_id, run["run_id"], redact_text(label, 120),
                    run.get("application_version", ""), run.get("git_commit", ""),
                    run.get("registry_version", ""), run.get("frontend_build_id", ""),
                    run.get("db_schema_version", ""), run.get("dependency_manifest_hash", ""),
                    redact_text(actor, 120), now,
                ),
            )
            self._insert_activity(
                conn,
                workspace_id=workspace_id,
                run_id=run["run_id"],
                event_category="baseline_updated",
                actor=actor,
                description=f"Trusted baseline '{label}' set from run {run['run_id']}.",
                timestamp_utc=now,
            )
            conn.commit()
        return self.get_active_baseline(workspace_id) or {"baseline_id": baseline_id}

    def get_active_baseline(self, workspace_id: str = "ws_default") -> dict[str, Any] | None:
        self._ready()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM hc_baselines WHERE workspace_id = ? AND is_active = 1 ORDER BY created_at DESC LIMIT 1",
                (workspace_id,),
            ).fetchone()
            return dict(row) if row else None
