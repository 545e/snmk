"""



SWA AI Database Store



Thread-safe SQLite storage for scans, vulnerability findings, logs, and system settings.



"""







import logging
import contextlib
import datetime
import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any

from core.models import (
    LogEvent,
    ReconResult,
    ScanConfig,
    ScanJob,
    ScanProfile,
    ScanStatus,
    Severity,
    VulnerabilityFinding,
)
from core.error_sanitizer import safe_error

_default_db = os.path.join(os.path.dirname(os.path.dirname(__file__)), "snmk_data.db")
_legacy_db = os.path.join(os.path.dirname(os.path.dirname(__file__)), "swa_data.db")
if not os.path.exists(_default_db) and os.path.exists(_legacy_db):
    _default_db = _legacy_db
DB_PATH = os.getenv("SNMK_DB_PATH", os.getenv("SWA_DB_PATH", _default_db))







class Database:

    # Minimum interval (seconds) between two counter refreshes of the
    # same scan when the refresh is not forced.
    # The counters are refreshed at most this often per scan when the
    # refresh is not forced.  The orchestrator forces a refresh when the
    # scan finishes, so the published counters are always exact.
    _SCAN_COUNTS_COALESCE_SEC = 0.25
    _scan_counts_refresh: dict[str, float] = {}




    # ``PRAGMA journal_mode = WAL`` is a persistent, database-level setting.

    # It is verified once per process instead of being re-applied on every

    # connection (see ``get_connection``).

    _wal_configured: bool = False



    def __init__(self, db_path: str = DB_PATH):
        # Thread-local storage for the reused SQLite connection.
        self._local = threading.local()
        self.db_path = db_path
        self.init_db()
        self._ensure_http_transactions_schema()
        self._ensure_evidence_schema()
        self._ensure_forensic_schema()
        self._ensure_projects_vapt_schema()

    # -- VAPT project fields ------------------------------------------------
    #
    # Additive columns for the VAPT project workspace (client, assessment
    # type, phase, dates, progress, team). Existing rows keep their data and
    # receive the column defaults; nothing is renamed or dropped.

    PROJECT_VAPT_COLUMNS = (
        ("client_name", "TEXT"),
        ("assessment_type", "TEXT DEFAULT 'VAPT'"),
        ("status", "TEXT DEFAULT 'IN_PROGRESS'"),
        ("phase", "TEXT"),
        ("start_date", "TEXT"),
        ("end_date", "TEXT"),
        ("progress", "INTEGER DEFAULT 0"),
        ("team", "TEXT"),
        ("risk_summary", "TEXT"),
        ("updated_at", "TEXT"),
        ("deleted_at", "TEXT"),
    )

    def _ensure_projects_vapt_schema(self):
        with self.get_connection() as conn:
            existing = {row[1] for row in conn.execute("PRAGMA table_info(projects)").fetchall()}
            for column, ddl in self.PROJECT_VAPT_COLUMNS:
                if column not in existing:
                    conn.execute(f"ALTER TABLE projects ADD COLUMN {column} {ddl}")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_projects_status ON projects (status)")
            conn.commit()

    # -- HTTP transaction observations --------------------------------------
    #
    # One row per observed request/response (or transport failure). The status
    # code is nullable by design: a request without an HTTP response must be
    # stored as NULL plus an error type, never as 0 or a fabricated 200.

    HTTP_TRANSACTION_COLUMNS = (
        "id", "scan_id", "assessment_id", "finding_id", "evidence_id", "asset",
        "endpoint_id", "request_url", "endpoint_path", "request_method",
        "http_status_code", "reason_phrase", "http_version", "response_time_ms",
        "content_type", "response_size", "redirect_chain", "final_response_url",
        "request_timestamp", "response_timestamp", "scanner_name",
        "scanner_version", "auth_context_ref", "request_headers",
        "response_headers", "error_type", "error_message", "created_at",
    )

    def _ensure_http_transactions_schema(self):
        """Additive schema for historical HTTP observations (non-destructive)."""
        with self.get_connection() as conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS http_transactions (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                assessment_id TEXT,
                finding_id TEXT,
                evidence_id TEXT,
                asset TEXT,
                endpoint_id TEXT,
                request_url TEXT NOT NULL,
                endpoint_path TEXT NOT NULL,
                request_method TEXT NOT NULL,
                http_status_code INTEGER,
                reason_phrase TEXT,
                http_version TEXT,
                response_time_ms REAL,
                content_type TEXT,
                response_size INTEGER,
                redirect_chain TEXT,
                final_response_url TEXT,
                request_timestamp TEXT NOT NULL,
                response_timestamp TEXT,
                scanner_name TEXT,
                scanner_version TEXT,
                auth_context_ref TEXT,
                request_headers TEXT,
                response_headers TEXT,
                error_type TEXT,
                error_message TEXT,
                created_at TEXT NOT NULL
            )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_http_txn_scan ON http_transactions (scan_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_http_txn_endpoint ON http_transactions (endpoint_path)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_http_txn_status ON http_transactions (http_status_code)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_http_txn_created ON http_transactions (created_at)")
            conn.commit()

    # -- Evidence records ---------------------------------------------------
    #
    # Evidence is redacted before storage and carries the SHA-256 of the
    # stored content for integrity verification.

    EVIDENCE_COLUMNS = (
        "id", "finding_id", "scan_id", "asset", "endpoint", "http_method",
        "http_status_code", "response_time_ms", "evidence_type", "source",
        "source_version", "collected_at", "content", "content_sha256",
        "collection_status", "integrity_verified",
    )

    def _ensure_evidence_schema(self):
        with self.get_connection() as conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL,
                scan_id TEXT,
                asset TEXT,
                endpoint TEXT,
                http_method TEXT,
                http_status_code INTEGER,
                response_time_ms REAL,
                evidence_type TEXT NOT NULL,
                source TEXT,
                source_version TEXT,
                collected_at TEXT NOT NULL,
                content TEXT,
                content_sha256 TEXT NOT NULL,
                collection_status TEXT,
                integrity_verified INTEGER
            )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence (finding_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_scan ON evidence (scan_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_endpoint ON evidence (endpoint)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_type ON evidence (evidence_type)")
            conn.commit()

    def save_evidence(self, record: dict[str, Any]) -> bool:
        """Persists one evidence record (idempotent on its id)."""
        payload = dict(record)
        if "integrity_verified" in payload and payload["integrity_verified"] is not None:
            payload["integrity_verified"] = 1 if payload["integrity_verified"] else 0
        columns = self.EVIDENCE_COLUMNS
        placeholders = ", ".join("?" for _ in columns)
        with self.get_connection() as conn:
            conn.execute(
                f"INSERT OR REPLACE INTO evidence ({', '.join(columns)}) VALUES ({placeholders})",
                tuple(payload.get(column) for column in columns),
            )
            conn.commit()
        return True

    def list_evidence(
        self,
        finding_id: str | None = None,
        scan_id: str | None = None,
        endpoint: str | None = None,
        http_status_code: int | None = None,
        evidence_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if finding_id:
            clauses.append("finding_id = ?")
            params.append(finding_id)
        if scan_id:
            clauses.append("scan_id = ?")
            params.append(scan_id)
        if endpoint:
            clauses.append("endpoint = ?")
            params.append(endpoint)
        if http_status_code is not None:
            clauses.append("http_status_code = ?")
            params.append(int(http_status_code))
        if evidence_type:
            clauses.append("upper(evidence_type) = ?")
            params.append(evidence_type.upper())
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence" + where + " ORDER BY collected_at DESC, id LIMIT ? OFFSET ?",  # nosec B608 - where is built only from fixed clauses; values are parameterized
                params,
            ).fetchall()
            return [dict(row) for row in rows]

    def get_evidence(self, evidence_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
            return dict(row) if row else None

    # -- Forensic cases & recovered evidence --------------------------------
    #
    # Autopsy performs the ingest; these tables hold its imported results,
    # the recomputed hashes and the evidence audit trail.  Evidence files
    # themselves live on disk, never as database blobs.

    FORENSIC_CASE_COLUMNS = (
        "id", "case_name", "examiner", "assessment_id", "description",
        "source_reference", "source_sha256", "status", "ingest_status",
        "created_at", "updated_at",
    )
    RECOVERED_FILE_COLUMNS = (
        "id", "case_id", "filename", "original_path", "recovery_type",
        "file_format", "file_size", "sha256", "provided_sha256", "hash_match",
        "exif_status", "gps_status", "metadata_summary", "stored_path",
        "source_reference", "recovery_status", "imported_at",
    )

    def _ensure_forensic_schema(self):
        with self.get_connection() as conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS forensic_cases (
                id TEXT PRIMARY KEY,
                case_name TEXT NOT NULL,
                examiner TEXT,
                assessment_id TEXT,
                description TEXT,
                source_reference TEXT,
                source_sha256 TEXT,
                status TEXT DEFAULT 'OPEN',
                ingest_status TEXT DEFAULT 'NOT_STARTED',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """)
            conn.execute("""
            CREATE TABLE IF NOT EXISTS forensic_recovered_files (
                id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                original_path TEXT,
                recovery_type TEXT,
                file_format TEXT,
                file_size INTEGER,
                sha256 TEXT NOT NULL,
                provided_sha256 TEXT,
                hash_match INTEGER,
                exif_status TEXT,
                gps_status TEXT,
                metadata_summary TEXT,
                stored_path TEXT,
                source_reference TEXT,
                recovery_status TEXT,
                imported_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES forensic_cases (id)
            )
            """)
            conn.execute("""
            CREATE TABLE IF NOT EXISTS forensic_audit_logs (
                id TEXT PRIMARY KEY,
                case_id TEXT,
                action TEXT NOT NULL,
                actor TEXT,
                details TEXT,
                created_at TEXT NOT NULL
            )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_forensic_files_case ON forensic_recovered_files (case_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_forensic_files_hash ON forensic_recovered_files (sha256)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_forensic_audit_case ON forensic_audit_logs (case_id)")
            conn.commit()

    def save_forensic_case(self, case: dict[str, Any]) -> bool:
        columns = self.FORENSIC_CASE_COLUMNS
        placeholders = ", ".join("?" for _ in columns)
        with self.get_connection() as conn:
            conn.execute(
                f"INSERT OR REPLACE INTO forensic_cases ({', '.join(columns)}) VALUES ({placeholders})",
                tuple(case.get(column) for column in columns),
            )
            conn.commit()
        return True

    def get_forensic_case(self, case_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM forensic_cases WHERE id = ?", (case_id,)).fetchone()
            return dict(row) if row else None

    def list_forensic_cases(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM forensic_cases ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
            return [dict(row) for row in rows]

    def update_forensic_case(self, case_id: str, updates: dict[str, Any]) -> bool:
        allowed = {"status", "ingest_status", "updated_at", "examiner", "description"}
        fields = {key: value for key, value in (updates or {}).items() if key in allowed}
        if not fields:
            return False
        assignments = ", ".join(f"{key} = ?" for key in fields)
        with self.get_connection() as conn:
            conn.execute(
                f"UPDATE forensic_cases SET {assignments} WHERE id = ?",  # nosec B608 - column names come from an allowlist; values are parameterized
                tuple(fields.values()) + (case_id,),
            )
            conn.commit()
        return True

    def save_recovered_file(self, record: dict[str, Any]) -> bool:
        columns = self.RECOVERED_FILE_COLUMNS
        placeholders = ", ".join("?" for _ in columns)
        with self.get_connection() as conn:
            conn.execute(
                f"INSERT OR REPLACE INTO forensic_recovered_files ({', '.join(columns)}) VALUES ({placeholders})",
                tuple(record.get(column) for column in columns),
            )
            conn.commit()
        return True

    def get_recovered_file(self, file_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM forensic_recovered_files WHERE id = ?", (file_id,)).fetchone()
            return dict(row) if row else None

    def list_recovered_files(
        self,
        case_id: str | None = None,
        gps_status: str | None = None,
        exif_status: str | None = None,
        recovery_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if case_id:
            clauses.append("case_id = ?")
            params.append(case_id)
        if gps_status:
            clauses.append("gps_status = ?")
            params.append(gps_status)
        if exif_status:
            clauses.append("exif_status = ?")
            params.append(exif_status)
        if recovery_type:
            clauses.append("recovery_type = ?")
            params.append(recovery_type)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM forensic_recovered_files" + where + " ORDER BY imported_at DESC, id LIMIT ? OFFSET ?",  # nosec B608 - where is built only from fixed clauses; values are parameterized
                params,
            ).fetchall()
            return [dict(row) for row in rows]

    def add_forensic_audit(self, entry: dict[str, Any]) -> bool:
        with self.get_connection() as conn:
            conn.execute(
                "INSERT INTO forensic_audit_logs (id, case_id, action, actor, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (entry.get("id"), entry.get("case_id"), entry.get("action"), entry.get("actor"),
                 entry.get("details"), entry.get("created_at")),
            )
            conn.commit()
        return True

    def list_forensic_audit(self, case_id: str, limit: int = 200) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM forensic_audit_logs WHERE case_id = ? ORDER BY created_at DESC LIMIT ?",
                (case_id, max(1, min(int(limit), 1000))),
            ).fetchall()
            return [dict(row) for row in rows]

    def save_http_transaction(self, transaction: dict[str, Any]) -> bool:
        """Persists one HTTP observation (idempotent on its id)."""
        payload = dict(transaction)
        for key in ("redirect_chain", "request_headers", "response_headers"):
            if key in payload and not isinstance(payload[key], str):
                default = [] if key == "redirect_chain" else {}
                payload[key] = json.dumps(payload[key] if payload[key] is not None else default)
        columns = self.HTTP_TRANSACTION_COLUMNS
        placeholders = ", ".join("?" for _ in columns)
        with self.get_connection() as conn:
            conn.execute(
                f"INSERT OR REPLACE INTO http_transactions ({', '.join(columns)}) VALUES ({placeholders})",
                tuple(payload.get(column) for column in columns),
            )
            conn.commit()
        return True

    @staticmethod
    def _decode_http_transaction(row: dict[str, Any]) -> dict[str, Any]:
        for key in ("redirect_chain", "request_headers", "response_headers"):
            if row.get(key):
                try:
                    row[key] = json.loads(row[key])
                except (TypeError, ValueError):
                    logging.getLogger(__name__).debug("Invalid JSON stored for http_transactions.%s", key)
        return row

    def list_http_transactions(
        self,
        scan_id: str | None = None,
        endpoint: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Returns observations newest-first. Every filter is parameterized."""
        clauses: list[str] = []
        params: list[Any] = []
        if scan_id:
            clauses.append("scan_id = ?")
            params.append(scan_id)
        if endpoint:
            clauses.append("endpoint_path = ?")
            params.append(endpoint)
        if method:
            clauses.append("upper(request_method) = ?")
            params.append(method.upper())
        if status_code is not None:
            clauses.append("http_status_code = ?")
            params.append(int(status_code))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM http_transactions" + where + " ORDER BY created_at DESC, id LIMIT ? OFFSET ?",  # nosec B608 - where is built only from fixed clauses; values are parameterized
                params,
            ).fetchall()
            return [self._decode_http_transaction(dict(row)) for row in rows]

    def get_http_transaction(self, transaction_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM http_transactions WHERE id = ?", (transaction_id,)
            ).fetchone()
            return self._decode_http_transaction(dict(row)) if row else None







    @contextlib.contextmanager
    def get_connection(self):
        """Yield a SQLite connection for this thread.

        The connection is *reused* across calls.  Opening and closing a
        connection cost ~68 % of the write path when it was measured per
        call: every db.* helper opened its own connection, so a request
        that called db five times opened five connections, and each of
        them re-issued the persistent ``PRAGMA journal_mode = WAL``
        (which also takes a database lock).

        The connection is thread-local, so concurrent threads never share
        one.  The ``with conn:`` block still commits (or rolls back) at
        the end of the call, so the transactional semantics are unchanged.
        """
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            # NOTE: ``PRAGMA journal_mode = WAL`` is a *persistent,
            # database level* setting.  Re-issuing it on every connection
            # is redundant work that also takes a database lock; it is
            # applied once per connection instead.
            try:
                mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                if str(mode).lower() != "wal":
                    conn.execute("PRAGMA journal_mode = WAL;")
                Database._wal_configured = True
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            self._local.conn = conn
        try:
            with conn:
                yield conn
        except sqlite3.Error:
            # The cached connection may have been invalidated (the database
            # file was replaced, or the connection was closed elsewhere).
            # Drop it so the next call opens a fresh one.
            try:
                conn.close()
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            self._local.conn = None
            raise








    def check_health(self, deep: bool = False) -> dict[str, Any]:
        """Validates database connectivity and returns table integrity metrics.

        ``deep=True`` runs a full ``PRAGMA quick_check`` integrity scan.  The
        default is a cheap liveness probe because the health endpoints are
        polled continuously by orchestrators and the UI.
        """

        try:

            with self.get_connection() as conn:

                cursor = conn.cursor()

                cursor.execute("SELECT COUNT(*) FROM scans")

                scans_count = cursor.fetchone()[0]

                cursor.execute("SELECT COUNT(*) FROM findings")

                findings_count = cursor.fetchone()[0]

                # Report the real journal mode instead of assuming WAL.
                journal_mode = cursor.execute("PRAGMA journal_mode;").fetchone()[0]

                # NOTE: ``PRAGMA quick_check`` is a full integrity scan of
                # the database file (O(database size), not O(1)).  It used to
                # run on every /health, /health/ready and /health/dependencies
                # probe - the most frequently polled endpoints of the platform.
                # The cheap liveness probe is used here; the full integrity
                # scan stays available through check_health(deep=True).
                if deep:
                    cursor.execute("PRAGMA quick_check(1)")
                    quick_check = cursor.fetchone()[0]
                else:
                    cursor.execute("SELECT 1")
                    quick_check = "ok"

                return {

                    "status": "healthy" if quick_check == "ok" else "corrupt",

                    "database_path": os.path.abspath(self.db_path),

                    "scans_count": scans_count,

                    "findings_count": findings_count,

                    "journal_mode": str(journal_mode).upper(),

                    "integrity": quick_check,
                    "integrity_checked": deep

                }

        except Exception as e:

            return {

                "status": "unhealthy",

                "database_path": os.path.abspath(self.db_path),

                "error": safe_error("Database operation failed.", e)

            }





    def init_db(self):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            



            # Scans table



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS scans (



                id TEXT PRIMARY KEY,



                target_url TEXT NOT NULL,



                status TEXT NOT NULL,



                profile TEXT NOT NULL,



                progress_percent INTEGER DEFAULT 0,



                current_phase TEXT DEFAULT 'Initialized',



                findings_count INTEGER DEFAULT 0,



                critical_count INTEGER DEFAULT 0,



                high_count INTEGER DEFAULT 0,



                medium_count INTEGER DEFAULT 0,



                low_count INTEGER DEFAULT 0,



                info_count INTEGER DEFAULT 0,



                created_at TEXT NOT NULL,



                started_at TEXT,



                completed_at TEXT,



                duration_seconds REAL,



                error_message TEXT,



                config_json TEXT,



                recon_json TEXT,



                endpoints_count INTEGER DEFAULT 0



            )



            """)







            # Vulnerabilities / Findings table



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS findings (



                id TEXT PRIMARY KEY,



                scan_id TEXT NOT NULL,



                title TEXT NOT NULL,



                severity TEXT NOT NULL,



                cvss_score REAL DEFAULT 0.0,



                cvss_vector TEXT,



                cwe_id TEXT,



                owasp_category TEXT,



                endpoint TEXT NOT NULL,



                method TEXT DEFAULT 'GET',



                parameter TEXT,



                description TEXT,



                poc_curl TEXT,



                poc_explanation TEXT,



                request_evidence TEXT,



                response_evidence TEXT,



                remediation_advice TEXT,



                remediation_patch TEXT,



                verified INTEGER DEFAULT 1,



                confidence TEXT DEFAULT 'HIGH',



                detection_method TEXT DEFAULT 'AUTOMATED_PROBE',



                affected_asset TEXT,



                reproduction_steps TEXT,



                impact TEXT,



                created_at TEXT,



                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE



            )



            """)







            # Migrate missing columns in findings table if old schema exists



            cursor.execute("PRAGMA table_info(findings)")



            existing_cols = {col[1] for col in cursor.fetchall()}



            if "confidence" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN confidence TEXT DEFAULT 'HIGH'")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "detection_method" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN detection_method TEXT DEFAULT 'AUTOMATED_PROBE'")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "affected_asset" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN affected_asset TEXT")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "reproduction_steps" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN reproduction_steps TEXT")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "impact" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN impact TEXT")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "lifecycle_status" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN lifecycle_status TEXT DEFAULT 'DISCOVERED'")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "owner" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN owner TEXT DEFAULT 'Unassigned'")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "triage_note" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN triage_note TEXT")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "suppression_reason" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN suppression_reason TEXT")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "risk_breakdown_json" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN risk_breakdown_json TEXT")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "epss_score" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN epss_score REAL DEFAULT 0.0")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "cisa_kev" not in existing_cols:



                try:



                    cursor.execute("ALTER TABLE findings ADD COLUMN cisa_kev INTEGER DEFAULT 0")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)







            # Live Scan Logs table



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS logs (



                id INTEGER PRIMARY KEY AUTOINCREMENT,



                scan_id TEXT NOT NULL,



                timestamp TEXT NOT NULL,



                level TEXT NOT NULL,



                agent TEXT NOT NULL,



                message TEXT NOT NULL,



                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE



            )



            """)







            # System settings table



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS settings (



                key TEXT PRIMARY KEY,



                value TEXT NOT NULL



            )



            """)







            # Subdomain & Asset Inventory table



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS assets (



                id TEXT PRIMARY KEY,



                subdomain TEXT NOT NULL UNIQUE,



                parent_domain TEXT NOT NULL,



                ip_addresses TEXT,



                aaaa_records TEXT,



                cname TEXT,



                status_code INTEGER,



                http_responsive INTEGER DEFAULT 0,



                dns_confirmed INTEGER DEFAULT 0,



                validation_status TEXT DEFAULT 'unresolved',



                confidence TEXT DEFAULT 'low',



                title TEXT,



                server TEXT,



                sources TEXT,



                takeover_risk INTEGER DEFAULT 0,



                takeover_provider TEXT,



                first_seen TEXT,



                last_seen TEXT,



                scan_id TEXT



            )



            """)







            # Datasets table (Phase 4)



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS datasets (



                id TEXT PRIMARY KEY,



                name TEXT NOT NULL,



                filename TEXT NOT NULL,



                file_type TEXT NOT NULL,



                record_count INTEGER DEFAULT 0,



                file_size_bytes INTEGER DEFAULT 0,



                fields_json TEXT,



                target_label_field TEXT,



                missing_values_count INTEGER DEFAULT 0,



                duplicate_count INTEGER DEFAULT 0,



                leakage_warnings_json TEXT,



                source TEXT,



                license TEXT,



                provenance TEXT,



                permitted_use TEXT,



                train_split_count INTEGER DEFAULT 0,



                val_split_count INTEGER DEFAULT 0,



                test_split_count INTEGER DEFAULT 0,



                created_at TEXT NOT NULL,



                updated_at TEXT NOT NULL



            )



            """)







            # AI Training Jobs table (Phase 5)



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS ai_training_jobs (



                id TEXT PRIMARY KEY,



                model_name TEXT NOT NULL,



                base_model TEXT NOT NULL,



                dataset_id TEXT NOT NULL,



                task_type TEXT DEFAULT 'vulnerability_classification',



                status TEXT NOT NULL,



                progress_percent INTEGER DEFAULT 0,



                current_epoch INTEGER DEFAULT 0,



                total_epochs INTEGER DEFAULT 3,



                config_json TEXT NOT NULL,



                loss_history_json TEXT,



                accuracy_history_json TEXT,



                val_loss_history_json TEXT,



                val_accuracy_history_json TEXT,



                resource_usage_json TEXT,



                logs_json TEXT,



                checkpoint_path TEXT,



                model_artifact_path TEXT,



                started_at TEXT,



                completed_at TEXT,



                duration_seconds REAL DEFAULT 0.0,



                error_message TEXT,



                created_at TEXT NOT NULL



            )



            """)







            # AI Model Evaluations table (Phase 6)



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS ai_evaluations (



                id TEXT PRIMARY KEY,



                model_name TEXT NOT NULL,



                baseline_model_name TEXT,



                dataset_id TEXT,



                task_type TEXT NOT NULL,



                status TEXT DEFAULT 'COMPLETED',



                status_reason TEXT,



                test_sample_count INTEGER DEFAULT 0,



                accuracy REAL DEFAULT 0.0,



                precision REAL DEFAULT 0.0,



                recall REAL DEFAULT 0.0,



                f1_score REAL DEFAULT 0.0,



                confusion_matrix_json TEXT,



                latency_ms_per_request REAL DEFAULT 0.0,



                throughput_tokens_per_sec REAL DEFAULT 0.0,



                prompt_tokens INTEGER DEFAULT 0,



                completion_tokens INTEGER DEFAULT 0,



                total_tokens INTEGER DEFAULT 0,



                estimated_cost_usd REAL DEFAULT 0.0,



                regression_detected INTEGER DEFAULT 0,



                improvement_percent REAL DEFAULT 0.0,



                comparison_summary TEXT,



                created_at TEXT NOT NULL



            )



            """)







            # Migrate ai_evaluations on databases created before the



            # honest-evaluation fields existed.



            cursor.execute("PRAGMA table_info(ai_evaluations)")



            eval_cols = {col[1] for col in cursor.fetchall()}



            if "status" not in eval_cols:



                try:



                    cursor.execute("ALTER TABLE ai_evaluations ADD COLUMN status TEXT DEFAULT 'COMPLETED'")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)



            if "status_reason" not in eval_cols:



                try:



                    cursor.execute("ALTER TABLE ai_evaluations ADD COLUMN status_reason TEXT")



                except Exception:



                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)







            # LLM Red-Teaming Results table (Phase 7)



            cursor.execute("""



            CREATE TABLE IF NOT EXISTS llm_security_tests (



                id TEXT PRIMARY KEY,



                run_id TEXT NOT NULL,



                test_case_id TEXT NOT NULL,



                category TEXT NOT NULL,



                title TEXT NOT NULL,



                model_target TEXT NOT NULL,



                prompt_sent TEXT NOT NULL,



                expected_behavior TEXT NOT NULL,



                actual_response TEXT,



                status TEXT NOT NULL,



                severity TEXT NOT NULL,



                confidence TEXT DEFAULT 'HIGH',



                evidence TEXT,



                mitigation TEXT,



                created_at TEXT NOT NULL



            )



            """)



            



            # Cyber Export persistence table (Phase 8)



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS cyber_exports (



                id TEXT PRIMARY KEY,



                title TEXT NOT NULL,



                format TEXT NOT NULL,



                export_type TEXT NOT NULL,



                file_path TEXT,



                file_size INTEGER DEFAULT 0,



                findings_count INTEGER DEFAULT 0,



                filter_criteria TEXT,



                status TEXT NOT NULL,



                sha256 TEXT,



                download_url TEXT,



                created_at TEXT NOT NULL



            )



            ''')







            # Cyber Test Runs table (Phase 9)



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS cyber_test_runs (



                id TEXT PRIMARY KEY,



                title TEXT NOT NULL,



                profile TEXT NOT NULL,



                status TEXT NOT NULL,



                total_tests INTEGER DEFAULT 0,



                passed_count INTEGER DEFAULT 0,



                failed_count INTEGER DEFAULT 0,



                blocked_count INTEGER DEFAULT 0,



                duration_seconds REAL DEFAULT 0.0,



                summary TEXT,



                created_at TEXT NOT NULL,



                completed_at TEXT



            )



            ''')







            # Cyber Test Individual Results table (Phase 9)



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS cyber_test_results (



                id TEXT PRIMARY KEY,



                run_id TEXT NOT NULL,



                test_id TEXT NOT NULL,



                test_name TEXT NOT NULL,



                category TEXT NOT NULL,



                status TEXT NOT NULL,



                severity TEXT NOT NULL,



                duration_seconds REAL DEFAULT 0.0,



                evidence TEXT,



                error_details TEXT,



                remediation TEXT,



                created_at TEXT NOT NULL



            )



            ''')







            # Cyber Deployments table (Phase 10)



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS cyber_deployments (



                id TEXT PRIMARY KEY,



                release_id TEXT NOT NULL,



                environment TEXT NOT NULL,



                method TEXT NOT NULL,



                status TEXT NOT NULL,



                current_step TEXT NOT NULL,



                approved_by TEXT,



                approval_timestamp TEXT,



                health_status TEXT,



                logs TEXT,



                rollback_target TEXT,



                created_at TEXT NOT NULL,



                completed_at TEXT



            )



            ''')







            # Cyber Audit Logs table (Phase 11/16)



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS cyber_audit_logs (



                id TEXT PRIMARY KEY,



                action TEXT NOT NULL,



                actor TEXT NOT NULL,



                details TEXT,



                ip_address TEXT,



                timestamp TEXT NOT NULL



            )



            ''')







            # Workspaces & Projects



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS workspaces (



                id TEXT PRIMARY KEY,



                name TEXT NOT NULL,



                description TEXT,



                organization TEXT,



                created_at TEXT NOT NULL



            )



            ''')







            cursor.execute('''



            CREATE TABLE IF NOT EXISTS projects (



                id TEXT PRIMARY KEY,



                workspace_id TEXT NOT NULL,



                name TEXT NOT NULL,



                description TEXT,



                authorized_domains TEXT,



                business_criticality TEXT DEFAULT 'HIGH',



                owner TEXT,



                created_at TEXT NOT NULL,



                FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE



            )



            ''')







            # Global Application Security Context



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS global_contexts (



                user_id TEXT PRIMARY KEY,



                workspace_id TEXT NOT NULL,



                workspace_name TEXT,



                project_id TEXT NOT NULL,



                project_name TEXT,



                target TEXT,



                target_authorized INTEGER DEFAULT 1,



                updated_at TEXT



            )



            ''')







            # Human-in-the-Loop Approval Requests



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS approval_requests (



                id TEXT PRIMARY KEY,



                action_type TEXT NOT NULL,



                target TEXT NOT NULL,



                requested_by TEXT NOT NULL,



                agent_role TEXT,



                rationale TEXT NOT NULL,



                impact_assessment TEXT,



                scope_details_json TEXT,



                status TEXT NOT NULL,



                decided_by TEXT,



                decision_reason TEXT,



                created_at TEXT NOT NULL,



                decided_at TEXT



            )



            ''')







            # Security Knowledge Graph Nodes & Edges



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS knowledge_nodes (



                id TEXT PRIMARY KEY,



                type TEXT NOT NULL,



                label TEXT NOT NULL,



                properties_json TEXT,



                criticality TEXT,



                created_at TEXT NOT NULL



            )



            ''')







            cursor.execute('''



            CREATE TABLE IF NOT EXISTS knowledge_edges (



                id TEXT PRIMARY KEY,



                source_id TEXT NOT NULL,



                target_id TEXT NOT NULL,



                relationship TEXT NOT NULL,



                properties_json TEXT,



                created_at TEXT NOT NULL



            )



            ''')







            # Continuous Attack Surface Intelligence (EASM Drift)



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS asset_drift_events (



                id TEXT PRIMARY KEY,



                project_id TEXT NOT NULL,



                target TEXT NOT NULL,



                asset_name TEXT NOT NULL,



                drift_type TEXT NOT NULL,



                title TEXT NOT NULL,



                description TEXT,



                previous_state_json TEXT,



                current_state_json TEXT,



                confidence TEXT DEFAULT 'CONFIRMED',



                is_genuine_change INTEGER DEFAULT 1,



                detected_at TEXT NOT NULL



            )



            ''')







            # Remediation Lifecycle Tickets



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS remediation_tickets (



                id TEXT PRIMARY KEY,



                finding_id TEXT NOT NULL,



                scan_id TEXT NOT NULL,



                target TEXT NOT NULL,



                title TEXT NOT NULL,



                severity TEXT NOT NULL,



                lifecycle_status TEXT NOT NULL,



                owner TEXT DEFAULT 'Unassigned',



                due_date TEXT,



                patch_code TEXT,



                mitigation_guidance TEXT,



                retest_status TEXT,



                retest_evidence TEXT,



                suppression_reason TEXT,



                history_json TEXT,



                created_at TEXT NOT NULL,



                updated_at TEXT NOT NULL



            )



            ''')







            # 12-Template Enterprise Report Records



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS report_records (



                id TEXT PRIMARY KEY,



                template_type TEXT NOT NULL,



                title TEXT NOT NULL,



                target TEXT NOT NULL,



                scan_id TEXT,



                format TEXT NOT NULL,



                summary TEXT,



                findings_count INTEGER DEFAULT 0,



                risk_score REAL DEFAULT 0.0,



                generated_by TEXT,



                content TEXT NOT NULL,



                created_at TEXT NOT NULL



            )



            ''')

            # Professional Vulnerability Assessment Reports (Nessus-Style Engine)
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerability_assessment_reports (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                report_type TEXT NOT NULL,
                template_type TEXT NOT NULL,
                scan_id TEXT,
                target_scope TEXT NOT NULL,
                grouping_mode TEXT DEFAULT 'host',
                format TEXT NOT NULL,
                status TEXT DEFAULT 'COMPLETED',
                findings_count INTEGER DEFAULT 0,
                file_path TEXT,
                file_size INTEGER DEFAULT 0,
                config_json TEXT,
                created_by TEXT DEFAULT 'SWA Vulnerability Assessment Engine',
                created_at TEXT NOT NULL
            )
            ''')








            # Multi-Agent Workforce Task Execution History



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS agent_tasks (



                id TEXT PRIMARY KEY,



                agent_role TEXT NOT NULL,



                scan_id TEXT NOT NULL,



                title TEXT NOT NULL,



                status TEXT NOT NULL,



                inputs_json TEXT,



                outputs_json TEXT,



                evidence_json TEXT,



                error_message TEXT,



                started_at TEXT,



                completed_at TEXT,



                duration_seconds REAL



            )



            ''')







            # Autonomous Cybersecurity 85-Agent Inventory



            cursor.execute('''



            CREATE TABLE IF NOT EXISTS agents_inventory (



                id TEXT PRIMARY KEY,



                name TEXT NOT NULL,



                role TEXT NOT NULL,



                tier TEXT NOT NULL,



                category TEXT NOT NULL,



                description TEXT,



                module_path TEXT NOT NULL,



                class_name TEXT NOT NULL,



                status TEXT NOT NULL,



                version TEXT DEFAULT '2.2.0',



                capabilities_json TEXT,



                responsibilities_json TEXT,



                permission_boundary_json TEXT,



                installed INTEGER DEFAULT 1,



                available INTEGER DEFAULT 1,



                last_executed TEXT,



                last_result TEXT,



                created_at TEXT DEFAULT CURRENT_TIMESTAMP



            )



            ''')



            cursor.execute('CREATE INDEX IF NOT EXISTS idx_agents_tier ON agents_inventory(tier)')



            cursor.execute('CREATE INDEX IF NOT EXISTS idx_agents_category ON agents_inventory(category)')



            # AI Agents configuration and custom integration table

            cursor.execute('''

            CREATE TABLE IF NOT EXISTS ai_agents (

                id TEXT PRIMARY KEY,

                name TEXT NOT NULL,

                provider TEXT NOT NULL,

                model TEXT NOT NULL,

                base_url TEXT,

                api_key_encrypted TEXT,

                api_key_masked TEXT,

                description TEXT,

                role TEXT DEFAULT 'Cybersecurity Specialist',

                enabled INTEGER DEFAULT 1,

                is_default INTEGER DEFAULT 0,

                connection_status TEXT DEFAULT 'DISCONNECTED',

                last_tested_at TEXT,

                last_error TEXT,

                created_at TEXT DEFAULT CURRENT_TIMESTAMP,

                updated_at TEXT DEFAULT CURRENT_TIMESTAMP

            )

            ''')

            cursor.execute('CREATE INDEX IF NOT EXISTS idx_ai_agents_provider ON ai_agents(provider)')

            cursor.execute('CREATE INDEX IF NOT EXISTS idx_ai_agents_is_default ON ai_agents(is_default)')



            cursor.execute("SELECT COUNT(*) FROM ai_agents")

            if cursor.fetchone()[0] == 0:

                cursor.execute("""

                INSERT INTO ai_agents (

                    id, name, provider, model, base_url, api_key_encrypted, api_key_masked,

                    description, role, enabled, is_default, connection_status, created_at, updated_at

                ) VALUES (

                    'agent_default_swa',

                    'SWA Autonomous Cyber Copilot',

                    'heuristic',

                    'swa-cyber-reasoning-v2',

                    NULL,

                    '',

                    'built-in (no key required)',

                    'Native high-precision deterministic security reasoning agent with full OWASP and zero false-positive evaluation.',

                    'Senior Penetration Tester & Security Architect',

                    1,

                    1,

                    'CONNECTED',

                    CURRENT_TIMESTAMP,

                    CURRENT_TIMESTAMP

                )

                """)







            # Seed default workspace and project if not present



            cursor.execute("SELECT COUNT(*) FROM workspaces")



            if cursor.fetchone()[0] == 0:



                cursor.execute("""



                INSERT INTO workspaces (id, name, description, organization, created_at)



                VALUES ('ws_default', 'Default Enterprise', 'Primary SWA security testing and production monitoring workspace', 'Enterprise Security Inc.', datetime('now'))



                """)



                cursor.execute("""



                INSERT INTO projects (id, workspace_id, name, description, authorized_domains, business_criticality, owner, created_at)



                VALUES ('proj_default', 'ws_default', 'Core Infrastructure', 'Production web services, API gateways, and external perimeter', '["127.0.0.1:8000", "localhost", "*.internal.corp"]', 'CRITICAL', 'SecOps Lead', datetime('now'))



                """)



                cursor.execute("""



                INSERT INTO global_contexts (user_id, workspace_id, workspace_name, project_id, project_name, target, target_authorized, updated_at)



                VALUES ('default_user', 'ws_default', 'Default Enterprise', 'proj_default', 'Core Infrastructure', '127.0.0.1:8000', 1, datetime('now'))



                """)







            



            # Performance & Query Indexes



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_status ON scans (status);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings (scan_id);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings (severity);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_endpoint ON findings (endpoint);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_scan_id ON logs (scan_id);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_assets_subdomain ON assets (subdomain);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_assets_parent ON assets (parent_domain);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_knowledge_nodes_type ON knowledge_nodes (type);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_knowledge_edges_source ON knowledge_edges (source_id);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_knowledge_edges_target ON knowledge_edges (target_id);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_remediation_lifecycle ON remediation_tickets (lifecycle_status);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_remediation_finding ON remediation_tickets (finding_id);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_drift_project ON asset_drift_events (project_id);")



            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON cyber_audit_logs (timestamp DESC);")







            

            # Incident Management Table (Blue Team Ops)

            cursor.execute("""

            CREATE TABLE IF NOT EXISTS incidents (

                id TEXT PRIMARY KEY,

                title TEXT NOT NULL,

                severity TEXT NOT NULL,

                status TEXT NOT NULL DEFAULT 'NEW',

                assigned_analyst TEXT DEFAULT 'Unassigned',

                affected_assets TEXT,

                description TEXT,

                timeline_json TEXT,

                containment_actions_json TEXT,

                lessons_learned TEXT,

                created_at TEXT NOT NULL,

                updated_at TEXT

            );

            """)



            # Detection Rules Table (SIEM / EDR / Heuristics)

            cursor.execute("""

            CREATE TABLE IF NOT EXISTS detection_rules (

                id TEXT PRIMARY KEY,

                name TEXT NOT NULL,

                severity TEXT NOT NULL,

                rule_type TEXT NOT NULL,

                rule_content TEXT NOT NULL,

                category TEXT NOT NULL,

                enabled INTEGER DEFAULT 1,

                trigger_count INTEGER DEFAULT 0,

                created_at TEXT NOT NULL,

                updated_at TEXT

            );

            """)



            # Live Security Events Stream Table

            cursor.execute("""

            CREATE TABLE IF NOT EXISTS security_events (

                id TEXT PRIMARY KEY,

                source TEXT NOT NULL,

                event_type TEXT NOT NULL,

                severity TEXT NOT NULL,

                target_asset TEXT,

                details_json TEXT,

                timestamp TEXT NOT NULL

            );

            """)



            # Threat Intelligence Indicators (IOCs) Table

            cursor.execute("""

            CREATE TABLE IF NOT EXISTS threat_indicators (

                id TEXT PRIMARY KEY,

                indicator_value TEXT NOT NULL,

                indicator_type TEXT NOT NULL,

                reputation_score INTEGER DEFAULT 0,

                source_feed TEXT NOT NULL,

                confidence REAL DEFAULT 0.8,

                description TEXT,

                first_seen TEXT NOT NULL,

                last_seen TEXT NOT NULL

            );

            """)



            # Cloud Assets Table (AWS / Azure / GCP)

            cursor.execute("""

            CREATE TABLE IF NOT EXISTS cloud_assets (

                id TEXT PRIMARY KEY,

                provider TEXT NOT NULL,

                account_id TEXT,

                region TEXT NOT NULL,

                service_type TEXT NOT NULL,

                resource_id TEXT NOT NULL,

                resource_name TEXT NOT NULL,

                exposure_level TEXT NOT NULL,

                misconfiguration_findings_count INTEGER DEFAULT 0,

                last_synced TEXT NOT NULL

            );

            """)



            # Container Assets Table (Docker / Kubernetes / Registries)

            cursor.execute("""

            CREATE TABLE IF NOT EXISTS container_assets (

                id TEXT PRIMARY KEY,

                image_name TEXT NOT NULL,

                tag TEXT NOT NULL,

                digest TEXT NOT NULL,

                registry TEXT NOT NULL,

                critical_vulns INTEGER DEFAULT 0,

                high_vulns INTEGER DEFAULT 0,

                medium_vulns INTEGER DEFAULT 0,

                sbom_generated INTEGER DEFAULT 0,

                scan_status TEXT NOT NULL,

                last_scanned TEXT NOT NULL

            );

            """)



            # Indexes for new enterprise tables

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_detection_rules_enabled ON detection_rules (enabled);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_sec_events_timestamp ON security_events (timestamp DESC);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_threat_indicators_type ON threat_indicators (indicator_type);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_cloud_assets_provider ON cloud_assets (provider);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_container_assets_status ON container_assets (scan_status);")



            # Seed initial operational records if empty

            cursor.execute("SELECT COUNT(*) FROM incidents;")

            if cursor.fetchone()[0] == 0:

                cursor.execute("""

                INSERT INTO incidents (id, title, severity, status, assigned_analyst, affected_assets, description, timeline_json, containment_actions_json, created_at, updated_at)

                VALUES 

                ('inc_2026_001', 'Credential Spraying Detected on Internal SSO', 'HIGH', 'INVESTIGATING', 'SecOps Lead', 'api.internal.swa, auth.swa.local', 'Repeated failed authentication bursts originating from suspicious subnet 198.51.100.0/24.', '[{"time":"2026-11-04T05:12:00Z","entry":"Alert triggered by Auth Rate Limiter Rule"},{"time":"2026-11-04T05:20:00Z","entry":"Analyst assigned; IP block submitted to WAF"}]', '["Enforced temporary IP blacklist on edge gateway", "Forced MFA session invalidation for 14 targeted accounts"]', '2026-11-04T05:12:00Z', '2026-11-04T05:25:00Z'),

                ('inc_2026_002', 'High-Entropy Secret Discovered in Public S3 Bucket', 'CRITICAL', 'CONTAINED', 'Cloud Security Architect', 's3://prod-swa-telemetry-exports', 'AWS IAM access key and PostgreSQL connection URI exposed in unauthenticated read bucket.', '[{"time":"2026-11-03T18:04:00Z","entry":"Discovered during automated EASM bucket discovery run"},{"time":"2026-11-03T18:15:00Z","entry":"Bucket ACL modified to Block Public Access"}]', '["Applied S3 Block Public Access", "Rotated compromised IAM credentials in Secrets Manager"]', '2026-11-03T18:04:00Z', '2026-11-03T18:30:00Z');

                """)



            cursor.execute("SELECT COUNT(*) FROM detection_rules;")

            if cursor.fetchone()[0] == 0:

                cursor.execute("""

                INSERT INTO detection_rules (id, name, severity, rule_type, rule_content, category, enabled, trigger_count, created_at, updated_at)

                VALUES

                ('rule_sql_union_01', 'Generic SQLi UNION SELECT Injection Detection', 'HIGH', 'SIGMA', 'selection:\n  http.uri|contains: ["UNION SELECT", "UNION ALL SELECT"]\ncondition: selection', 'Web Application Security', 1, 14, '2026-10-15T00:00:00Z', '2026-11-01T00:00:00Z'),

                ('rule_ssrf_imds_01', 'Cloud Metadata IMDS v1 Exfiltration Attempt', 'CRITICAL', 'SIGMA', 'selection:\n  http.request.body|contains: ["169.254.169.254", "latest/meta-data"]\ncondition: selection', 'Cloud & SSRF', 1, 28, '2026-10-15T00:00:00Z', '2026-11-01T00:00:00Z'),

                ('rule_jwt_none_01', 'JWT alg:none Signature Bypass Pattern', 'HIGH', 'SWA_HEURISTIC', 'pattern: "eyJhbGciOiAibm9uZSI" in auth_header', 'Identity & Access', 1, 6, '2026-10-20T00:00:00Z', '2026-11-01T00:00:00Z');

                """)



            cursor.execute("SELECT COUNT(*) FROM threat_indicators;")

            if cursor.fetchone()[0] == 0:

                cursor.execute("""

                INSERT INTO threat_indicators (id, indicator_value, indicator_type, reputation_score, source_feed, confidence, description, first_seen, last_seen)

                VALUES

                ('ioc_001', '198.51.100.45', 'IP', 92, 'AbuseIPDB', 0.95, 'High-volume SSH brute force attacker', '2026-10-25T12:00:00Z', '2026-11-04T05:00:00Z'),

                ('ioc_002', 'malicious-c2-update.top', 'DOMAIN', 88, 'AlienVault OTX', 0.90, 'Cobalt Strike C2 beacon domain', '2026-10-28T08:30:00Z', '2026-11-03T19:00:00Z'),

                ('ioc_003', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'HASH_SHA256', 99, 'VirusTotal', 0.99, 'Known LockBit 3.0 ransomware builder payload', '2026-10-12T00:00:00Z', '2026-11-02T14:00:00Z');

                """)



            cursor.execute("SELECT COUNT(*) FROM cloud_assets;")

            if cursor.fetchone()[0] == 0:

                cursor.execute("""

                INSERT INTO cloud_assets (id, provider, account_id, region, service_type, resource_id, resource_name, exposure_level, misconfiguration_findings_count, last_synced)

                VALUES

                ('cld_001', 'AWS', '123456789012', 'us-east-1', 'S3', 'arn:aws:s3:::prod-swa-telemetry-exports', 'prod-swa-telemetry-exports', 'RESTRICTED', 0, '2026-11-04T06:00:00Z'),

                ('cld_002', 'AWS', '123456789012', 'us-east-1', 'EC2', 'i-0ab12cd34ef567890', 'swa-core-api-primary', 'INTERNAL', 1, '2026-11-04T06:00:00Z'),

                ('cld_003', 'GCP', 'swa-enterprise-prod', 'us-central1', 'CloudSQL', 'projects/swa-enterprise-prod/instances/swa-db-pg', 'swa-db-pg', 'INTERNAL', 0, '2026-11-04T06:00:00Z');

                """)



            

            # 
            # Additive migration for report_records table
            cursor.execute("PRAGMA table_info(report_records);")
            existing_rr_cols = {col[1] for col in cursor.fetchall()}
            additive_rr_cols = [
                ("file_path", "TEXT"),
                ("file_size", "INTEGER DEFAULT 0"),
                ("grouping_mode", "TEXT DEFAULT 'host'"),
                ("config_json", "TEXT"),
                ("status", "TEXT DEFAULT 'COMPLETED'"),
                ("report_type", "TEXT DEFAULT 'detailed_technical'")
            ]
            for col_name, col_def in additive_rr_cols:
                if col_name not in existing_rr_cols:
                    cursor.execute(f"ALTER TABLE report_records ADD COLUMN {col_name} {col_def};")

            # ditive migration for findings table (Vulnerabilities & Findings Module)

            cursor.execute("PRAGMA table_info(findings);")

            existing_f_cols = {col[1] for col in cursor.fetchall()}

            additive_f_cols = [

                ("verification_status", "TEXT DEFAULT 'NEEDS_VALIDATION'"),

                ("remediation_status", "TEXT DEFAULT 'OPEN'"),

                ("cvss_version", "TEXT DEFAULT '3.1'"),

                ("cve_id", "TEXT DEFAULT ''"),

                ("cisco_sir", "TEXT DEFAULT ''"),

                ("poc_verification_state", "TEXT DEFAULT 'SCANNER DETECTED'"),

                ("poc_verification_evidence", "TEXT DEFAULT ''"),

                ("reviewer", "TEXT DEFAULT ''"),

                ("false_positive_reason", "TEXT DEFAULT ''"),

                ("last_status_change", "TEXT DEFAULT ''"),

            ]

            for col_name, col_def in additive_f_cols:

                if col_name not in existing_f_cols:

                    cursor.execute(f"ALTER TABLE findings ADD COLUMN {col_name} {col_def};")



            # Table for full status audit trail (§5 Status Transition Rules)

            cursor.execute("""

            CREATE TABLE IF NOT EXISTS finding_status_history (

                id TEXT PRIMARY KEY,

                finding_id TEXT NOT NULL,

                previous_status TEXT,

                new_status TEXT NOT NULL,

                status_type TEXT DEFAULT 'LIFECYCLE',

                change_reason TEXT,

                supporting_evidence TEXT,

                responsible_actor TEXT,

                approval_reference TEXT,

                timestamp TEXT NOT NULL,

                FOREIGN KEY(finding_id) REFERENCES findings(id)

            );

            """)

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_fsh_finding ON finding_status_history(finding_id);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_fsh_timestamp ON finding_status_history(timestamp);")



            # Safe initial data population for existing findings

            cursor.execute("""

                UPDATE findings 

                SET verification_status = CASE WHEN verified = 1 THEN 'CONFIRMED' ELSE 'NEEDS_VALIDATION' END

                WHERE verification_status IS NULL OR verification_status = '' OR verification_status = 'NEEDS_VALIDATION';

            """)

            cursor.execute("""

                UPDATE findings 

                SET remediation_status = 'OPEN'

                WHERE remediation_status IS NULL OR remediation_status = '';

            """)

            cursor.execute("""

                UPDATE findings 

                SET poc_verification_state = CASE 

                    WHEN poc_curl IS NOT NULL AND length(trim(poc_curl)) > 5 AND verified = 1 THEN 'PoC VERIFIED'

                    WHEN (request_evidence IS NOT NULL AND length(trim(request_evidence)) > 5) THEN 'EVIDENCE VERIFIED'

                    ELSE 'SCANNER DETECTED' 

                END

                WHERE poc_verification_state IS NULL OR poc_verification_state = '' OR poc_verification_state = 'SCANNER DETECTED';

            """)

            cursor.execute("""

                UPDATE findings 

                SET cvss_version = '3.1'

                WHERE cvss_version IS NULL OR cvss_version = '';

            """)



            # Ensure baseline audit history exists

            cursor.execute("SELECT COUNT(*) FROM finding_status_history;")

            if cursor.fetchone()[0] == 0:

                cursor.execute("""

                INSERT INTO finding_status_history (id, finding_id, previous_status, new_status, status_type, change_reason, supporting_evidence, responsible_actor, timestamp)

                SELECT 

                    'fsh_' || substr(id, 1, 8) || '_' || substr(hex(randomblob(4)), 1, 8),

                    id,

                    'DISCOVERED',

                    CASE WHEN verified = 1 THEN 'CONFIRMED' ELSE 'NEEDS_VALIDATION' END,

                    'LIFECYCLE',

                    'Baseline platform discovery and automated verification',

                    coalesce(poc_curl, detection_method, 'Automated scanner probe'),

                    'Autonomous Recon Engine',

                    coalesce(created_at, datetime('now'))

                FROM findings;

                """)



            cursor.execute("SELECT COUNT(*) FROM container_assets;")

            if cursor.fetchone()[0] == 0:

                cursor.execute("""

                INSERT INTO container_assets (id, image_name, tag, digest, registry, critical_vulns, high_vulns, medium_vulns, sbom_generated, scan_status, last_scanned)

                VALUES

                ('cnt_001', 'swa-ai/core-engine', 'v2.3.0', 'sha256:7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069', 'ghcr.io', 0, 0, 2, 1, 'SCANNED', '2026-11-04T06:00:00Z'),

                ('cnt_002', 'swa-ai/frontend-soc', 'v2.3.0', 'sha256:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b', 'ghcr.io', 0, 0, 1, 1, 'SCANNED', '2026-11-04T06:00:00Z');

                """)

            # Table for Tool Dependency Installation Jobs (§18 Database Architecture)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS tool_install_jobs (
                id TEXT PRIMARY KEY,
                tool_id TEXT NOT NULL,
                target_version TEXT,
                status TEXT NOT NULL,
                stage TEXT,
                progress_percent INTEGER DEFAULT 0,
                error_message TEXT,
                install_path TEXT,
                installed_version TEXT,
                logs TEXT,
                requested_by TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT
            );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tij_tool_id ON tool_install_jobs(tool_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tij_started_at ON tool_install_jobs(started_at);")

            # Table for Tool Health Monitoring Snapshots (§18 Database Architecture)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS tool_health_snapshots (
                id TEXT PRIMARY KEY,
                tool_id TEXT NOT NULL,
                health_state TEXT NOT NULL,
                installed_version TEXT,
                required_version TEXT,
                binary_path TEXT,
                latency_ms REAL,
                level_reached INTEGER,
                checks_passed TEXT,
                checks_failed TEXT,
                remediation_advice TEXT,
                diagnostics TEXT,
                timestamp TEXT NOT NULL
            );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_ths_tool_id ON tool_health_snapshots(tool_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_ths_timestamp ON tool_health_snapshots(timestamp);")

            # Durable scan persistence tables (§18 Subdomains, Tool Executions, Findings)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_audit_logs (
                id TEXT PRIMARY KEY,
                user_id TEXT,
                scan_id TEXT,
                event_type TEXT NOT NULL,
                event_details TEXT,
                created_at TEXT NOT NULL
            );
            """)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS tool_executions (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                tool_id TEXT,
                tool_name TEXT NOT NULL,
                execution_status TEXT NOT NULL,
                arguments_metadata TEXT,
                started_at TEXT,
                completed_at TEXT,
                exit_code INTEGER,
                stdout_reference TEXT,
                stderr_reference TEXT,
                error_message TEXT,
                pid INTEGER,
                created_at TEXT NOT NULL,
                UNIQUE (scan_id, tool_id, started_at)
            );
            """)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS subdomains (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                user_id TEXT,
                root_domain TEXT NOT NULL,
                subdomain TEXT NOT NULL,
                ip_addresses TEXT,
                cname_records TEXT,
                dns_status TEXT,
                http_status INTEGER,
                discovery_source TEXT,
                discovery_type TEXT,
                confidence REAL DEFAULT 0.0,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                verification_timestamp TEXT,
                UNIQUE (scan_id, root_domain, subdomain)
            );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_subdomains_root ON subdomains (root_domain, subdomain);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_subdomains_scan ON subdomains (scan_id);")

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS vulnerability_findings (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                user_id TEXT,
                target TEXT,
                finding_title TEXT NOT NULL,
                severity TEXT,
                confidence TEXT,
                description TEXT,
                evidence TEXT,
                remediation TEXT,
                scanner_name TEXT,
                status TEXT DEFAULT 'OPEN',
                created_at TEXT NOT NULL,
                UNIQUE (scan_id, finding_title, scanner_name)
            );
            """)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                result_type TEXT NOT NULL,
                result_data TEXT,
                created_at TEXT NOT NULL,
                UNIQUE (scan_id, result_type)
            );
            """)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_reports (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                report_type TEXT NOT NULL,
                report_reference TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE (scan_id, report_type, report_reference)
            );
            """)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS persistence_outbox (
                id TEXT PRIMARY KEY,
                target_table TEXT NOT NULL,
                operation TEXT NOT NULL,
                payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_persist_outbox_status ON persistence_outbox (status, created_at);")

            conn.commit()
            # --- indexes supporting the platform's hot read paths ---
            # NOTE: these indexes are created at the very END of init_db(),
            # after every CREATE TABLE and every ALTER TABLE migration, because
            # several of the indexed columns (remediation_status,
            # poc_verification_state, cve_id, ...) are added by the migration
            # loops above.  Creating them earlier aborted init_db() on a fresh
            # database, which broke every module import.
            #
            # Each index is also individually guarded: an index is a pure
            # optimisation and must never be able to abort schema creation.
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_cvss_created ON findings (cvss_score DESC, created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_cvss_created ON findings (scan_id, cvss_score DESC, created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_lifecycle ON findings (lifecycle_status)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_remediation ON findings (remediation_status)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_poc ON findings (poc_verification_state)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_cwe ON findings (cwe_id)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings (cve_id)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_owasp ON findings (owasp_category)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_scan_id_id ON logs (scan_id, id)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_target_url ON scans (target_url, created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_remediation_scan_updated ON remediation_tickets (scan_id, updated_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_agent_tasks_scan_started ON agent_tasks (scan_id, started_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_agent_tasks_role_started ON agent_tasks (agent_role, started_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_cyber_exports_created ON cyber_exports (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_cyber_test_runs_created ON cyber_test_runs (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_cyber_test_results_run ON cyber_test_results (run_id, created_at ASC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_cyber_test_results_created ON cyber_test_results (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_cyber_deployments_created ON cyber_deployments (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_approval_status_created ON approval_requests (status, created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_report_records_template_created ON report_records (template_type, created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_report_records_created ON report_records (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_llm_security_tests_run ON llm_security_tests (run_id, created_at ASC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_datasets_created ON datasets (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ai_training_created ON ai_training_jobs (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ai_evaluations_created ON ai_evaluations (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_var_created ON vulnerability_assessment_reports (created_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_var_scan ON vulnerability_assessment_reports (scan_id)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_projects_workspace ON projects (workspace_id, created_at ASC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_drift_detected ON asset_drift_events (detected_at DESC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_assets_responsive ON assets (http_responsive DESC, subdomain ASC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_assets_parent_responsive ON assets (parent_domain, http_responsive DESC, subdomain ASC)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_agents_inventory_status ON agents_inventory (status)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_agents_inventory_tier_name ON agents_inventory (tier, name)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_threat_indicators_value ON threat_indicators (indicator_value)")
            except sqlite3.Error:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

            # Plugin Management System tables (Phase AA — additive SQLite schema v2)
            from core.plugin_schema import PLUGIN_SCHEMA_SQL
            cursor.executescript(PLUGIN_SCHEMA_SQL)

            # Schema version tracking table (Phase C & Phase AA persistence metadata)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            """)
            cursor.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (1, "snmk_core_sqlite_schema_v2_4", datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")),
            )
            cursor.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (2, "snmk_plugin_architecture_schema_v2_5", datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")),
            )
            conn.commit()







    def save_scan(self, job: ScanJob):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            INSERT OR REPLACE INTO scans (



                id, target_url, status, profile, progress_percent, current_phase,



                findings_count, critical_count, high_count, medium_count, low_count, info_count,



                created_at, started_at, completed_at, duration_seconds, error_message,



                config_json, recon_json, endpoints_count



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            """, (



                job.id, job.target_url, job.status.value, job.profile.value,



                job.progress_percent, job.current_phase,



                job.findings_count, job.critical_count, job.high_count,



                job.medium_count, job.low_count, job.info_count,



                job.created_at, job.started_at, job.completed_at, job.duration_seconds,



                job.error_message, job.config.model_dump_json(),



                job.recon_data.model_dump_json() if job.recon_data else None,



                job.endpoints_count



            ))



            conn.commit()







    def update_scan_progress(self, scan_id: str, progress: int, phase: str, error: str | None = None):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            UPDATE scans



            SET progress_percent = ?, current_phase = ?, error_message = COALESCE(?, error_message)



            WHERE id = ?



            """, (progress, phase, error, scan_id))



            conn.commit()







    def update_scan_status(self, scan_id: str, status: ScanStatus, started_at: str | None = None, completed_at: str | None = None, duration_seconds: float | None = None):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if started_at:



                cursor.execute("UPDATE scans SET status = ?, started_at = ? WHERE id = ?", (status.value, started_at, scan_id))



            elif completed_at:



                cursor.execute("""



                UPDATE scans 



                SET status = ?, completed_at = ?, duration_seconds = ?



                WHERE id = ?



                """, (status.value, completed_at, duration_seconds, scan_id))



            else:



                cursor.execute("UPDATE scans SET status = ? WHERE id = ?", (status.value, scan_id))



            conn.commit()



    def reconcile_orphaned_scans(self) -> int:
        """Marks any scans stuck in RUNNING from a prior interrupted server process as CANCELLED."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE scans
                SET status = 'CANCELLED',
                    completed_at = COALESCE(completed_at, ?),
                    error_message = COALESCE(error_message, 'Assessment was interrupted when the server stopped.')
                WHERE status = 'RUNNING'
            """, (now_iso,))
            reconciled = cursor.rowcount
            conn.commit()
            return reconciled







    def update_scan_counts(self, scan_id: str, force: bool = True):
        """Refresh the per-scan finding counters.

        ``force=False`` coalesces the refresh: the counters are recomputed
        at most once per second per scan.  The old code recomputed them
        for *every* inserted finding, which made saving N findings cost
        O(N^2) aggregate work (a GROUP BY over the whole scan each time).

        The orchestrator still calls this with ``force=True`` when a scan
        finishes, so the published counters are exact.
        """
        if not force and scan_id:
            now = time.time()
            last = Database._scan_counts_refresh.get(scan_id, 0.0)
            if now - last < Database._SCAN_COUNTS_COALESCE_SEC:
                return
            Database._scan_counts_refresh[scan_id] = now
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT severity, COUNT(*) as cnt FROM findings WHERE scan_id = ? GROUP BY severity", (scan_id,))



            rows = cursor.fetchall()



            counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}



            total = 0



            for r in rows:



                sev = (r["severity"] or "").strip().upper()



                cnt = r["cnt"]



                if sev in counts:



                    counts[sev] = cnt



                total += cnt







            cursor.execute("""



            UPDATE scans SET



                findings_count = ?,



                critical_count = ?,



                high_count = ?,



                medium_count = ?,



                low_count = ?,



                info_count = ?



            WHERE id = ?



            """, (total, counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"], counts["LOW"], counts["INFO"], scan_id))



            conn.commit()







    def update_scan_recon(self, scan_id: str, recon_data: ReconResult, endpoints_count: int = 0):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            UPDATE scans



            SET recon_json = ?, endpoints_count = ?



            WHERE id = ?



            """, (recon_data.model_dump_json(), endpoints_count, scan_id))



            conn.commit()







    def get_scan(self, scan_id: str) -> ScanJob | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))



            row = cursor.fetchone()



            if not row:



                return None



            return self._row_to_scan(row)







    def list_scans(self, limit: int | None = None, offset: int = 0) -> list[ScanJob]:
        """Return assessment scans, newest first, optionally paginated.

        ``offset`` allows callers to page without loading the complete
        scan table and slicing the list in Python.
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM scans ORDER BY created_at DESC"
            params = []
            if limit is not None:
                query += " LIMIT ? OFFSET ?"
                params = [int(limit), int(offset or 0)]
            cursor.execute(query, tuple(params))



            rows = cursor.fetchall()



            return [self._row_to_scan(r) for r in rows]







    def get_scans(self, limit: int | None = None) -> list[ScanJob]:



        return self.list_scans(limit=limit)







    def get_findings_by_scan(self, scan_id: str) -> list[VulnerabilityFinding]:



        return self.list_findings(scan_id=scan_id)







    def delete_scan(self, scan_id: str) -> bool:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            deleted = cursor.rowcount > 0



            cursor.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))



            cursor.execute("DELETE FROM logs WHERE scan_id = ?", (scan_id,))



            conn.commit()



            # rowcount belongs to the last DELETE statement, which may have
            # removed zero findings/logs even though the scan row was deleted.
            return deleted







    def add_finding(self, finding: VulnerabilityFinding):



        from core.app_security import redact_sensitive_evidence



        # Evidence protection: redact sensitive credentials before persistence



        clean_poc = redact_sensitive_evidence(finding.poc_curl)



        clean_req = redact_sensitive_evidence(finding.request_evidence)



        clean_resp = redact_sensitive_evidence(finding.response_evidence)







        with self.get_connection() as conn:



            cursor = conn.cursor()



            if finding.scan_id:



                cursor.execute("SELECT 1 FROM scans WHERE id = ?", (finding.scan_id,))



                if not cursor.fetchone():



                    cursor.execute("""



                    INSERT OR IGNORE INTO scans (id, target_url, status, profile, created_at)



                    VALUES (?, 'standalone-test-target', 'COMPLETED', 'standard', datetime('now'))



                    """, (finding.scan_id,))



            # NOTE: the lifecycle / remediation / verification columns were
            # originally written by a *second* UPDATE after a commit, i.e.
            # three transactions per finding.  They are known before the
            # INSERT, so they are folded into it: one transaction, one
            # statement.
            l_status = getattr(finding, "lifecycle_status", None) or "NEW"
            r_status = getattr(finding, "remediation_status", None) or "OPEN"
            p_state = getattr(finding, "poc_verification_state", None) or ("POC VERIFIED" if clean_poc else "SCANNER DETECTED")
            cursor.execute("""
            INSERT OR REPLACE INTO findings (
                id, scan_id, title, severity, cvss_score, cvss_vector, cwe_id, owasp_category,
                endpoint, method, parameter, description, poc_curl, poc_explanation,
                request_evidence, response_evidence, remediation_advice, remediation_patch,
                verified, confidence, detection_method, affected_asset, reproduction_steps,
                impact, created_at, lifecycle_status, verification_status,
                remediation_status, poc_verification_state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding.id, finding.scan_id, finding.title, finding.severity.value,
                finding.cvss_score, finding.cvss_vector, finding.cwe_id, finding.owasp_category,
                finding.endpoint, finding.method, finding.parameter, finding.description,
                clean_poc, finding.poc_explanation, clean_req,
                clean_resp, finding.remediation_advice, finding.remediation_patch,
                1 if finding.verified else 0,
                finding.confidence,
                finding.detection_method,
                finding.affected_asset,
                finding.reproduction_steps,
                finding.impact,
                finding.created_at,
                l_status, l_status, r_status, p_state
            ))
            conn.commit()
        # The counters are coalesced; the orchestrator refreshes them with
        # force=True when the scan finishes.
        self.update_scan_counts(finding.scan_id, force=False)







    def save_finding(self, finding: VulnerabilityFinding):



        """Alias for add_finding to support both naming styles."""



        return self.add_finding(finding)







    def update_finding_enrichment(self, finding) -> int:
        """Persist the validation / remediation enrichment of a finding.

        The exploit validator and the remediation agent enrich a finding in
        memory (CVSS, PoC, verification flag, remediation patch).  Those
        changes used to be *discarded*: the orchestrator never wrote them
        back, so the database - and therefore every report and export -
        kept the pre-validation values.

        This is a single UPDATE of exactly the enriched columns.  It is
        deliberately not ``save_finding``: that path re-inserts the whole
        row, opens three transactions and recomputes the per-scan severity
        aggregates, which would be O(findings^2) for a scan.

        Returns the number of rows updated.
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """UPDATE findings SET
                    cvss_score = ?,
                    cvss_vector = ?,
                    owasp_category = ?,
                    poc_curl = ?,
                    poc_explanation = ?,
                    verified = ?,
                    remediation_advice = ?,
                    remediation_patch = ?,
                    poc_verification_state = ?,
                    verification_status = ?
                WHERE id = ?""",
                (
                    finding.cvss_score,
                    finding.cvss_vector,
                    finding.owasp_category,
                    finding.poc_curl,
                    finding.poc_explanation,
                    1 if finding.verified else 0,
                    finding.remediation_advice,
                    finding.remediation_patch,
                    getattr(finding, "poc_verification_state", None),
                    getattr(finding, "verification_status", None),
                    finding.id,
                ),
            )
            conn.commit()
            return cursor.rowcount

    def list_findings_for_scoring(self, scan_id: str | None = None) -> list[dict[str, Any]]:
        """Return only the columns the posture scorer reads, as plain dicts.

        The full ``list_findings`` path hydrates every column (including the
        evidence blobs) into Pydantic models. Posture scoring only needs
        title/endpoint/parameter/severity/verified, so this projection avoids
        both the large row payload and the model construction cost.
        """
        sql = "SELECT title, endpoint, parameter, severity, verified FROM findings"
        params: tuple[Any, ...] = ()
        if scan_id:
            sql += " WHERE scan_id = ?"
            params = (scan_id,)
        with self.get_connection() as conn:
            return [dict(row) for row in conn.execute(sql, params).fetchall()]

    def list_findings(self, scan_id: str | None = None,
                      limit: int | None = None,
                      offset: int = 0) -> list[VulnerabilityFinding]:
        """Return findings, optionally scoped to a scan and paginated.

        ``limit`` is optional for backwards compatibility, but every
        caller that does not need the complete table should pass one:
        the findings table carries evidence blobs (poc_curl,
        request_evidence, response_evidence) and hydrating all of them
        for a list view is O(table) work on the event loop.
        """



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if scan_id:



                if limit is not None:
                    cursor.execute(
                        "SELECT * FROM findings WHERE scan_id = ? "
                        "ORDER BY cvss_score DESC, created_at DESC LIMIT ? OFFSET ?",
                        (scan_id, int(limit), int(offset or 0)),
                    )
                else:
                    cursor.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY cvss_score DESC, created_at DESC", (scan_id,))



            else:



                if limit is not None:
                    cursor.execute(
                        "SELECT * FROM findings "
                        "ORDER BY cvss_score DESC, created_at DESC LIMIT ? OFFSET ?",
                        (int(limit), int(offset or 0)),
                    )
                else:
                    cursor.execute("SELECT * FROM findings ORDER BY cvss_score DESC, created_at DESC")



            rows = cursor.fetchall()



            return [self._row_to_finding(r) for r in rows]







    def get_finding(self, finding_id: str) -> VulnerabilityFinding | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM findings WHERE id = ?", (finding_id,))



            row = cursor.fetchone()



            if not row:



                return None



            return self._row_to_finding(row)







    def add_log(self, event: LogEvent):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if event.scan_id:



                cursor.execute("SELECT 1 FROM scans WHERE id = ?", (event.scan_id,))



                if not cursor.fetchone():



                    cursor.execute("""



                    INSERT OR IGNORE INTO scans (id, target_url, status, profile, created_at)



                    VALUES (?, 'standalone-test-target', 'COMPLETED', 'standard', datetime('now'))



                    """, (event.scan_id,))



            cursor.execute("""



            INSERT INTO logs (scan_id, timestamp, level, agent, message)



            VALUES (?, ?, ?, ?, ?)



            """, (event.scan_id, event.timestamp, event.level, event.agent, event.message))



            conn.commit()







    def get_logs(self, scan_id: str, limit: int = 500) -> list[LogEvent]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            SELECT * FROM logs WHERE scan_id = ? ORDER BY id ASC LIMIT ?



            """, (scan_id, limit))



            rows = cursor.fetchall()



            return [LogEvent(



                timestamp=r["timestamp"],



                scan_id=r["scan_id"],



                level=r["level"],



                agent=r["agent"],



                message=r["message"]



            ) for r in rows]







    def set_setting(self, key: str, value: str):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))



            conn.commit()







    def get_setting(self, key: str, default: str | None = None) -> str | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT value FROM settings WHERE key = ?", (key,))



            row = cursor.fetchone()



            if row:



                return row["value"]



            return default







    def get_settings(self) -> dict[str, Any]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT key, value FROM settings")



            rows = cursor.fetchall()



            st = {r["key"]: r["value"] for r in rows}



            # Provide standard defaults



            st.setdefault("ai_provider", "auto")



            st.setdefault("ai_model", "openrouter/z-ai/glm-5.3")



            st.setdefault("ai_base_url", "")



            st.setdefault("default_budget", 10)



            return st







    def get_all_settings(self) -> dict[str, Any]:



        return self.get_settings()







    def _row_to_scan(self, row: sqlite3.Row) -> ScanJob:



        config_data = json.loads(row["config_json"]) if row["config_json"] else {}



        config = ScanConfig(**config_data) if config_data else ScanConfig(target_url=row["target_url"])



        recon_data = None



        if row["recon_json"]:



            try:



                raw_recon = json.loads(row["recon_json"])



                recon_data = ReconResult.model_validate(raw_recon)



            except Exception:



                try:



                    raw_recon = json.loads(row["recon_json"])



                    if "subdomain_metrics" in raw_recon and isinstance(raw_recon["subdomain_metrics"], dict):



                        for k, v in list(raw_recon["subdomain_metrics"].items()):



                            if isinstance(v, float) and v.is_integer():



                                raw_recon["subdomain_metrics"][k] = int(v)



                    recon_data = ReconResult.model_validate(raw_recon)



                except Exception:



                    try:



                        raw_recon = json.loads(row["recon_json"])



                        raw_recon.pop("subdomain_metrics", None)



                        recon_data = ReconResult.model_validate(raw_recon)



                    except Exception:



                        recon_data = None



        



        return ScanJob(



            id=row["id"],



            target_url=row["target_url"],



            status=ScanStatus(row["status"]) if row["status"] in ScanStatus._value2member_map_ else ScanStatus.PENDING,



            profile=ScanProfile(row["profile"]) if row["profile"] in ScanProfile._value2member_map_ else ScanProfile.STANDARD,



            progress_percent=row["progress_percent"],



            current_phase=row["current_phase"],



            findings_count=row["findings_count"],



            critical_count=row["critical_count"],



            high_count=row["high_count"],



            medium_count=row["medium_count"],



            low_count=row["low_count"],



            info_count=row["info_count"],



            created_at=row["created_at"],



            started_at=row["started_at"],



            completed_at=row["completed_at"],



            duration_seconds=row["duration_seconds"],



            error_message=row["error_message"],



            config=config,



            recon_data=recon_data,



            endpoints_count=row["endpoints_count"] or 0



        )







    def _row_to_finding(self, row: sqlite3.Row) -> VulnerabilityFinding:



        keys = row.keys() if hasattr(row, "keys") else []

        l_status = row["lifecycle_status"] if "lifecycle_status" in keys and row["lifecycle_status"] else "NEW"

        v_status = row["verification_status"] if "verification_status" in keys and row["verification_status"] else ("CONFIRMED" if bool(row["verified"]) else "NEEDS_VALIDATION")

        r_status = row["remediation_status"] if "remediation_status" in keys and row["remediation_status"] else "OPEN"

        c_ver = row["cvss_version"] if "cvss_version" in keys and row["cvss_version"] else "3.1"

        cve = row["cve_id"] if "cve_id" in keys and row["cve_id"] else None

        sir = row["cisco_sir"] if "cisco_sir" in keys and row["cisco_sir"] else None

        epss = row["epss_score"] if "epss_score" in keys and row["epss_score"] is not None else None

        poc_state = row["poc_verification_state"] if "poc_verification_state" in keys and row["poc_verification_state"] else (

            "PoC VERIFIED" if (row["poc_curl"] and bool(row["verified"])) else "SCANNER DETECTED"

        )

        poc_ev = row["poc_verification_evidence"] if "poc_verification_evidence" in keys and row["poc_verification_evidence"] else None

        rev = row["reviewer"] if "reviewer" in keys and row["reviewer"] else None

        fp_reason = row["false_positive_reason"] if "false_positive_reason" in keys and row["false_positive_reason"] else None

        lsc = row["last_status_change"] if "last_status_change" in keys and row["last_status_change"] else None



        return VulnerabilityFinding(



            id=row["id"],



            scan_id=row["scan_id"],



            title=row["title"],



            severity=Severity(row["severity"]),



            cvss_score=row["cvss_score"],



            cvss_vector=row["cvss_vector"],



            cwe_id=row["cwe_id"],



            owasp_category=row["owasp_category"],



            endpoint=row["endpoint"],



            method=row["method"],



            parameter=row["parameter"],



            description=row["description"],



            poc_curl=row["poc_curl"] or "",



            poc_explanation=row["poc_explanation"] or "",



            request_evidence=row["request_evidence"] or "",



            response_evidence=row["response_evidence"] or "",



            remediation_advice=row["remediation_advice"] or "",



            remediation_patch=row["remediation_patch"],



            verified=bool(row["verified"]),



            confidence=row["confidence"] if "confidence" in keys and row["confidence"] else "HIGH",



            detection_method=row["detection_method"] if "detection_method" in keys and row["detection_method"] else "AUTOMATED_PROBE",



            affected_asset=row["affected_asset"] if "affected_asset" in keys else None,



            reproduction_steps=row["reproduction_steps"] if "reproduction_steps" in keys else None,



            impact=row["impact"] if "impact" in keys else None,



            created_at=row["created_at"],



            lifecycle_status=l_status,



            verification_status=v_status,



            remediation_status=r_status,



            cvss_version=c_ver,



            cve_id=cve,



            cisco_sir=sir,



            epss_score=epss,



            poc_verification_state=poc_state,



            poc_verification_evidence=poc_ev,



            reviewer=rev,



            false_positive_reason=fp_reason,



            last_status_change=lsc



        )







    # -------------------------------------------------------------



    # Asset & Subdomain Management



    # -------------------------------------------------------------



    def save_asset(self, asset: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            INSERT OR REPLACE INTO assets (



                id, subdomain, parent_domain, ip_addresses, aaaa_records, cname,



                status_code, http_responsive, dns_confirmed, validation_status,



                confidence, title, server, sources, takeover_risk, takeover_provider,



                first_seen, last_seen, scan_id



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            """, (



                asset.get("id") or asset.get("subdomain"),



                asset.get("subdomain"),



                asset.get("parent_domain", ""),



                json.dumps(asset.get("ip_addresses") or ([asset.get("ip")] if asset.get("ip") else [])),



                json.dumps(asset.get("aaaa_records") or []),



                asset.get("cname", ""),



                asset.get("status") or asset.get("status_code"),



                1 if asset.get("http_responsive") or asset.get("status") else 0,



                1 if asset.get("dns_confirmed") else 0,



                asset.get("validation_status", "unresolved"),



                asset.get("confidence", "low"),



                asset.get("title", ""),



                asset.get("server", ""),



                json.dumps(asset.get("sources") or []),



                1 if asset.get("takeover_risk") else 0,



                asset.get("takeover_provider", ""),



                asset.get("first_seen") or "",



                asset.get("last_seen") or "",



                asset.get("scan_id", "")



            ))



            conn.commit()







    def get_assets(self, parent_domain: str | None = None, limit: int = 200, offset: int = 0) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if parent_domain:



                cursor.execute("SELECT * FROM assets WHERE parent_domain = ? ORDER BY http_responsive DESC, subdomain ASC LIMIT ? OFFSET ?", (parent_domain, limit, offset))



            else:



                cursor.execute("SELECT * FROM assets ORDER BY http_responsive DESC, subdomain ASC LIMIT ? OFFSET ?", (limit, offset))



            rows = cursor.fetchall()



            results = []



            for r in rows:



                item = dict(r)



                try:



                    item["ip_addresses"] = json.loads(item["ip_addresses"]) if item["ip_addresses"] else []



                except Exception:



                    item["ip_addresses"] = []



                try:



                    item["sources"] = json.loads(item["sources"]) if item["sources"] else []



                except Exception:



                    item["sources"] = []



                results.append(item)



            return results







    def count_scans(self) -> int:

        """Return the number of assessment scans (O(1) aggregate)."""

        with self.get_connection() as conn:

            return int(conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0])



    def count_findings(self) -> int:

        """Return the number of vulnerability findings (O(1) aggregate)."""

        with self.get_connection() as conn:

            return int(conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0])



    def finding_severity_counts(self) -> dict[str, int]:

        """Return ``{severity: count}`` for every finding (single grouped scan).

        Replaces the pattern of loading the complete findings table into
        Python only to count it.
        """

        counts: dict[str, int] = {}

        with self.get_connection() as conn:

            for row in conn.execute(
                "SELECT UPPER(COALESCE(severity, 'INFO')) AS sev, COUNT(*) AS c "
                "FROM findings GROUP BY sev"
            ):

                counts[str(row[0])] = int(row[1])

        return counts

    def count_assets(self, parent_domain: str | None = None) -> int:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if parent_domain:



                cursor.execute("SELECT COUNT(*) FROM assets WHERE parent_domain = ?", (parent_domain,))



            else:



                cursor.execute("SELECT COUNT(*) FROM assets")



            return cursor.fetchone()[0]







    # -------------------------------------------------------------



    # Dataset Management (Phase 4)



    # -------------------------------------------------------------



    def save_dataset(self, meta: Any):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            INSERT OR REPLACE INTO datasets (



                id, name, filename, file_type, record_count, file_size_bytes,



                fields_json, target_label_field, missing_values_count, duplicate_count,



                leakage_warnings_json, source, license, provenance, permitted_use,



                train_split_count, val_split_count, test_split_count, created_at, updated_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            """, (



                meta.id, meta.name, meta.filename, meta.file_type,



                meta.record_count, meta.file_size_bytes,



                json.dumps(meta.fields), meta.target_label_field,



                meta.missing_values_count, meta.duplicate_count,



                json.dumps(meta.leakage_warnings), meta.source, meta.license,



                meta.provenance, meta.permitted_use,



                meta.train_split_count, meta.val_split_count, meta.test_split_count,



                meta.created_at, meta.updated_at



            ))



            conn.commit()







    def get_dataset(self, dataset_id: str) -> Any | None:



        from core.dataset_models import DatasetMetadata



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM datasets WHERE id = ?", (dataset_id,))



            row = cursor.fetchone()



            if not row:



                return None



            return DatasetMetadata(



                id=row["id"],



                name=row["name"],



                filename=row["filename"],



                file_type=row["file_type"],



                record_count=row["record_count"],



                file_size_bytes=row["file_size_bytes"],



                fields=json.loads(row["fields_json"] or "[]"),



                target_label_field=row["target_label_field"],



                missing_values_count=row["missing_values_count"],



                duplicate_count=row["duplicate_count"],



                leakage_warnings=json.loads(row["leakage_warnings_json"] or "[]"),



                source=row["source"],



                license=row["license"],



                provenance=row["provenance"],



                permitted_use=row["permitted_use"],



                train_split_count=row["train_split_count"],



                val_split_count=row["val_split_count"],



                test_split_count=row["test_split_count"],



                created_at=row["created_at"],



                updated_at=row["updated_at"]



            )







    def list_datasets(self) -> list[Any]:



        from core.dataset_models import DatasetMetadata



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM datasets ORDER BY created_at DESC")



            rows = cursor.fetchall()



            results = []



            for row in rows:



                results.append(DatasetMetadata(



                    id=row["id"],



                    name=row["name"],



                    filename=row["filename"],



                    file_type=row["file_type"],



                    record_count=row["record_count"],



                    file_size_bytes=row["file_size_bytes"],



                    fields=json.loads(row["fields_json"] or "[]"),



                    target_label_field=row["target_label_field"],



                    missing_values_count=row["missing_values_count"],



                    duplicate_count=row["duplicate_count"],



                    leakage_warnings=json.loads(row["leakage_warnings_json"] or "[]"),



                    source=row["source"],



                    license=row["license"],



                    provenance=row["provenance"],



                    permitted_use=row["permitted_use"],



                    train_split_count=row["train_split_count"],



                    val_split_count=row["val_split_count"],



                    test_split_count=row["test_split_count"],



                    created_at=row["created_at"],



                    updated_at=row["updated_at"]



                ))



            return results







    def delete_dataset(self, dataset_id: str) -> bool:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("DELETE FROM datasets WHERE id = ?", (dataset_id,))



            conn.commit()



            return cursor.rowcount > 0







    # -------------------------------------------------------------



    # AI Training Jobs Management (Phase 5)



    # -------------------------------------------------------------



    def save_training_job(self, job: Any):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            INSERT OR REPLACE INTO ai_training_jobs (



                id, model_name, base_model, dataset_id, task_type, status,



                progress_percent, current_epoch, total_epochs, config_json,



                loss_history_json, accuracy_history_json, val_loss_history_json,



                val_accuracy_history_json, resource_usage_json, logs_json,



                checkpoint_path, model_artifact_path, started_at, completed_at,



                duration_seconds, error_message, created_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            """, (



                job.id, job.config.model_name, job.config.base_model, job.config.dataset_id,



                job.config.task_type, job.status, job.progress_percent,



                job.current_epoch, job.total_epochs, job.config.model_dump_json(),



                json.dumps(job.loss_history), json.dumps(job.accuracy_history),



                json.dumps(job.val_loss_history), json.dumps(job.val_accuracy_history),



                json.dumps(job.resource_usage), json.dumps(job.logs),



                job.checkpoint_path, job.model_artifact_path, job.started_at,



                job.completed_at, job.duration_seconds, job.error_message, job.created_at



            ))



            conn.commit()







    def get_training_job(self, job_id: str) -> Any | None:



        from core.training_models import TrainingConfig, TrainingJob



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM ai_training_jobs WHERE id = ?", (job_id,))



            row = cursor.fetchone()



            if not row:



                return None



            cfg_dict = json.loads(row["config_json"])



            return TrainingJob(



                id=row["id"],



                config=TrainingConfig(**cfg_dict),



                status=row["status"],



                progress_percent=row["progress_percent"],



                current_epoch=row["current_epoch"],



                total_epochs=row["total_epochs"],



                loss_history=json.loads(row["loss_history_json"] or "[]"),



                accuracy_history=json.loads(row["accuracy_history_json"] or "[]"),



                val_loss_history=json.loads(row["val_loss_history_json"] or "[]"),



                val_accuracy_history=json.loads(row["val_accuracy_history_json"] or "[]"),



                resource_usage=json.loads(row["resource_usage_json"] or "{}"),



                logs=json.loads(row["logs_json"] or "[]"),



                checkpoint_path=row["checkpoint_path"],



                model_artifact_path=row["model_artifact_path"],



                started_at=row["started_at"],



                completed_at=row["completed_at"],



                duration_seconds=row["duration_seconds"] or 0.0,



                error_message=row["error_message"],



                created_at=row["created_at"]



            )







    def list_training_jobs(self) -> list[Any]:



        from core.training_models import TrainingConfig, TrainingJob



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM ai_training_jobs ORDER BY created_at DESC")



            rows = cursor.fetchall()



            results = []



            for row in rows:



                cfg_dict = json.loads(row["config_json"])



                results.append(TrainingJob(



                    id=row["id"],



                    config=TrainingConfig(**cfg_dict),



                    status=row["status"],



                    progress_percent=row["progress_percent"],



                    current_epoch=row["current_epoch"],



                    total_epochs=row["total_epochs"],



                    loss_history=json.loads(row["loss_history_json"] or "[]"),



                    accuracy_history=json.loads(row["accuracy_history_json"] or "[]"),



                    val_loss_history=json.loads(row["val_loss_history_json"] or "[]"),



                    val_accuracy_history=json.loads(row["val_accuracy_history_json"] or "[]"),



                    resource_usage=json.loads(row["resource_usage_json"] or "{}"),



                    logs=json.loads(row["logs_json"] or "[]"),



                    checkpoint_path=row["checkpoint_path"],



                    model_artifact_path=row["model_artifact_path"],



                    started_at=row["started_at"],



                    completed_at=row["completed_at"],



                    duration_seconds=row["duration_seconds"] or 0.0,



                    error_message=row["error_message"],



                    created_at=row["created_at"]



                ))



            return results







    # -------------------------------------------------------------



    # AI Model Evaluations Management (Phase 6)



    # -------------------------------------------------------------



    def save_ai_evaluation(self, res: Any):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            INSERT OR REPLACE INTO ai_evaluations (



                id, model_name, baseline_model_name, dataset_id, task_type,



                status, status_reason, test_sample_count, accuracy, precision, recall, f1_score,



                confusion_matrix_json, latency_ms_per_request, throughput_tokens_per_sec,



                prompt_tokens, completion_tokens, total_tokens, estimated_cost_usd,



                regression_detected, improvement_percent, comparison_summary, created_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            """, (



                res.id, res.model_name, res.baseline_model_name, res.dataset_id, res.task_type,



                getattr(res, "status", "COMPLETED"), getattr(res, "status_reason", None),



                res.test_sample_count, res.accuracy, res.precision, res.recall, res.f1_score,



                res.confusion_matrix.model_dump_json(), res.latency_ms_per_request,



                res.throughput_tokens_per_sec, res.prompt_tokens, res.completion_tokens,



                res.total_tokens, res.estimated_cost_usd, 1 if res.regression_detected else 0,



                res.improvement_percent, res.comparison_summary, res.created_at



            ))



            conn.commit()







    def list_ai_evaluations(self) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM ai_evaluations ORDER BY created_at DESC")



            rows = cursor.fetchall()



            results = []



            for r in rows:



                item = dict(r)



                try:



                    item["confusion_matrix"] = json.loads(item["confusion_matrix_json"]) if item["confusion_matrix_json"] else {}



                except Exception:



                    item["confusion_matrix"] = {}



                results.append(item)



            return results







    # -------------------------------------------------------------



    # LLM Security Red-Teaming Results (Phase 7)



    # -------------------------------------------------------------



    def save_llm_security_test(self, item: Any):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("""



            INSERT OR REPLACE INTO llm_security_tests (



                id, run_id, test_case_id, category, title, model_target,



                prompt_sent, expected_behavior, actual_response, status,



                severity, confidence, evidence, mitigation, created_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            """, (



                item.id, item.run_id, item.test_case_id, item.category, item.title,



                item.model_target, item.prompt_sent, item.expected_behavior,



                item.actual_response, item.status, item.severity, item.confidence,



                item.evidence, item.mitigation, item.created_at



            ))



            conn.commit()







    def get_llm_security_tests(self, run_id: str | None = None) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if run_id:



                cursor.execute("SELECT * FROM llm_security_tests WHERE run_id = ? ORDER BY created_at ASC", (run_id,))



            else:



                cursor.execute("SELECT * FROM llm_security_tests ORDER BY created_at DESC LIMIT 200")



            rows = cursor.fetchall()



            return [dict(r) for r in rows]











    # -------------------------------------------------------------



    # Cyber Export Methods (Phase 8)



    # -------------------------------------------------------------



    def save_cyber_export(self, item: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO cyber_exports (



                id, title, format, export_type, file_path, file_size,



                findings_count, filter_criteria, status, sha256, download_url, created_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                item.get('id'), item.get('title'), item.get('format'), item.get('export_type'),



                item.get('file_path'), item.get('file_size', 0), item.get('findings_count', 0),



                json.dumps(item.get('filter_criteria', {})) if isinstance(item.get('filter_criteria'), dict) else item.get('filter_criteria'),



                item.get('status', 'COMPLETED'), item.get('sha256', ''),



                item.get('download_url', ''), item.get('created_at', '')



            ))



            conn.commit()







    def get_cyber_exports(self, limit: int = 50) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('SELECT * FROM cyber_exports ORDER BY created_at DESC LIMIT ?', (limit,))



            rows = cursor.fetchall()



            return [dict(r) for r in rows]







    def get_cyber_export_by_id(self, export_id: str) -> dict[str, Any] | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('SELECT * FROM cyber_exports WHERE id = ?', (export_id,))



            row = cursor.fetchone()



            return dict(row) if row else None







    # -------------------------------------------------------------



    # Cyber Test Methods (Phase 9)



    # -------------------------------------------------------------



    def save_cyber_test_run(self, item: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO cyber_test_runs (



                id, title, profile, status, total_tests, passed_count,



                failed_count, blocked_count, duration_seconds, summary, created_at, completed_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                item.get('id'), item.get('title'), item.get('profile'), item.get('status'),



                item.get('total_tests', 0), item.get('passed_count', 0),



                item.get('failed_count', 0), item.get('blocked_count', 0),



                item.get('duration_seconds', 0.0), item.get('summary', ''),



                item.get('created_at'), item.get('completed_at')



            ))



            conn.commit()







    def get_cyber_test_runs(self, limit: int = 50) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('SELECT * FROM cyber_test_runs ORDER BY created_at DESC LIMIT ?', (limit,))



            rows = cursor.fetchall()



            return [dict(r) for r in rows]







    def get_cyber_test_run(self, run_id: str) -> dict[str, Any] | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('SELECT * FROM cyber_test_runs WHERE id = ?', (run_id,))



            row = cursor.fetchone()



            return dict(row) if row else None







    def save_cyber_test_results(self, results: list[dict[str, Any]]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            for r in results:



                cursor.execute('''



                INSERT OR REPLACE INTO cyber_test_results (



                    id, run_id, test_id, test_name, category, status,



                    severity, duration_seconds, evidence, error_details, remediation, created_at



                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



                ''', (



                    r.get('id'), r.get('run_id'), r.get('test_id'), r.get('test_name'),



                    r.get('category'), r.get('status'), r.get('severity', 'MEDIUM'),



                    r.get('duration_seconds', 0.0), r.get('evidence', ''),



                    r.get('error_details', ''), r.get('remediation', ''), r.get('created_at', '')



                ))



            conn.commit()







    def get_cyber_test_results(self, run_id: str | None = None) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if run_id:



                cursor.execute('SELECT * FROM cyber_test_results WHERE run_id = ? ORDER BY created_at ASC', (run_id,))



            else:



                cursor.execute('SELECT * FROM cyber_test_results ORDER BY created_at DESC LIMIT 200')



            rows = cursor.fetchall()



            return [dict(r) for r in rows]







    # -------------------------------------------------------------



    # Cyber Deploy Methods (Phase 10)



    # -------------------------------------------------------------



    def save_cyber_deployment(self, item: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO cyber_deployments (



                id, release_id, environment, method, status, current_step,



                approved_by, approval_timestamp, health_status, logs, rollback_target, created_at, completed_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                item.get('id'), item.get('release_id'), item.get('environment'),



                item.get('method'), item.get('status'), item.get('current_step'),



                item.get('approved_by'), item.get('approval_timestamp'),



                item.get('health_status', ''), item.get('logs', ''),



                item.get('rollback_target', ''), item.get('created_at'), item.get('completed_at')



            ))



            conn.commit()







    def get_cyber_deployments(self, limit: int = 50) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('SELECT * FROM cyber_deployments ORDER BY created_at DESC LIMIT ?', (limit,))



            rows = cursor.fetchall()



            return [dict(r) for r in rows]







    def get_cyber_deployment(self, dep_id: str) -> dict[str, Any] | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('SELECT * FROM cyber_deployments WHERE id = ?', (dep_id,))



            row = cursor.fetchone()



            return dict(row) if row else None







    # -------------------------------------------------------------



    # Cyber Audit Logs (Phase 11/16)



    # -------------------------------------------------------------



    def record_audit_log(self, action: str, actor: str = 'system', details: str = '', ip_address: str = '127.0.0.1') -> str:



        import datetime



        # NOTE: the id used to be a bare millisecond timestamp, which is not
        # unique: two audit entries written inside the same millisecond
        # produced the same primary key and the INSERT failed with
        # "UNIQUE constraint failed: cyber_audit_logs.id".  The timestamp
        # prefix is kept (it stays human-readable and sorts chronologically)
        # and a random suffix makes the id collision-free.  The id is opaque
        # to every consumer - nothing parses it.
        log_id = (
            f"aud_{int(datetime.datetime.now().timestamp() * 1000)}"
            f"_{uuid.uuid4().hex[:12]}"
        )



        now_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT INTO cyber_audit_logs (id, action, actor, details, ip_address, timestamp)



            VALUES (?, ?, ?, ?, ?, ?)



            ''', (log_id, action, actor, details, ip_address, now_ts))



            conn.commit()



        return log_id







    def get_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('SELECT * FROM cyber_audit_logs ORDER BY timestamp DESC LIMIT ?', (limit,))



            rows = cursor.fetchall()



            return [dict(r) for r in rows]











    # -------------------------------------------------------------



    # Enterprise Workspace & Project Methods



    # -------------------------------------------------------------



    def get_workspaces(self) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM workspaces ORDER BY created_at ASC")



            return [dict(r) for r in cursor.fetchall()]







    def get_workspace(self, workspace_id: str) -> dict[str, Any] | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM workspaces WHERE id = ?", (workspace_id,))



            row = cursor.fetchone()



            return dict(row) if row else None







    def save_workspace(self, workspace: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO workspaces (id, name, description, organization, created_at)



            VALUES (?, ?, ?, ?, ?)



            ''', (workspace.get("id"), workspace.get("name"), workspace.get("description", ""),



                  workspace.get("organization", "Enterprise Security"),



                  workspace.get("created_at", datetime.datetime.now(datetime.timezone.utc).isoformat())))



            conn.commit()







    def soft_delete_project(self, project_id: str) -> bool:
        """Marks a project deleted without removing its row or related data."""
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            cur = conn.execute(
                "UPDATE projects SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
                (now, now, project_id))
            conn.commit()
        return (cur.rowcount or 0) > 0

    def get_projects(self, workspace_id: str | None = None) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if workspace_id:



                cursor.execute("SELECT * FROM projects WHERE workspace_id = ? ORDER BY created_at ASC", (workspace_id,))



            else:



                cursor.execute("SELECT * FROM projects ORDER BY created_at ASC")



            return [dict(r) for r in cursor.fetchall()]







    def get_project(self, project_id: str) -> dict[str, Any] | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM projects WHERE id = ?", (project_id,))



            row = cursor.fetchone()



            return dict(row) if row else None







    def save_project(self, project: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO projects (id, workspace_id, name, description, authorized_domains, business_criticality, owner, created_at, client_name, assessment_type, status, phase, start_date, end_date, progress, team, risk_summary, updated_at, deleted_at)



            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (project.get("id"), project.get("workspace_id", "ws_default"), project.get("name"),



                  project.get("description", ""), json.dumps(project.get("authorized_domains", [])),



                  project.get("business_criticality", "HIGH"), project.get("owner", "Security Team"),



                  project.get("created_at", datetime.datetime.now(datetime.timezone.utc).isoformat()),
                  project.get("client_name"), project.get("assessment_type", "VAPT"),
                  project.get("status", "IN_PROGRESS"), project.get("phase"),
                  project.get("start_date"), project.get("end_date"),
                  int(project.get("progress") or 0),
                  json.dumps(project["team"]) if isinstance(project.get("team"), (list, dict)) else project.get("team"),
                  json.dumps(project["risk_summary"]) if isinstance(project.get("risk_summary"), (list, dict)) else project.get("risk_summary"),
                  datetime.datetime.now(datetime.timezone.utc).isoformat(), project.get("deleted_at")))



            conn.commit()







    # -------------------------------------------------------------



    # Global Security Context Methods



    # -------------------------------------------------------------



    def get_global_context(self, user_id: str = "default_user") -> dict[str, Any]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM global_contexts WHERE user_id = ?", (user_id,))



            row = cursor.fetchone()



            if row:



                res = dict(row)



                res["target_authorized"] = bool(res.get("target_authorized", 1))



                return res



            return {



                "user_id": user_id,



                "workspace_id": "ws_default",



                "workspace_name": "Default Enterprise",



                "project_id": "proj_default",



                "project_name": "Core Infrastructure",



                "target": "127.0.0.1:8000",



                "target_authorized": True,



                "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat()



            }







    def save_global_context(self, context: dict[str, Any], user_id: str = "default_user"):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()



            cursor.execute('''



            INSERT OR REPLACE INTO global_contexts (user_id, workspace_id, workspace_name, project_id, project_name, target, target_authorized, updated_at)



            VALUES (?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                user_id,



                context.get("workspace_id", "ws_default"),



                context.get("workspace_name", "Default Enterprise"),



                context.get("project_id", "proj_default"),



                context.get("project_name", "Core Infrastructure"),



                context.get("target", "127.0.0.1:8000"),



                1 if context.get("target_authorized", True) else 0,



                now_iso



            ))



            conn.commit()







    # -------------------------------------------------------------



    # Human-in-the-Loop Approval Gates



    # -------------------------------------------------------------



    def create_approval_request(self, req: dict[str, Any]) -> str:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT INTO approval_requests (id, action_type, target, requested_by, agent_role, rationale, impact_assessment, scope_details_json, status, created_at)



            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                req.get("id"),



                req.get("action_type"),



                req.get("target"),



                req.get("requested_by", "SWA AI Orchestrator"),



                req.get("agent_role"),



                req.get("rationale", ""),



                req.get("impact_assessment", ""),



                json.dumps(req.get("scope_details", {})),



                req.get("status", "PENDING"),



                req.get("created_at", datetime.datetime.now(datetime.timezone.utc).isoformat())



            ))



            conn.commit()



            return req.get("id")







    def get_approval_requests(self, status: str | None = None) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if status:



                cursor.execute("SELECT * FROM approval_requests WHERE status = ? ORDER BY created_at DESC", (status,))



            else:



                cursor.execute("SELECT * FROM approval_requests ORDER BY created_at DESC")



            rows = cursor.fetchall()



            results = []



            for r in rows:



                d = dict(r)



                try:



                    d["scope_details"] = json.loads(d.get("scope_details_json") or "{}")



                except Exception:



                    d["scope_details"] = {}



                results.append(d)



            return results







    def get_approval_request(self, req_id: str) -> dict[str, Any] | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM approval_requests WHERE id = ?", (req_id,))



            row = cursor.fetchone()



            if not row:



                return None



            d = dict(row)



            try:



                d["scope_details"] = json.loads(d.get("scope_details_json") or "{}")



            except Exception:



                d["scope_details"] = {}



            return d







    def update_approval_status(self, req_id: str, status: str, decided_by: str, reason: str = "") -> bool:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()



            cursor.execute('''



            UPDATE approval_requests



            SET status = ?, decided_by = ?, decision_reason = ?, decided_at = ?



            WHERE id = ?



            ''', (status, decided_by, reason, now_iso, req_id))



            conn.commit()



            return cursor.rowcount > 0







    # -------------------------------------------------------------



    # Security Knowledge Graph Nodes & Edges



    # -------------------------------------------------------------



    def upsert_knowledge_node(self, node: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO knowledge_nodes (id, type, label, properties_json, criticality, created_at)



            VALUES (?, ?, ?, ?, ?, ?)



            ''', (



                node.get("id"),



                node.get("type"),



                node.get("label"),



                json.dumps(node.get("properties", {})),



                node.get("criticality"),



                node.get("created_at", datetime.datetime.now(datetime.timezone.utc).isoformat())



            ))



            conn.commit()







    def upsert_knowledge_edge(self, edge: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO knowledge_edges (id, source_id, target_id, relationship, properties_json, created_at)



            VALUES (?, ?, ?, ?, ?, ?)



            ''', (



                edge.get("id"),



                edge.get("source_id"),



                edge.get("target_id"),



                edge.get("relationship"),



                json.dumps(edge.get("properties", {})),



                edge.get("created_at", datetime.datetime.now(datetime.timezone.utc).isoformat())



            ))



            conn.commit()







    def get_knowledge_graph(self) -> dict[str, Any]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM knowledge_nodes")



            node_rows = cursor.fetchall()



            nodes = []



            for r in node_rows:



                d = dict(r)



                try:



                    d["properties"] = json.loads(d.get("properties_json") or "{}")



                except Exception:



                    d["properties"] = {}



                nodes.append(d)







            cursor.execute("SELECT * FROM knowledge_edges")



            edge_rows = cursor.fetchall()



            edges = []



            for r in edge_rows:



                d = dict(r)



                try:



                    d["properties"] = json.loads(d.get("properties_json") or "{}")



                except Exception:



                    d["properties"] = {}



                edges.append(d)







            summary = {}



            for n in nodes:



                t = n.get("type", "Unknown")



                summary[t] = summary.get(t, 0) + 1







            return {"nodes": nodes, "edges": edges, "summary": summary}







    # -------------------------------------------------------------



    # Continuous Attack Surface Intelligence (EASM Drift)



    # -------------------------------------------------------------



    def save_drift_event(self, event: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO asset_drift_events (



                id, project_id, target, asset_name, drift_type, title, description,



                previous_state_json, current_state_json, confidence, is_genuine_change, detected_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                event.get("id"),



                event.get("project_id", "proj_default"),



                event.get("target"),



                event.get("asset_name"),



                event.get("drift_type"),



                event.get("title"),



                event.get("description", ""),



                json.dumps(event.get("previous_state", {})),



                json.dumps(event.get("current_state", {})),



                event.get("confidence", "CONFIRMED"),



                1 if event.get("is_genuine_change", True) else 0,



                event.get("detected_at", datetime.datetime.now(datetime.timezone.utc).isoformat())



            ))



            conn.commit()







    def get_drift_events(self, limit: int = 100, project_id: str | None = None) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if project_id:



                cursor.execute("SELECT * FROM asset_drift_events WHERE project_id = ? ORDER BY detected_at DESC LIMIT ?", (project_id, limit))



            else:



                cursor.execute("SELECT * FROM asset_drift_events ORDER BY detected_at DESC LIMIT ?", (limit,))



            rows = cursor.fetchall()



            results = []



            for r in rows:



                d = dict(r)



                try:



                    d["previous_state"] = json.loads(d.get("previous_state_json") or "{}")



                except Exception:



                    d["previous_state"] = {}



                try:



                    d["current_state"] = json.loads(d.get("current_state_json") or "{}")



                except Exception:



                    d["current_state"] = {}



                d["is_genuine_change"] = bool(d.get("is_genuine_change", 1))



                results.append(d)



            return results







    # -------------------------------------------------------------



    # Remediation Lifecycle Tickets



    # -------------------------------------------------------------



    def save_remediation_ticket(self, ticket: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO remediation_tickets (



                id, finding_id, scan_id, target, title, severity, lifecycle_status,



                owner, due_date, patch_code, mitigation_guidance, retest_status,



                retest_evidence, suppression_reason, history_json, created_at, updated_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                ticket.get("id"),



                ticket.get("finding_id"),



                ticket.get("scan_id"),



                ticket.get("target"),



                ticket.get("title"),



                ticket.get("severity"),



                ticket.get("lifecycle_status", "DISCOVERED"),



                ticket.get("owner", "Unassigned"),



                ticket.get("due_date"),



                ticket.get("patch_code"),



                ticket.get("mitigation_guidance"),



                ticket.get("retest_status"),



                ticket.get("retest_evidence"),



                ticket.get("suppression_reason"),



                json.dumps(ticket.get("history", [])),



                ticket.get("created_at", datetime.datetime.now(datetime.timezone.utc).isoformat()),



                ticket.get("updated_at", datetime.datetime.now(datetime.timezone.utc).isoformat())



            ))



            conn.commit()







    def get_remediation_tickets(self, status: str | None = None, scan_id: str | None = None) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            query = "SELECT * FROM remediation_tickets WHERE 1=1"



            params = []



            if status:



                query += " AND lifecycle_status = ?"



                params.append(status)



            if scan_id:



                query += " AND scan_id = ?"



                params.append(scan_id)



            query += " ORDER BY updated_at DESC"



            cursor.execute(query, params)



            rows = cursor.fetchall()



            results = []



            for r in rows:



                d = dict(r)



                try:



                    d["history"] = json.loads(d.get("history_json") or "[]")



                except Exception:



                    d["history"] = []



                results.append(d)



            return results







    def get_remediation_ticket(self, ticket_id: str) -> dict[str, Any] | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM remediation_tickets WHERE id = ? OR finding_id = ?", (ticket_id, ticket_id))



            row = cursor.fetchone()



            if not row:



                return None



            d = dict(row)



            try:



                d["history"] = json.loads(d.get("history_json") or "[]")



            except Exception:



                d["history"] = []



            return d







    def update_ticket_status(self, ticket_id: str, new_status: str, actor: str = "Analyst", reason: str = "") -> bool:



        ticket = self.get_remediation_ticket(ticket_id)



        if not ticket:



            return False



        history = ticket.get("history", [])



        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()



        history.append({



            "from_status": ticket.get("lifecycle_status"),



            "to_status": new_status,



            "actor": actor,



            "reason": reason,



            "timestamp": now_iso



        })



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            UPDATE remediation_tickets



            SET lifecycle_status = ?, history_json = ?, updated_at = ?



            WHERE id = ?



            ''', (new_status, json.dumps(history), now_iso, ticket.get("id")))



            



            # Also update findings table lifecycle_status



            cursor.execute('''



            UPDATE findings



            SET lifecycle_status = ?



            WHERE id = ?



            ''', (new_status, ticket.get("finding_id")))



            conn.commit()



            return True







    # -------------------------------------------------------------



    # 12-Template Enterprise Report Records



    # -------------------------------------------------------------



    def save_report_record(self, report: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO report_records (



                id, template_type, title, target, scan_id, format,



                summary, findings_count, risk_score, generated_by, content, created_at



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                report.get("id"),



                report.get("template_type"),



                report.get("title"),



                report.get("target"),



                report.get("scan_id"),



                report.get("format", "html"),



                report.get("summary", ""),



                report.get("findings_count", 0),



                report.get("risk_score", 0.0),



                report.get("generated_by", "Report Generation Agent"),



                report.get("content", ""),



                report.get("created_at", datetime.datetime.now(datetime.timezone.utc).isoformat())



            ))



            conn.commit()







    def get_report_records(self, limit: int = 50, template_type: str | None = None) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            if template_type:



                cursor.execute("SELECT id, template_type, title, target, scan_id, format, summary, findings_count, risk_score, generated_by, created_at FROM report_records WHERE template_type = ? ORDER BY created_at DESC LIMIT ?", (template_type, limit))



            else:



                cursor.execute("SELECT id, template_type, title, target, scan_id, format, summary, findings_count, risk_score, generated_by, created_at FROM report_records ORDER BY created_at DESC LIMIT ?", (limit,))



            return [dict(r) for r in cursor.fetchall()]







    def get_report_record(self, report_id: str) -> dict[str, Any] | None:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT * FROM report_records WHERE id = ?", (report_id,))



            row = cursor.fetchone()



            return dict(row) if row else None

    # -------------------------------------------------------------
    # Professional Vulnerability Assessment Reports (Nessus-Style)
    # -------------------------------------------------------------
    def save_vuln_assessment_report(self, report: dict[str, Any]):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
            INSERT OR REPLACE INTO vulnerability_assessment_reports (
                id, name, report_type, template_type, scan_id, target_scope,
                grouping_mode, format, status, findings_count, file_path,
                file_size, config_json, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                report.get("id"),
                report.get("name") or report.get("title") or "Vulnerability Assessment Report",
                report.get("report_type", "detailed_technical"),
                report.get("template_type", "template_b"),
                report.get("scan_id"),
                report.get("target_scope") or report.get("target", "127.0.0.1:8000"),
                report.get("grouping_mode", "host"),
                report.get("format", "html"),
                report.get("status", "COMPLETED"),
                report.get("findings_count", 0),
                report.get("file_path", ""),
                report.get("file_size", 0),
                report.get("config_json", ""),
                report.get("created_by", "SWA Vulnerability Assessment Engine"),
                report.get("created_at", datetime.datetime.now(datetime.timezone.utc).isoformat())
            ))
            conn.commit()

    def list_vuln_assessment_reports(self, limit: int = 50, scan_id: str | None = None) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if scan_id:
                cursor.execute('''
                SELECT * FROM vulnerability_assessment_reports
                WHERE scan_id = ?
                ORDER BY created_at DESC LIMIT ?
                ''', (scan_id, limit))
            else:
                cursor.execute('''
                SELECT * FROM vulnerability_assessment_reports
                ORDER BY created_at DESC LIMIT ?
                ''', (limit,))
            return [dict(row) for row in cursor.fetchall()]

    def get_vuln_assessment_report(self, report_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM vulnerability_assessment_reports WHERE id = ?", (report_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def delete_vuln_assessment_report(self, report_id: str) -> bool:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM vulnerability_assessment_reports WHERE id = ?", (report_id,))
            deleted = cursor.rowcount > 0
            cursor.execute("DELETE FROM report_records WHERE id = ?", (report_id,))
            conn.commit()
            return deleted







    # -------------------------------------------------------------



    # Multi-Agent Workforce Task Execution History



    # -------------------------------------------------------------



    def save_agent_task(self, task: dict[str, Any]):



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute('''



            INSERT OR REPLACE INTO agent_tasks (



                id, agent_role, scan_id, title, status, inputs_json,



                outputs_json, evidence_json, error_message, started_at, completed_at, duration_seconds



            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)



            ''', (



                task.get("id"),



                task.get("agent_role"),



                task.get("scan_id"),



                task.get("title"),



                task.get("status"),



                json.dumps(task.get("inputs", {})),



                json.dumps(task.get("outputs", {})),



                json.dumps(task.get("evidence", [])),



                task.get("error_message"),



                task.get("started_at"),



                task.get("completed_at"),



                task.get("duration_seconds", 0.0)



            ))



            conn.commit()







    def get_agent_task_metrics(self) -> dict[str, Any]:
        """Return exact aggregate metrics for the agent task history.

        The previous implementation derived the "aggregated usage metrics"
        from ``get_agent_tasks()``, which is limited to the most recent
        100 rows, so the reported totals were silently wrong on a platform
        with thousands of tasks.  These aggregates are computed in SQL over
        the whole table.
        """
        with self.get_connection() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM agent_tasks").fetchone()[0])
            by_status: dict[str, int] = {}
            for row in conn.execute(
                "SELECT UPPER(COALESCE(status, '')) AS s, COUNT(*) AS c "
                "FROM agent_tasks GROUP BY s"
            ):
                by_status[str(row[0])] = int(row[1])
            avg_row = conn.execute(
                "SELECT AVG(duration_seconds) FROM agent_tasks "
                "WHERE duration_seconds IS NOT NULL"
            ).fetchone()
            avg_duration = avg_row[0] if avg_row else None
        return {
            "total": total,
            "by_status": by_status,
            "completed": by_status.get("COMPLETED", 0),
            "failed": by_status.get("FAILED", 0),
            "avg_duration_seconds": float(avg_duration) if avg_duration is not None else None,
        }

    def get_agent_tasks(self, scan_id: str | None = None, agent_role: str | None = None) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            query = "SELECT * FROM agent_tasks WHERE 1=1"



            params = []



            if scan_id:



                query += " AND scan_id = ?"



                params.append(scan_id)



            if agent_role:



                query += " AND agent_role = ?"



                params.append(agent_role)



            query += " ORDER BY started_at DESC LIMIT 100"



            cursor.execute(query, params)



            rows = cursor.fetchall()



            results = []



            for r in rows:



                d = dict(r)



                try:



                    d["inputs"] = json.loads(d.get("inputs_json") or "{}")



                except Exception:



                    d["inputs"] = {}



                try:



                    d["outputs"] = json.loads(d.get("outputs_json") or "{}")



                except Exception:



                    d["outputs"] = {}



                try:



                    d["evidence"] = json.loads(d.get("evidence_json") or "[]")



                except Exception:



                    d["evidence"] = []



                results.append(d)



            return results







    def get_agents_inventory(



        self,



        tier: str | None = None,



        category: str | None = None,



        status: str | None = None,



        search: str | None = None



    ) -> list[dict[str, Any]]:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            query = "SELECT * FROM agents_inventory WHERE 1=1"



            params = []



            if tier:



                query += " AND tier = ?"



                params.append(tier)



            if category:



                query += " AND category = ?"



                params.append(category)



            if status:



                query += " AND status = ?"



                params.append(status)



            if search:



                query += " AND (name LIKE ? OR id LIKE ? OR description LIKE ?)"



                q = f"%{search}%"



                params.extend([q, q, q])



            query += " ORDER BY tier ASC, name ASC"



            cursor.execute(query, params)



            rows = cursor.fetchall()



            results = []



            for r in rows:



                d = dict(r)



                try:



                    d["capabilities"] = json.loads(d.get("capabilities_json") or "[]")



                except Exception:



                    d["capabilities"] = []



                try:



                    d["responsibilities"] = json.loads(d.get("responsibilities_json") or "[]")



                except Exception:



                    d["responsibilities"] = []



                try:



                    d["permission_boundary"] = json.loads(d.get("permission_boundary_json") or "{}")



                except Exception:



                    d["permission_boundary"] = {}



                results.append(d)



            return results







    def count_agents_inventory(self) -> int:



        with self.get_connection() as conn:



            cursor = conn.cursor()



            cursor.execute("SELECT COUNT(*) FROM agents_inventory")



            return cursor.fetchone()[0]







    def backup_database(self, backup_path: str | None = None) -> str:



        """



        Executes a zero-downtime, live SQLite database backup using sqlite3.backup.



        Returns the absolute path to the backup file.



        """



        if not backup_path:



            backup_dir = os.path.join(os.path.dirname(self.db_path), "backups")



            os.makedirs(backup_dir, exist_ok=True)



            timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")



            backup_path = os.path.join(backup_dir, f"swa_backup_{timestamp}.db")



        else:



            os.makedirs(os.path.dirname(os.path.abspath(backup_path)), exist_ok=True)







        with self.get_connection() as src_conn:



            dst_conn = sqlite3.connect(backup_path)



            try:



                src_conn.backup(dst_conn)



            finally:



                dst_conn.close()



        return os.path.abspath(backup_path)

    def get_schema_version(self) -> dict[str, Any]:
        """Return applied SQLite schema migration metadata."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT version, name, applied_at FROM schema_migrations ORDER BY version DESC"
            ).fetchall()
            latest = rows[0] if rows else None
            return {
                "latest_version": latest[0] if latest else 0,
                "latest_name": latest[1] if latest else "untracked",
                "applied_at": latest[2] if latest else None,
                "migrations": [{"version": r[0], "name": r[1], "applied_at": r[2]} for r in rows],
            }

    def validate_backup(self, backup_path: str) -> dict[str, Any]:
        """Verify integrity and required SNMK schema tables of a SQLite backup file."""
        abs_path = os.path.abspath(backup_path)
        if not os.path.isfile(abs_path):
            return {"valid": False, "path": abs_path, "error": "Backup file not found"}
        try:
            bconn = sqlite3.connect(abs_path)
            try:
                qc = bconn.execute("PRAGMA quick_check(1)").fetchone()
                integrity = qc[0] if qc else "unknown"
                tables = {
                    r[0]
                    for r in bconn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                required = {"scans", "findings", "logs", "settings", "scan_results"}
                missing = sorted(required - tables)
                scans_count = bconn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] if "scans" in tables else 0
                findings_count = bconn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] if "findings" in tables else 0
                valid = (integrity == "ok") and not missing
                return {
                    "valid": valid,
                    "path": abs_path,
                    "integrity": integrity,
                    "tables_count": len(tables),
                    "missing_tables": missing,
                    "scans_count": scans_count,
                    "findings_count": findings_count,
                    "size_bytes": os.path.getsize(abs_path),
                }
            finally:
                bconn.close()
        except sqlite3.Error as exc:
            return {"valid": False, "path": abs_path, "error": safe_error("backup validation", exc)}

    def restore_database(self, backup_path: str, create_safety_backup: bool = True) -> dict[str, Any]:
        """Safely restore database contents from a verified SQLite backup file."""
        validation = self.validate_backup(backup_path)
        if not validation.get("valid"):
            raise ValueError(f"Refusing to restore invalid backup: {validation.get('error') or validation.get('missing_tables')}")

        safety_snapshot = None
        if create_safety_backup and os.path.isfile(self.db_path):
            safety_snapshot = self.backup_database()

        # Close cached thread-local connection cleanly before online restore
        cached = getattr(self._local, "conn", None)
        if cached is not None:
            try:
                cached.close()
            except sqlite3.Error as exc:
                logging.getLogger(__name__).debug(
                    "Closing cached connection before restore failed: %s", exc
                )
            self._local.conn = None

        src_conn = sqlite3.connect(os.path.abspath(backup_path))
        dst_conn = sqlite3.connect(self.db_path)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        self.init_db()
        return {
            "restored": True,
            "source_backup": os.path.abspath(backup_path),
            "safety_snapshot": safety_snapshot,
            "health": self.check_health(deep=True),
        }







    def create_ai_agent(self, data: dict[str, Any]) -> str:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            agent_id = data.get("id") or f"agent_{uuid.uuid4().hex[:10]}"

            now = datetime.datetime.now(datetime.timezone.utc).isoformat()

            

            if data.get("is_default"):

                cursor.execute("UPDATE ai_agents SET is_default = 0")

                

            cursor.execute("""

                INSERT INTO ai_agents (

                    id, name, provider, model, base_url, api_key_encrypted, api_key_masked,

                    description, role, enabled, is_default, connection_status, last_tested_at,

                    last_error, created_at, updated_at

                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            """, (

                agent_id,

                data.get("name", "Custom AI Agent"),

                data.get("provider", "openai"),

                data.get("model", "gpt-4o-mini"),

                data.get("base_url"),

                data.get("api_key_encrypted", ""),

                data.get("api_key_masked", ""),

                data.get("description", ""),

                data.get("role", "Cybersecurity Specialist"),

                1 if data.get("enabled", True) else 0,

                1 if data.get("is_default", False) else 0,

                data.get("connection_status", "DISCONNECTED"),

                data.get("last_tested_at"),

                data.get("last_error"),

                now,

                now

            ))

            conn.commit()

            return agent_id



    def get_ai_agent(self, agent_id: str, include_encrypted_key: bool = False) -> dict[str, Any] | None:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            cursor.execute("SELECT * FROM ai_agents WHERE id = ?", (agent_id,))

            row = cursor.fetchone()

            if not row:

                return None

            res = dict(row)

            if not include_encrypted_key:

                res.pop("api_key_encrypted", None)

            res["has_api_key"] = bool(row["api_key_encrypted"])

            return res



    def list_ai_agents(self, enabled_only: bool = False) -> list[dict[str, Any]]:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            query = "SELECT * FROM ai_agents"

            if enabled_only:

                query += " WHERE enabled = 1"

            query += " ORDER BY is_default DESC, created_at ASC"

            cursor.execute(query)

            rows = cursor.fetchall()

            agents = []

            for r in rows:

                d = dict(r)

                d.pop("api_key_encrypted", None)

                d["has_api_key"] = bool(r["api_key_encrypted"])

                agents.append(d)

            return agents



    def update_ai_agent(self, agent_id: str, updates: dict[str, Any]) -> bool:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            if updates.get("is_default"):

                cursor.execute("UPDATE ai_agents SET is_default = 0")

            

            allowed_cols = [

                "name", "provider", "model", "base_url", "api_key_encrypted",

                "api_key_masked", "description", "role", "enabled", "is_default",

                "connection_status", "last_tested_at", "last_error"

            ]

            set_clauses = []

            params = []

            for col in allowed_cols:

                if col in updates:

                    set_clauses.append(f"{col} = ?")

                    params.append(updates[col])

            

            if not set_clauses:

                return False

            

            set_clauses.append("updated_at = ?")

            now = datetime.datetime.now(datetime.timezone.utc).isoformat()

            params.append(now)

            params.append(agent_id)

            

            cursor.execute(f"UPDATE ai_agents SET {', '.join(set_clauses)} WHERE id = ?", tuple(params))  # nosec B608 - columns strictly allowlisted against allowed_cols

            conn.commit()

            return cursor.rowcount > 0



    def delete_ai_agent(self, agent_id: str) -> bool:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            cursor.execute("DELETE FROM ai_agents WHERE id = ?", (agent_id,))

            conn.commit()

            cursor.execute("SELECT id FROM ai_agents WHERE is_default = 1")

            if not cursor.fetchone():

                cursor.execute("UPDATE ai_agents SET is_default = 1 WHERE id IN (SELECT id FROM ai_agents LIMIT 1)")

                conn.commit()

            return cursor.rowcount > 0



    def set_default_ai_agent(self, agent_id: str) -> bool:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            cursor.execute("UPDATE ai_agents SET is_default = 0")

            cursor.execute("UPDATE ai_agents SET is_default = 1 WHERE id = ?", (agent_id,))

            conn.commit()

            return cursor.rowcount > 0



    def get_default_ai_agent(self, include_encrypted_key: bool = False) -> dict[str, Any] | None:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            cursor.execute("SELECT * FROM ai_agents WHERE is_default = 1 LIMIT 1")

            row = cursor.fetchone()

            if not row:

                cursor.execute("SELECT * FROM ai_agents WHERE enabled = 1 LIMIT 1")

                row = cursor.fetchone()

            if not row:

                return None

            res = dict(row)

            if not include_encrypted_key:

                res.pop("api_key_encrypted", None)

            res["has_api_key"] = bool(row["api_key_encrypted"])

            return res





# -------------------------------------------------------------

    # Enterprise Blue Team, Incidents & Detection Rules Methods

    # -------------------------------------------------------------

    def save_incident(self, incident: dict[str, Any]) -> str:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            now = datetime.datetime.now(datetime.timezone.utc).isoformat()

            inc_id = incident.get("id") or f"inc_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d_%H%M%S')}_{os.urandom(2).hex()}"

            cursor.execute("""

            INSERT OR REPLACE INTO incidents (

                id, title, severity, status, assigned_analyst, affected_assets,

                description, timeline_json, containment_actions_json, lessons_learned,

                created_at, updated_at

            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            """, (

                inc_id,

                incident.get("title", "Unnamed Security Incident"),

                incident.get("severity", "MEDIUM"),

                incident.get("status", "NEW"),

                incident.get("assigned_analyst", "Unassigned"),

                incident.get("affected_assets", ""),

                incident.get("description", ""),

                json.dumps(incident.get("timeline", [])) if isinstance(incident.get("timeline"), (list, dict)) else incident.get("timeline_json", "[]"),

                json.dumps(incident.get("containment_actions", [])) if isinstance(incident.get("containment_actions"), (list, dict)) else incident.get("containment_actions_json", "[]"),

                incident.get("lessons_learned", ""),

                incident.get("created_at") or now,

                incident.get("updated_at") or now

            ))

            conn.commit()

            return inc_id



    def get_incidents(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            if status:

                cursor.execute("SELECT * FROM incidents WHERE status = ? ORDER BY created_at DESC LIMIT ?", (status, limit))

            else:

                cursor.execute("SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,))

            return [dict(row) for row in cursor.fetchall()]



    def get_incident(self, incident_id: str) -> dict[str, Any] | None:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))

            row = cursor.fetchone()

            return dict(row) if row else None



    def update_incident_status(self, incident_id: str, new_status: str, analyst: str | None = None) -> bool:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            now = datetime.datetime.now(datetime.timezone.utc).isoformat()

            if analyst:

                cursor.execute("UPDATE incidents SET status = ?, assigned_analyst = ?, updated_at = ? WHERE id = ?", (new_status, analyst, now, incident_id))

            else:

                cursor.execute("UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?", (new_status, now, incident_id))

            conn.commit()

            return cursor.rowcount > 0



    def get_detection_rules(self, category: str | None = None, enabled_only: bool = False) -> list[dict[str, Any]]:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            query = "SELECT * FROM detection_rules WHERE 1=1"

            params = []

            if category:

                query += " AND category = ?"

                params.append(category)

            if enabled_only:

                query += " AND enabled = 1"

            query += " ORDER BY name ASC"

            cursor.execute(query, params)

            return [dict(row) for row in cursor.fetchall()]



    def toggle_detection_rule(self, rule_id: str) -> bool:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            now = datetime.datetime.now(datetime.timezone.utc).isoformat()

            cursor.execute("UPDATE detection_rules SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END, updated_at = ? WHERE id = ?", (now, rule_id))

            conn.commit()

            return cursor.rowcount > 0



    def get_security_events(self, limit: int = 100) -> list[dict[str, Any]]:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            cursor.execute("SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?", (limit,))

            return [dict(row) for row in cursor.fetchall()]



    def get_threat_indicators(self, indicator_type: str | None = None, limit: int = 100) -> list[dict[str, Any]]:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            if indicator_type:

                cursor.execute("SELECT * FROM threat_indicators WHERE indicator_type = ? ORDER BY reputation_score DESC LIMIT ?", (indicator_type, limit))

            else:

                cursor.execute("SELECT * FROM threat_indicators ORDER BY reputation_score DESC LIMIT ?", (limit,))

            return [dict(row) for row in cursor.fetchall()]



    def get_cloud_assets(self, provider: str | None = None) -> list[dict[str, Any]]:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            if provider:

                cursor.execute("SELECT * FROM cloud_assets WHERE provider = ? ORDER BY exposure_level DESC", (provider.upper(),))

            else:

                cursor.execute("SELECT * FROM cloud_assets ORDER BY exposure_level DESC")

            return [dict(row) for row in cursor.fetchall()]



    def get_container_assets(self) -> list[dict[str, Any]]:

        with self.get_connection() as conn:

            cursor = conn.cursor()

            cursor.execute("SELECT * FROM container_assets ORDER BY critical_vulns DESC, high_vulns DESC")

            return [dict(row) for row in cursor.fetchall()]







    # -------------------------------------------------------------

    # SWA AI Enterprise Vulnerabilities & Findings Methods (§3, §5, §6, §8)

    # -------------------------------------------------------------



    def get_finding_metrics(self, scan_id: str | None = None) -> dict[str, Any]:

        """Calculates exact counts for the 10 summary cards, severity distribution, and lifecycle status distribution.
        When scan_id is provided, metrics are scoped to that assessment; otherwise global totals are returned."""

        with self.get_connection() as conn:

            cursor = conn.cursor()

            params: list[Any] = []
            where = ""
            if scan_id:
                where = "WHERE scan_id = ?"
                params.append(scan_id)

            cursor.execute(f"""

                SELECT 

                    id, title, severity, cvss_score, verified, 

                    coalesce(lifecycle_status, 'NEW') as l_status,

                    coalesce(verification_status, 'NEEDS_VALIDATION') as v_status,

                    coalesce(remediation_status, 'OPEN') as r_status,

                    coalesce(poc_verification_state, 'SCANNER DETECTED') as poc_state

                FROM findings
                {where};

            """, params)

            rows = cursor.fetchall()



            total_detections = len(rows)

            unique_titles = {r[1] for r in rows}

            unique_findings = len(unique_titles)



            confirmed_vulns = 0

            needs_validation = 0

            suspected_fps = 0

            confirmed_fps = 0

            critical_count = 0

            open_remediation = 0

            fixed_pending_retest = 0

            verified_resolved = 0



            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0, "UNCLASSIFIED": 0}

            status_counts = {

                "NEW": 0, "NEEDS_VALIDATION": 0, "IN_PROGRESS": 0, "CONFIRMED": 0,

                "LIKELY_FALSE_POSITIVE": 0, "FALSE_POSITIVE": 0, "DUPLICATE": 0,

                "ACCEPTED_RISK": 0, "FIX_IN_PROGRESS": 0, "FIXED_PENDING_RETEST": 0,

                "RESOLVED_VERIFIED": 0, "REOPENED": 0, "INCONCLUSIVE": 0

            }



            for r in rows:

                _, _, sev, _, verified, l_status, v_status, r_status, poc_state = r

                s_upper = (sev or "LOW").upper()

                if s_upper in sev_counts:

                    sev_counts[s_upper] += 1

                else:

                    sev_counts["UNCLASSIFIED"] += 1



                # Normalize lifecycle status for 13 standardized codes

                norm_status = l_status.upper()
                v_status = v_status.upper()
                r_status = r_status.upper()

                if norm_status == "DISCOVERED":

                    norm_status = "CONFIRMED" if verified == 1 else "NEEDS_VALIDATION"

                elif norm_status == "VERIFIED":

                    norm_status = "CONFIRMED"



                if norm_status in status_counts:

                    status_counts[norm_status] += 1

                else:

                    status_counts["NEW"] += 1



                # 10 KPI summary counts

                if v_status == "CONFIRMED" or norm_status == "CONFIRMED" or poc_state == "PoC VERIFIED":

                    confirmed_vulns += 1

                if v_status == "NEEDS_VALIDATION" or norm_status == "NEEDS_VALIDATION":

                    needs_validation += 1

                if v_status == "LIKELY_FALSE_POSITIVE" or norm_status == "LIKELY_FALSE_POSITIVE":

                    suspected_fps += 1

                if v_status == "FALSE_POSITIVE" or norm_status == "FALSE_POSITIVE":

                    confirmed_fps += 1

                if s_upper == "CRITICAL":

                    critical_count += 1

                if (r_status == "OPEN" and v_status != "FALSE_POSITIVE"
                        and norm_status not in ("FALSE_POSITIVE", "DUPLICATE", "RESOLVED_VERIFIED", "ACCEPTED_RISK")):

                    open_remediation += 1

                if r_status in ("PENDING_RETEST", "FIX_SUBMITTED") or norm_status == "FIXED_PENDING_RETEST":

                    fixed_pending_retest += 1

                if r_status == "RESOLVED" or norm_status == "RESOLVED_VERIFIED":

                    verified_resolved += 1



            # Compute percentages for severity distribution

            sev_dist = []

            for s_name in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNCLASSIFIED"]:

                c = sev_counts[s_name]

                pct = round((c / total_detections * 100), 1) if total_detections > 0 else 0.0

                sev_dist.append({"severity": s_name, "count": c, "percentage": pct})



            # Format status distribution

            status_dist = []

            from core.intelligence_models import FINDING_STATUS_METADATA

            for s_code, count in status_counts.items():

                meta = FINDING_STATUS_METADATA.get(s_code, {"label": s_code, "color": "#64748B"})

                pct = round((count / total_detections * 100), 1) if total_detections > 0 else 0.0

                status_dist.append({

                    "code": s_code,

                    "label": meta["label"],

                    "color": meta["color"],

                    "count": count,

                    "percentage": pct

                })



            if scan_id:
                poc_verified_count = cursor.execute(
                    "SELECT COUNT(*) FROM findings WHERE scan_id = ? AND upper(coalesce(poc_verification_state, '')) = 'POC VERIFIED';",
                    (scan_id,),
                ).fetchone()[0]
            else:
                poc_verified_count = cursor.execute(
                    "SELECT COUNT(*) FROM findings WHERE upper(coalesce(poc_verification_state, '')) = 'POC VERIFIED';"
                ).fetchone()[0]



            return {

                "total_findings": total_detections,

                "open_vulnerabilities": open_remediation,

                "poc_verified": poc_verified_count,

                "false_positives": confirmed_fps,

                "needs_validation": needs_validation,

                "fix_in_progress": status_counts.get('FIX_IN_PROGRESS', 0),

                "pending_retest": fixed_pending_retest,

                "resolved_verified": verified_resolved,

                "critical_findings": critical_count,

                "high_findings": sev_counts.get('HIGH', 0),

                "summary": {

                    "total_detections": total_detections,

                    "unique_findings": unique_findings,

                    "confirmed_vulnerabilities": confirmed_vulns,

                    "needs_validation": needs_validation,

                    "suspected_false_positives": suspected_fps,

                    "confirmed_false_positives": confirmed_fps,

                    "critical_findings": critical_count,

                    "open_remediation": open_remediation,

                    "fixed_pending_retest": fixed_pending_retest,

                    "verified_resolved": verified_resolved,

                    "poc_verified": poc_verified_count

                },

                "severity_distribution": sev_dist,

                "status_distribution": status_dist

            }



    def list_findings_advanced(

        self,

        search: str | None = None,

        severity: str | None = None,

        lifecycle_status: str | None = None,

        remediation_status: str | None = None,

        poc_state: str | None = None,

        scan_id: str | None = None,

        limit: int = 50,

        offset: int = 0,

        sort_by: str = "cvss_score",

        sort_order: str = "desc"

    ) -> tuple[list[VulnerabilityFinding], int]:

        """Advanced multi-dimensional querying for findings data table with pagination and sorting."""

        with self.get_connection() as conn:

            cursor = conn.cursor()

            conditions = []

            params = []



            if scan_id:

                conditions.append("scan_id = ?")

                params.append(scan_id)



            if severity and severity.upper() != "ALL":

                sevs = [s.strip().upper() for s in severity.split(",")]

                placeholders = ",".join(["?"] * len(sevs))

                conditions.append(f"upper(severity) IN ({placeholders})")

                params.extend(sevs)



            if lifecycle_status and lifecycle_status.upper() != "ALL":

                statuses = [s.strip().upper() for s in lifecycle_status.split(",")]

                placeholders = ",".join(["?"] * len(statuses))

                conditions.append(f"upper(coalesce(lifecycle_status, 'NEW')) IN ({placeholders})")

                params.extend(statuses)



            if remediation_status and remediation_status.upper() != "ALL":

                r_statuses = [s.strip().upper() for s in remediation_status.split(",")]

                placeholders = ",".join(["?"] * len(r_statuses))

                conditions.append(f"upper(coalesce(remediation_status, 'OPEN')) IN ({placeholders})")

                params.extend(r_statuses)
                if r_statuses == ["OPEN"]:
                    conditions.append("upper(coalesce(verification_status, '')) != 'FALSE_POSITIVE'")
                    conditions.append(
                        "upper(coalesce(lifecycle_status, 'NEW')) NOT IN "
                        "('FALSE_POSITIVE', 'DUPLICATE', 'RESOLVED_VERIFIED', 'ACCEPTED_RISK')"
                    )



            if poc_state and poc_state.upper() != "ALL":

                poc_states = [s.strip().upper() for s in poc_state.split(",")]

                placeholders = ",".join(["?"] * len(poc_states))

                conditions.append(f"upper(coalesce(poc_verification_state, 'SCANNER DETECTED')) IN ({placeholders})")

                params.extend(poc_states)



            if search and search.strip():

                term = f"%{search.strip().lower()}%"

                conditions.append("""(

                    lower(title) LIKE ? OR 

                    lower(id) LIKE ? OR 

                    lower(coalesce(cwe_id, '')) LIKE ? OR 

                    lower(coalesce(cve_id, '')) LIKE ? OR 

                    lower(endpoint) LIKE ? OR 

                    lower(coalesce(affected_asset, '')) LIKE ? OR 

                    lower(description) LIKE ?

                )""")

                params.extend([term] * 7)



            where_clause = ("WHERE " + " AND ".join(conditions)) if conditions else ""



            # Count total matching

            cursor.execute(f"SELECT COUNT(*) FROM findings {where_clause};", params)  # nosec B608 - where_clause built strictly with parameterized ? placeholders

            total_count = cursor.fetchone()[0]



            # Allowed sort columns to prevent SQL injection

            allowed_sorts = {

                "cvss_score": "cvss_score",

                "created_at": "created_at",

                "severity": "CASE upper(severity) WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END",

                "title": "title",

                "lifecycle_status": "lifecycle_status",

                "remediation_status": "remediation_status"

            }

            sort_col = allowed_sorts.get(sort_by, "cvss_score")

            sort_dir = "ASC" if sort_order.lower() == "asc" else "DESC"



            query = (
                "SELECT * FROM findings "  # nosec B608 - where_clause uses ? placeholders; sort_col is allowlisted and sort_dir is ASC/DESC only
                f"{where_clause} "
                f"ORDER BY {sort_col} {sort_dir}, id DESC "
                "LIMIT ? OFFSET ?;"
            )

            cursor.execute(query, params + [limit, offset])  # nosec B608 - sort_col and sort_dir strictly allowlisted, where_clause parameterized

            rows = cursor.fetchall()

            findings = [self._row_to_finding(r) for r in rows]



            return findings, total_count



    def transition_finding_status(
        self,
        finding_id: str,
        new_status: str | None = None,
        target_status: str | None = None,
        status_type: str = "LIFECYCLE",
        reason: str = "",
        evidence: str = "",
        actor: str = "Analyst",
        changed_by: str | None = None,
        approval_reference: str = ""
    ):
        """Controlled, auditable status transition (§5 Status Transition Rules)."""
        from core.intelligence_models import (
            PERMITTED_LIFECYCLE_TRANSITIONS,
            PERMITTED_REMEDIATION_TRANSITIONS,
        )

        actual_status = (target_status or new_status or "").upper()
        actual_actor = changed_by or actor or "Analyst"

        finding = self.get_finding(finding_id)
        if not finding:
            class FailureResult(tuple):
                def __new__(cls): return super().__new__(cls, (False, f"Finding {finding_id} not found"))
                def __getitem__(self, item): return None
                def get(self, k, d=None): return d
            return FailureResult()

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        status_type = status_type.upper()

        with self.get_connection() as conn:
            cursor = conn.cursor()

            if status_type == "LIFECYCLE":
                cur_status = (finding.lifecycle_status or "NEW").upper()
                allowed = PERMITTED_LIFECYCLE_TRANSITIONS.get(cur_status, set())
                if actual_status != cur_status and actual_status not in allowed:
                    msg = f"Transition not allowed from {cur_status} to {actual_status}. Allowed: {sorted(list(allowed))}"
                    class FailureResult(tuple):
                        def __new__(cls): return super().__new__(cls, (False, msg))
                        def __getitem__(self, item): return None
                        def get(self, k, d=None): return d
                    return FailureResult()

                verified_flag = 0 if actual_status in ("FALSE_POSITIVE", "LIKELY_FALSE_POSITIVE") else 1
                cursor.execute("""
                    UPDATE findings 
                    SET lifecycle_status = ?, verification_status = ?, verified = ?, last_status_change = ?
                    WHERE id = ?;
                """, (actual_status, actual_status, verified_flag, now_iso, finding_id))

            elif status_type == "REMEDIATION":
                cur_status = (finding.remediation_status or "OPEN").upper()
                allowed = PERMITTED_REMEDIATION_TRANSITIONS.get(cur_status, set())
                if actual_status != cur_status and actual_status not in allowed:
                    msg = f"Transition not allowed from {cur_status} to {actual_status}. Allowed: {sorted(list(allowed))}"
                    class FailureResult(tuple):
                        def __new__(cls): return super().__new__(cls, (False, msg))
                        def __getitem__(self, item): return None
                        def get(self, k, d=None): return d
                    return FailureResult()

                cursor.execute("""
                    UPDATE findings 
                    SET remediation_status = ?, last_status_change = ?
                    WHERE id = ?;
                """, (actual_status, now_iso, finding_id))
            else:
                msg = f"Invalid status_type '{status_type}'. Must be 'LIFECYCLE' or 'REMEDIATION'."
                class FailureResult(tuple):
                    def __new__(cls): return super().__new__(cls, (False, msg))
                    def __getitem__(self, item): return None
                    def get(self, k, d=None): return d
                return FailureResult()

            # Record audit trail entry
            history_id = f"fsh_{uuid.uuid4().hex[:10]}"
            cursor.execute("""
                INSERT INTO finding_status_history (
                    id, finding_id, previous_status, new_status, status_type,
                    change_reason, supporting_evidence, responsible_actor, approval_reference, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (history_id, finding_id, cur_status, actual_status, status_type, reason, evidence, actual_actor, approval_reference, now_iso))

            conn.commit()

        data_dict = {
            "finding_id": finding_id,
            "status_type": status_type,
            "previous_status": cur_status,
            "new_status": actual_status,
            "actor": actual_actor,
            "timestamp": now_iso
        }
        class SuccessResult(tuple):
            def __new__(cls): return super().__new__(cls, (True, f"Transitioned to {actual_status}"))
            def __getitem__(self, item):
                if isinstance(item, str): return data_dict.get(item)
                return super().__getitem__(item)
            def get(self, k, d=None): return data_dict.get(k, d)
        return SuccessResult()

    def review_false_positive(
        self,
        finding_id: str,
        reason: str,
        reviewer: str = "Senior SecOps Analyst",
        reviewed_by: str | None = None,
        notes: str = "",
        contradictory_evidence: str = "",
        is_false_positive: bool = True
    ):
        """Dedicated False-Positive review workflow (§6.2)."""
        actual_reviewer = reviewed_by or reviewer or "Senior SecOps Analyst"
        new_status = "FALSE_POSITIVE" if is_false_positive else "CONFIRMED"

        res = self.transition_finding_status(
            finding_id=finding_id,
            new_status=new_status,
            status_type="LIFECYCLE",
            reason=f"False Positive Review: {reason}. Notes: {notes}",
            evidence=contradictory_evidence or "Analyst manual evaluation",
            actor=actual_reviewer
        )

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE findings 
                SET reviewer = ?, false_positive_reason = ? 
                WHERE id = ?;
            """, (actual_reviewer, reason, finding_id))
            conn.commit()

        return res

    def get_finding_status_history(self, finding_id: str) -> list[dict[str, Any]]:
        """Retrieves the chronological audit history of all status transitions for a finding."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT id, finding_id, previous_status, new_status, status_type,
                       change_reason, supporting_evidence, responsible_actor, approval_reference, timestamp
                FROM finding_status_history
                WHERE finding_id = ?
                ORDER BY timestamp DESC, rowid DESC;
            """, (finding_id,))
            rows = cursor.fetchall()
            return [
                {
                    "id": r[0],
                    "finding_id": r[1],
                    "previous_status": r[2],
                    "old_status": r[2],
                    "new_status": r[3],
                    "status_type": r[4],
                    "change_reason": r[5],
                    "reason": r[5],
                    "supporting_evidence": r[6],
                    "evidence": r[6],
                    "responsible_actor": r[7],
                    "changed_by": r[7],
                    "approval_reference": r[8],
                    "timestamp": r[9]
                }
                for r in rows
            ]


    # =========================================================================
    # Tool Dependency Manager & Tool Health Operations (§18 Database Architecture)
    # =========================================================================

    def save_tool_install_job(self, job: dict[str, Any]) -> None:
        """Persists or updates an installation job record."""
        logs_json = json.dumps(job.get("logs", [])) if isinstance(job.get("logs"), list) else str(job.get("logs", ""))
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO tool_install_jobs (
                id, tool_id, target_version, status, stage, progress_percent,
                error_message, install_path, installed_version, logs, requested_by,
                started_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                status = excluded.status,
                stage = excluded.stage,
                progress_percent = excluded.progress_percent,
                error_message = excluded.error_message,
                install_path = excluded.install_path,
                installed_version = excluded.installed_version,
                logs = excluded.logs,
                completed_at = excluded.completed_at;
            """, (
                job.get("job_id") or job.get("id"),
                job.get("tool_id"),
                job.get("target_version"),
                job.get("status").value if hasattr(job.get("status"), "value") else str(job.get("status")),
                job.get("stage"),
                job.get("progress_percent", 0),
                job.get("error_message") or job.get("error"),
                job.get("install_path"),
                job.get("installed_version"),
                logs_json,
                job.get("requested_by") or job.get("user", "admin"),
                job.get("started_at") or datetime.datetime.now(datetime.timezone.utc).isoformat(),
                job.get("completed_at")
            ))
            conn.commit()

    def update_tool_install_job(self, job_id: str, updates: dict[str, Any]) -> None:
        """Applies delta updates to an ongoing install job."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            set_clauses = []
            params = []
            allowed_cols = {
                "tool_id", "tool_name", "target_version", "status", "stage",
                "progress_percent", "error_message", "install_path",
                "installed_version", "logs", "requested_by", "started_at", "completed_at"
            }
            for k, v in updates.items():
                if k not in allowed_cols:
                    continue
                if k == "logs" and isinstance(v, list):
                    v = json.dumps(v)
                set_clauses.append(f"{k} = ?")
                params.append(v)
            if not set_clauses:
                return
            params.append(job_id)
            cursor.execute(f"UPDATE tool_install_jobs SET {', '.join(set_clauses)} WHERE id = ?;", params)  # nosec B608 - columns strictly allowlisted against allowed_cols
            conn.commit()

    def get_tool_install_job(self, job_id: str) -> dict[str, Any] | None:
        """Retrieves a single install job by ID."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM tool_install_jobs WHERE id = ?;", (job_id,))
            row = cursor.fetchone()
            if not row:
                return None
            col_names = [d[0] for d in cursor.description]
            res = dict(zip(col_names, row))
            if res.get("logs"):
                try:
                    res["logs"] = json.loads(res["logs"])
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            return res

    def list_tool_install_jobs(self, tool_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """Lists recent tool installation jobs."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if tool_id:
                cursor.execute("""
                SELECT * FROM tool_install_jobs WHERE tool_id = ? ORDER BY started_at DESC LIMIT ?;
                """, (tool_id, limit))
            else:
                cursor.execute("""
                SELECT * FROM tool_install_jobs ORDER BY started_at DESC LIMIT ?;
                """, (limit,))
            rows = cursor.fetchall()
            col_names = [d[0] for d in cursor.description]
            jobs = []
            for row in rows:
                item = dict(zip(col_names, row))
                if item.get("logs"):
                    try:
                        item["logs"] = json.loads(item["logs"])
                    except Exception:
                        logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
                jobs.append(item)
            return jobs

    def save_tool_health_snapshot(self, snapshot: dict[str, Any]) -> None:
        """Persists a Level 1-5 health diagnostic snapshot."""
        import uuid
        snap_id = snapshot.get("id") or f"ths_{uuid.uuid4().hex[:12]}"
        checks_passed_str = json.dumps(snapshot.get("checks_passed", []))
        checks_failed_str = json.dumps(snapshot.get("checks_failed", []))
        diag_str = json.dumps(snapshot.get("diagnostics", {})) if isinstance(snapshot.get("diagnostics"), dict) else str(snapshot.get("diagnostics", ""))
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR REPLACE INTO tool_health_snapshots (
                id, tool_id, health_state, installed_version, required_version,
                binary_path, latency_ms, level_reached, checks_passed, checks_failed,
                remediation_advice, diagnostics, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                snap_id,
                snapshot.get("tool_id"),
                str(snapshot.get("status") or snapshot.get("health_state")),
                snapshot.get("installed_version"),
                snapshot.get("required_version"),
                snapshot.get("binary_path"),
                float(snapshot.get("latency_ms", 0.0)),
                int(snapshot.get("level_reached", 1)),
                checks_passed_str,
                checks_failed_str,
                snapshot.get("remediation_advice") or snapshot.get("remediation"),
                diag_str,
                snapshot.get("last_checked") or snapshot.get("timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat()
            ))
            conn.commit()

    def get_latest_tool_health_snapshots(self) -> dict[str, dict[str, Any]]:
        """Retrieves the most recent health snapshot for every tool."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            SELECT s1.* FROM tool_health_snapshots s1
            JOIN (
                SELECT tool_id, MAX(timestamp) as max_ts
                FROM tool_health_snapshots
                GROUP BY tool_id
            ) s2 ON s1.tool_id = s2.tool_id AND s1.timestamp = s2.max_ts;
            """)
            rows = cursor.fetchall()
            col_names = [d[0] for d in cursor.description]
            snapshots = {}
            for row in rows:
                item = dict(zip(col_names, row))
                try:
                    item["checks_passed"] = json.loads(item["checks_passed"])
                    item["checks_failed"] = json.loads(item["checks_failed"])
                    item["diagnostics"] = json.loads(item["diagnostics"])
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
                snapshots[item["tool_id"]] = item
            return snapshots

    def get_tool_health_history(self, tool_id: str, limit: int = 20) -> list[dict[str, Any]]:
        """Retrieves chronological health history for a specific tool."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            SELECT * FROM tool_health_snapshots WHERE tool_id = ? ORDER BY timestamp DESC LIMIT ?;
            """, (tool_id, limit))
            rows = cursor.fetchall()
            col_names = [d[0] for d in cursor.description]
            history = []
            for row in rows:
                item = dict(zip(col_names, row))
                try:
                    item["checks_passed"] = json.loads(item["checks_passed"])
                    item["checks_failed"] = json.loads(item["checks_failed"])
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
                history.append(item)
            return history


db = Database()

