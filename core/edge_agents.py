"""
SNMK - Edge Agent / Worker Registry
===================================

Implements the control-plane side of the hybrid architecture: dedicated edge
workers (packet sensors, forensic workstations, GPU workers) enrol, heartbeat,
claim signed jobs and upload signed results.

Security model
--------------

* **Enrolment** requires the operator-provisioned ``SNMK_EDGE_ENROLLMENT_TOKEN``.
  When it is unset, enrolment is disabled (reported honestly).
* Each worker gets a random secret that is returned **once** and stored only
  encrypted with the credential vault. Requests authenticate with
  ``Authorization: Bearer <secret>``.
* Workers can only claim jobs for capabilities they registered.
* Job envelopes and result uploads are HMAC-signed with the worker secret, so
  a worker can verify a job really came from the control plane and the control
  plane can verify a result really came from that worker.
* Jobs are structured (tool id + JSON parameters). There is no shell access.
* Workers can be revoked; revoked workers are rejected immediately.
* Heartbeats older than the TTL mark a worker OFFLINE (never assumed online).
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import uuid
from typing import Any

from core.credentials import credentials_vault
from core.database import db

__all__ = ["EdgeAgentRegistry", "EdgeAgentError", "edge_registry"]

# Environment variable name, not a secret.
ENROLLMENT_TOKEN_ENV = "SNMK_EDGE_ENROLLMENT_TOKEN"  # nosec B105
HEARTBEAT_TTL_SECONDS = 120
MAX_CAPABILITIES = 50
MAX_PAYLOAD_BYTES = 256 * 1024
CAPABILITY_RE = re.compile(r"^[a-z0-9_]{1,64}$")


class EdgeAgentError(ValueError):
    """Raised when an edge-agent operation is not permitted or invalid."""


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _parse_ts(value: str | None) -> datetime.datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return parsed
    except ValueError:
        return None


def _canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _sign(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


class EdgeAgentRegistry:
    """Persistent worker registry and signed job queue."""

    def __init__(self) -> None:
        self._tables_ready = False

    # ------------------------------------------------------------------
    # Storage
    # ------------------------------------------------------------------
    def _ensure_tables(self) -> None:
        if self._tables_ready:
            return
        with db.get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS edge_workers (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    capabilities_json TEXT NOT NULL,
                    platform TEXT,
                    version TEXT,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    secret_ciphertext_b64 TEXT NOT NULL,
                    secret_salt_b64 TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_heartbeat_at TEXT,
                    last_heartbeat_ip TEXT,
                    health_json TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS edge_jobs (
                    id TEXT PRIMARY KEY,
                    worker_id TEXT NOT NULL,
                    tool_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_by TEXT,
                    created_at TEXT NOT NULL,
                    claimed_at TEXT,
                    completed_at TEXT,
                    result_json TEXT,
                    error_message TEXT,
                    envelope_signature TEXT,
                    result_signature TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS edge_audit_logs (
                    id TEXT PRIMARY KEY,
                    worker_id TEXT,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        self._tables_ready = True

    def _audit(self, worker_id: str | None, action: str, outcome: str, details: dict[str, Any] | None = None) -> None:
        try:
            with db.get_connection() as conn:
                conn.execute(
                    "INSERT INTO edge_audit_logs (id, worker_id, action, outcome, details_json, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (f"edge_{uuid.uuid4().hex[:12]}", worker_id, action, outcome, json.dumps(details or {}, default=str), _utc_now()),
                )
                conn.commit()
        except Exception:
            pass  # audit failure must not break the operation

    # ------------------------------------------------------------------
    # Enrolment
    # ------------------------------------------------------------------
    @staticmethod
    def enrollment_configured() -> bool:
        return bool((os.environ.get(ENROLLMENT_TOKEN_ENV) or "").strip())

    def enroll(
        self,
        *,
        name: str,
        capabilities: list[str],
        enrollment_token: str,
        platform: str | None = None,
        version: str | None = None,
    ) -> dict[str, Any]:
        """Registers a worker. Returns the secret exactly once."""
        self._ensure_tables()
        expected = (os.environ.get(ENROLLMENT_TOKEN_ENV) or "").strip()
        if not expected:
            raise EdgeAgentError("Edge-agent enrolment is disabled: SNMK_EDGE_ENROLLMENT_TOKEN is not set.")
        if not hmac.compare_digest(str(enrollment_token or ""), expected):
            self._audit(None, "ENROLL", "DENIED", {"reason": "invalid enrollment token"})
            raise EdgeAgentError("Invalid enrolment token.")

        clean_name = (name or "").strip()[:80]
        if not clean_name:
            raise EdgeAgentError("A worker name is required.")
        caps = sorted({str(c).strip().lower() for c in (capabilities or []) if str(c).strip()})
        if not caps:
            raise EdgeAgentError("At least one capability is required.")
        if len(caps) > MAX_CAPABILITIES:
            raise EdgeAgentError(f"At most {MAX_CAPABILITIES} capabilities are allowed.")
        invalid = [c for c in caps if not CAPABILITY_RE.fullmatch(c)]
        if invalid:
            raise EdgeAgentError(f"Invalid capability ids: {', '.join(invalid)}")

        worker_id = f"edge_{uuid.uuid4().hex[:12]}"
        secret = secrets.token_urlsafe(32)
        cipher_b64, salt_b64 = credentials_vault.encrypt(secret)
        now = _utc_now()
        with db.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO edge_workers
                (id, name, capabilities_json, platform, version, status,
                 secret_ciphertext_b64, secret_salt_b64, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?)
                """,
                (worker_id, clean_name, json.dumps(caps), platform, version, cipher_b64, salt_b64, now, now),
            )
            conn.commit()
        self._audit(worker_id, "ENROLL", "SUCCESS", {"name": clean_name, "capabilities": caps})
        return {
            "worker_id": worker_id,
            "worker_secret": secret,
            "capabilities": caps,
            "note": "Store the secret securely. It is shown once and cannot be retrieved again.",
        }

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------
    def _get_worker(self, worker_id: str) -> dict[str, Any]:
        self._ensure_tables()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM edge_workers WHERE id = ?", (worker_id,)).fetchone()
        if not row:
            raise EdgeAgentError("Unknown worker.")
        worker = dict(row)
        if worker["status"] != "ACTIVE":
            raise EdgeAgentError(f"Worker is {worker['status']}.")
        return worker

    def authenticate(self, worker_id: str, secret: str) -> dict[str, Any]:
        """Verifies the bearer secret against the encrypted stored value."""
        worker = self._get_worker(worker_id)
        stored = credentials_vault.decrypt(worker["secret_ciphertext_b64"], worker["secret_salt_b64"])
        if not stored or not hmac.compare_digest(str(secret or ""), stored):
            self._audit(worker_id, "AUTH", "DENIED", {"reason": "invalid secret"})
            raise EdgeAgentError("Invalid worker credentials.")
        worker["_secret"] = stored
        return worker

    # ------------------------------------------------------------------
    # Heartbeat
    # ------------------------------------------------------------------
    def heartbeat(self, worker_id: str, secret: str, *, health: dict[str, Any] | None = None, ip: str | None = None) -> dict[str, Any]:
        worker = self.authenticate(worker_id, secret)
        now = _utc_now()
        with db.get_connection() as conn:
            conn.execute(
                "UPDATE edge_workers SET last_heartbeat_at = ?, last_heartbeat_ip = ?, health_json = ?, updated_at = ? WHERE id = ?",
                (now, ip, json.dumps(health or {}, default=str)[:8000], now, worker_id),
            )
            conn.commit()
        return {"worker_id": worker_id, "status": "ONLINE", "last_heartbeat_at": now}

    def _worker_view(self, worker: dict[str, Any]) -> dict[str, Any]:
        last = _parse_ts(worker.get("last_heartbeat_at"))
        online = bool(last and (datetime.datetime.now(datetime.timezone.utc) - last).total_seconds() <= HEARTBEAT_TTL_SECONDS)
        try:
            capabilities = json.loads(worker.get("capabilities_json") or "[]")
        except json.JSONDecodeError:
            capabilities = []
        try:
            health = json.loads(worker.get("health_json") or "{}")
        except json.JSONDecodeError:
            health = {}
        return {
            "worker_id": worker["id"],
            "name": worker["name"],
            "capabilities": capabilities,
            "platform": worker.get("platform"),
            "version": worker.get("version"),
            "status": "REVOKED" if worker["status"] == "REVOKED" else ("ONLINE" if online else "OFFLINE"),
            "last_heartbeat_at": worker.get("last_heartbeat_at"),
            "health": health,
            "created_at": worker.get("created_at"),
        }

    def list_workers(self) -> list[dict[str, Any]]:
        self._ensure_tables()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM edge_workers ORDER BY created_at DESC").fetchall()
        return [self._worker_view(dict(row)) for row in rows]

    def revoke_worker(self, worker_id: str, actor: str = "operator") -> bool:
        self._ensure_tables()
        with db.get_connection() as conn:
            result = conn.execute(
                "UPDATE edge_workers SET status = 'REVOKED', updated_at = ? WHERE id = ? AND status != 'REVOKED'",
                (_utc_now(), worker_id),
            )
            conn.commit()
        if result.rowcount:
            self._audit(worker_id, "REVOKE", "SUCCESS", {"actor": actor})
        return bool(result.rowcount)

    # ------------------------------------------------------------------
    # Job queue
    # ------------------------------------------------------------------
    def create_job(self, *, worker_id: str, tool_id: str, parameters: dict[str, Any], actor: str = "operator") -> dict[str, Any]:
        self._ensure_tables()
        worker = self._get_worker(worker_id)
        try:
            capabilities = json.loads(worker["capabilities_json"] or "[]")
        except json.JSONDecodeError:
            capabilities = []
        if tool_id not in capabilities:
            raise EdgeAgentError(f"Worker '{worker_id}' is not registered for capability '{tool_id}'.")
        payload_json = json.dumps(parameters or {}, default=str)
        if len(payload_json.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise EdgeAgentError("Job payload exceeds the size limit.")
        job_id = f"ejob_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        with db.get_connection() as conn:
            conn.execute(
                "INSERT INTO edge_jobs (id, worker_id, tool_id, payload_json, status, created_by, created_at)"
                " VALUES (?, ?, ?, ?, 'QUEUED', ?, ?)",
                (job_id, worker_id, tool_id, payload_json, actor, now),
            )
            conn.commit()
        self._audit(worker_id, "JOB_CREATED", "SUCCESS", {"job_id": job_id, "tool_id": tool_id, "actor": actor})
        return {"job_id": job_id, "worker_id": worker_id, "tool_id": tool_id, "status": "QUEUED", "created_at": now}

    def claim_next(self, worker_id: str, secret: str) -> dict[str, Any] | None:
        """Claims the oldest queued job and returns a signed envelope."""
        worker = self.authenticate(worker_id, secret)
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM edge_jobs WHERE worker_id = ? AND status = 'QUEUED' ORDER BY created_at LIMIT 1",
                (worker_id,),
            ).fetchone()
            if not row:
                return None
            job = dict(row)
            claimed_at = _utc_now()
            conn.execute(
                "UPDATE edge_jobs SET status = 'RUNNING', claimed_at = ? WHERE id = ? AND status = 'QUEUED'",
                (claimed_at, job["id"]),
            )
            conn.commit()
        try:
            parameters = json.loads(job["payload_json"] or "{}")
        except json.JSONDecodeError:
            parameters = {}
        envelope = {
            "job_id": job["id"],
            "worker_id": worker_id,
            "tool_id": job["tool_id"],
            "parameters": parameters,
            "claimed_at": claimed_at,
        }
        envelope["signature"] = _sign(worker["_secret"], _canonical(envelope))
        with db.get_connection() as conn:
            conn.execute("UPDATE edge_jobs SET envelope_signature = ? WHERE id = ?", (envelope["signature"], job["id"]))
            conn.commit()
        self._audit(worker_id, "JOB_CLAIMED", "SUCCESS", {"job_id": job["id"], "tool_id": job["tool_id"]})
        return envelope

    def submit_result(
        self,
        *,
        worker_id: str,
        secret: str,
        job_id: str,
        result: dict[str, Any],
        signature: str,
    ) -> dict[str, Any]:
        """Stores a worker-signed result for a running job."""
        worker = self.authenticate(worker_id, secret)
        expected = _sign(worker["_secret"], _canonical(result))
        if not hmac.compare_digest(str(signature or ""), expected):
            self._audit(worker_id, "JOB_RESULT", "DENIED", {"job_id": job_id, "reason": "bad signature"})
            raise EdgeAgentError("Invalid result signature.")
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM edge_jobs WHERE id = ? AND worker_id = ?", (job_id, worker_id)).fetchone()
            if not row:
                raise EdgeAgentError("Job not found for this worker.")
            if row["status"] not in ("RUNNING", "QUEUED"):
                raise EdgeAgentError(f"Job is already {row['status']}.")
            result_json = json.dumps(result, default=str)
            if len(result_json.encode("utf-8")) > MAX_PAYLOAD_BYTES:
                raise EdgeAgentError("Result exceeds the size limit.")
            status = "COMPLETED" if str(result.get("status", "COMPLETED")).upper() not in ("FAILED", "ERROR") else "FAILED"
            conn.execute(
                "UPDATE edge_jobs SET status = ?, completed_at = ?, result_json = ?, error_message = ?, result_signature = ? WHERE id = ?",
                (status, _utc_now(), result_json, result.get("error"), signature, job_id),
            )
            conn.commit()
        self._audit(worker_id, "JOB_RESULT", "SUCCESS", {"job_id": job_id, "status": status})
        return {"job_id": job_id, "status": status, "stored": True}

    def list_jobs(self, worker_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        self._ensure_tables()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            if worker_id:
                rows = conn.execute(
                    "SELECT id, worker_id, tool_id, status, created_at, claimed_at, completed_at, error_message"
                    " FROM edge_jobs WHERE worker_id = ? ORDER BY created_at DESC LIMIT ?",
                    (worker_id, max(1, min(limit, 500))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, worker_id, tool_id, status, created_at, claimed_at, completed_at, error_message"
                    " FROM edge_jobs ORDER BY created_at DESC LIMIT ?",
                    (max(1, min(limit, 500)),),
                ).fetchall()
        return [dict(row) for row in rows]

    def cancel_job(self, job_id: str, actor: str = "operator") -> bool:
        self._ensure_tables()
        with db.get_connection() as conn:
            result = conn.execute(
                "UPDATE edge_jobs SET status = 'CANCELLED', completed_at = ? WHERE id = ? AND status IN ('QUEUED', 'RUNNING')",
                (_utc_now(), job_id),
            )
            conn.commit()
        if result.rowcount:
            self._audit(None, "JOB_CANCELLED", "SUCCESS", {"job_id": job_id, "actor": actor})
        return bool(result.rowcount)

    def audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        self._ensure_tables()
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM edge_audit_logs ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        return [dict(row) for row in rows]


edge_registry = EdgeAgentRegistry()
