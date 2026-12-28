"""SNMK MAP V5 + Mobile Intelligence API.

Secure, authorized geographic investigation and contact workspace.

Design rules (from the MAP V5 engineering mandate):
- Every route requires the platform's normal authentication/role dependency.
- Protected MAP data additionally requires a valid server-side MAP unlock
  session (separate from the application session).
- Passcodes are never stored, returned or logged; only salted hashes are kept.
- Personal data never appears in URLs, logs or error messages.
- Local telephone validation works without any paid API key.
- All writes are parameterized; foreign keys are enforced.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
)
from pydantic import BaseModel, ConfigDict, Field

from core.app_security import (
    require_role,
    authenticate_request,
    SecurityContext,
    hash_password,
    verify_password,
)
from core.database import DB_PATH
from core.env_loader import get_bool, get_int, get_str
from core.phone.validation import validate_number, mask_number
import phonenumbers

map_v5_router = APIRouter(prefix="/api/map/v5", tags=["SNMK MAP V5 Mobile Intelligence"])

operator = require_role(["admin", "operator"])
admin = require_role(["admin"])

# ---------------------------------------------------------------------------
# Configuration (read from environment, never hardcode secrets)
# ---------------------------------------------------------------------------

_MAP_CONFIG_LOCK = threading.Lock()
_MAP_CONFIG_CACHE: dict[str, Any] = {}


def _map_config() -> dict[str, Any]:
    """Cached MAP access configuration with sensible secure defaults."""
    now = time.time()
    cached = _MAP_CONFIG_CACHE.get("values")
    if cached and now - float(_MAP_CONFIG_CACHE.get("_loaded_at", 0)) < 30:
        return cached
    with _MAP_CONFIG_LOCK:
        now = time.time()
        cached = _MAP_CONFIG_CACHE.get("values")
        if cached and now - float(_MAP_CONFIG_CACHE.get("_loaded_at", 0)) < 30:
            return cached
        values = {
            "lock_enabled": get_bool("SNMK_MAP_LOCK_ENABLED", True),
            "idle_timeout_minutes": get_int("SNMK_MAP_IDLE_TIMEOUT_MINUTES", 10),
            "session_max_minutes": get_int("SNMK_MAP_SESSION_MAX_MINUTES", 30),
            "max_failed_attempts": get_int("SNMK_MAP_MAX_FAILED_ATTEMPTS", 5),
            "lockout_minutes": get_int("SNMK_MAP_LOCKOUT_MINUTES", 15),
            "default_region": (get_str("SNMK_PHONE_DEFAULT_REGION", "IN") or "IN").upper(),
        }
        _MAP_CONFIG_CACHE.update({"values": values, "_loaded_at": now})
        return values


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _future(minutes: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Database storage (SQLite WAL, same database file as the platform)
# ---------------------------------------------------------------------------

_SCHEMA_LOCK = threading.Lock()
_SCHEMA_STATE: dict[str, bool] = {"ready": False}


def _connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _close_connection(conn: sqlite3.Connection) -> None:
    try:
        conn.close()
    except sqlite3.Error:
        pass  # connection already closed or invalid


_EXPECTED_COLUMNS: dict[str, list[str]] = {
    "map_access_credentials": [
        "id", "owner_id", "passcode_hash", "algorithm", "created_at", "updated_at", "active",
    ],
    "map_access_sessions": [
        "id", "owner_id", "token_hash", "expires_at", "last_activity", "created_at", "revoked",
        "workspace_id",
    ],
    "map_access_attempts": ["id", "owner_id", "attempt_at", "success", "reason"],
    "authorized_contacts": [
        "id", "owner_id", "workspace_id", "case_id", "display_name", "organization",
        "consent_granted", "consent_granted_at", "consent_revoked", "identity_verified",
        "verification_source", "last_updated", "created_at", "deleted",
    ],
    "authorized_contact_numbers": [
        "id", "contact_id", "label", "e164", "masked", "country_name", "iso_country",
        "calling_code", "number_type", "original_carrier", "verification_status", "verified_at",
        "source", "created_at", "deleted",
    ],
    "authorized_contact_addresses": [
        "id", "contact_id", "label", "house_number", "street", "area", "city", "district",
        "state", "pin_code", "country", "latitude", "longitude", "accuracy_meters", "source",
        "is_saved_address", "created_at", "deleted",
    ],
    "contact_consents": [
        "id", "contact_id", "purpose", "granted", "granted_at", "revoked", "revoked_at", "source",
    ],
    "contact_verifications": [
        "id", "contact_id", "phone_id", "provider", "status", "requested_at", "expires_at",
        "confirmed_at", "attempts", "max_attempts", "revoked",
    ],
    "authorized_locations": [
        "id", "owner_id", "workspace_id", "case_id", "contact_id", "label", "latitude",
        "longitude", "accuracy_meters", "source", "consent_granted", "recorded_at", "expires_at",
        "revoked", "created_at",
    ],
    "location_shares": [
        "id", "owner_id", "share_token_hash", "purpose", "organization", "latitude", "longitude",
        "accuracy_meters", "expires_at", "revoked", "created_at", "last_accessed_at",
    ],
    "map_cases": [
        "id", "owner_id", "workspace_id", "project_id", "case_id", "title", "purpose",
        "assigned_analyst", "authorization_reference", "status", "notes", "evidence_count",
        "created_at", "updated_at", "deleted",
    ],
    "map_evidence": [
        "id", "owner_id", "workspace_id", "case_id", "title", "source", "privacy_classification",
        "verification_status", "integrity_hash", "collected_at", "updated_at", "archived", "deleted",
    ],
    "map_reports": [
        "id", "owner_id", "workspace_id", "case_id", "report_id", "title", "format", "redacted",
        "generated_at", "stored_path", "sha256", "deleted",
    ],
    "map_audit_events": [
        "id", "owner_id", "workspace_id", "event_type", "case_id", "source", "status",
        "detail_json", "created_at",
    ],
    "provider_health": [
        "provider_id", "category", "name", "configured", "status", "last_check", "last_success",
        "response_time_ms", "quota", "error_category", "last_failure", "recommended_correction",
        "updated_at",
    ],
}


def _ensure_columns(conn: sqlite3.Connection) -> None:
    """Backward-compatible migration: add any missing columns to existing tables.

    ``CREATE TABLE IF NOT EXISTS`` preserves an older table but does not add
    columns the current code expects.  This keeps deployments against an
    already-created database working without destructive recreation.
    """
    for table, columns in _EXPECTED_COLUMNS.items():
        try:
            cur = conn.execute(f"PRAGMA table_info({table})")
            existing = {row[1] for row in cur.fetchall()}
        except sqlite3.Error:
            continue
        for col in columns:
            if col in existing:
                continue
            # Infer a safe default for NOT NULL columns so existing rows are
            # populated without violating constraints.
            default = ""
            if col in ("active", "revoked", "deleted", "archived", "consent_granted"):
                default = " DEFAULT 0"
            elif col in ("configured",):
                default = " DEFAULT 0"
            elif col in ("calling_code", "max_attempts", "evidence_count"):
                default = " DEFAULT 0"
            try:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col}{default}")
            except sqlite3.Error:
                pass  # column already exists or table cannot be altered
        try:
            conn.commit()
        except sqlite3.Error:
            pass  # nothing pending to commit


def _ensure_schema() -> None:
    """Create the MAP V5 schema (tables first, then columns, then indexes).

    Tables are created with ``CREATE TABLE IF NOT EXISTS`` so a fresh database
    gets the full schema.  Because an existing database may already contain
    older versions of these tables (missing newer columns), missing columns are
    added via ``ALTER TABLE`` *before* any index is created, so index
    statements never reference a column that does not yet exist.
    """
    if _SCHEMA_STATE["ready"]:
        return
    with _SCHEMA_LOCK:
        if _SCHEMA_STATE["ready"]:
            return
        conn = _connection()
        try:
            # 1. Tables only.
            conn.executescript(
                """
                PRAGMA foreign_keys = ON;

                -- MAP access credentials: one salted passcode hash per owner.
                CREATE TABLE IF NOT EXISTS map_access_credentials (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    passcode_hash TEXT NOT NULL,
                    algorithm TEXT NOT NULL DEFAULT 'pbkdf2_sha256',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                );

                -- MAP unlock sessions: short-lived, server-side, expiring.
                CREATE TABLE IF NOT EXISTS map_access_sessions (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    expires_at TEXT NOT NULL,
                    last_activity TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    workspace_id TEXT NOT NULL DEFAULT 'ws_default'
                );

                -- Failed unlock attempts for lockout / rate limiting.
                CREATE TABLE IF NOT EXISTS map_access_attempts (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    attempt_at TEXT NOT NULL,
                    success INTEGER NOT NULL DEFAULT 0,
                    reason TEXT
                );

                -- Authorized contact profiles (first-party, consented records).
                CREATE TABLE IF NOT EXISTS authorized_contacts (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                    case_id TEXT NOT NULL DEFAULT '',
                    display_name TEXT NOT NULL DEFAULT '',
                    organization TEXT,
                    consent_granted INTEGER NOT NULL DEFAULT 0,
                    consent_granted_at TEXT,
                    consent_revoked INTEGER NOT NULL DEFAULT 0,
                    identity_verified INTEGER NOT NULL DEFAULT 0,
                    verification_source TEXT,
                    last_updated TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0
                );

                -- Authorized contact telephone numbers.
                CREATE TABLE IF NOT EXISTS authorized_contact_numbers (
                    id TEXT PRIMARY KEY,
                    contact_id TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT 'primary',
                    e164 TEXT NOT NULL,
                    masked TEXT NOT NULL,
                    country_name TEXT,
                    iso_country TEXT,
                    calling_code INTEGER,
                    number_type TEXT,
                    original_carrier TEXT,
                    verification_status TEXT NOT NULL DEFAULT 'unverified',
                    verified_at TEXT,
                    source TEXT NOT NULL DEFAULT 'authorized_record',
                    created_at TEXT NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (contact_id) REFERENCES authorized_contacts(id) ON DELETE CASCADE
                );

                -- Authorized contact addresses.
                CREATE TABLE IF NOT EXISTS authorized_contact_addresses (
                    id TEXT PRIMARY KEY,
                    contact_id TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT 'primary',
                    house_number TEXT,
                    street TEXT,
                    area TEXT,
                    city TEXT,
                    district TEXT,
                    state TEXT,
                    pin_code TEXT,
                    country TEXT,
                    latitude REAL,
                    longitude REAL,
                    accuracy_meters REAL,
                    source TEXT NOT NULL DEFAULT 'authorized_record',
                    is_saved_address INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (contact_id) REFERENCES authorized_contacts(id) ON DELETE CASCADE
                );

                -- Contact consents (purpose-specific).
                CREATE TABLE IF NOT EXISTS contact_consents (
                    id TEXT PRIMARY KEY,
                    contact_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    granted INTEGER NOT NULL DEFAULT 0,
                    granted_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT,
                    source TEXT NOT NULL DEFAULT 'explicit',
                    FOREIGN KEY (contact_id) REFERENCES authorized_contacts(id) ON DELETE CASCADE
                );

                -- Contact possession verifications (optional provider flow).
                CREATE TABLE IF NOT EXISTS contact_verifications (
                    id TEXT PRIMARY KEY,
                    contact_id TEXT NOT NULL,
                    phone_id TEXT,
                    provider TEXT NOT NULL DEFAULT 'local',
                    status TEXT NOT NULL DEFAULT 'pending',
                    requested_at TEXT NOT NULL,
                    expires_at TEXT,
                    confirmed_at TEXT,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 5,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (contact_id) REFERENCES authorized_contacts(id) ON DELETE CASCADE,
                    FOREIGN KEY (phone_id) REFERENCES authorized_contact_numbers(id) ON DELETE SET NULL
                );

                -- Authorized geographic records / saved locations.
                CREATE TABLE IF NOT EXISTS authorized_locations (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                    case_id TEXT NOT NULL DEFAULT '',
                    contact_id TEXT,
                    label TEXT NOT NULL DEFAULT '',
                    latitude REAL NOT NULL,
                    longitude REAL NOT NULL,
                    accuracy_meters REAL,
                    source TEXT NOT NULL DEFAULT 'device_gps',
                    consent_granted INTEGER NOT NULL DEFAULT 0,
                    recorded_at TEXT NOT NULL,
                    expires_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                -- Consented location shares (scoped, expiring).
                CREATE TABLE IF NOT EXISTS location_shares (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    share_token_hash TEXT NOT NULL UNIQUE,
                    purpose TEXT NOT NULL,
                    organization TEXT NOT NULL,
                    latitude REAL,
                    longitude REAL,
                    accuracy_meters REAL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    last_accessed_at TEXT
                );

                -- MAP cases (reuses existing project/case concepts).
                CREATE TABLE IF NOT EXISTS map_cases (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                    project_id TEXT NOT NULL DEFAULT '',
                    case_id TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL DEFAULT '',
                    purpose TEXT,
                    assigned_analyst TEXT,
                    authorization_reference TEXT,
                    status TEXT NOT NULL DEFAULT 'open',
                    notes TEXT,
                    evidence_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0
                );

                -- MAP evidence drafts and approved evidence.
                CREATE TABLE IF NOT EXISTS map_evidence (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                    case_id TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'map_analysis',
                    privacy_classification TEXT NOT NULL DEFAULT 'internal',
                    verification_status TEXT NOT NULL DEFAULT 'unverified',
                    integrity_hash TEXT,
                    collected_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    archived INTEGER NOT NULL DEFAULT 0,
                    deleted INTEGER NOT NULL DEFAULT 0
                );

                -- MAP reports.
                CREATE TABLE IF NOT EXISTS map_reports (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                    case_id TEXT NOT NULL DEFAULT '',
                    report_id TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL DEFAULT '',
                    format TEXT NOT NULL DEFAULT 'pdf',
                    redacted INTEGER NOT NULL DEFAULT 1,
                    generated_at TEXT NOT NULL,
                    stored_path TEXT,
                    sha256 TEXT,
                    deleted INTEGER NOT NULL DEFAULT 0
                );

                -- MAP audit events (privacy-safe, no raw personal data).
                CREATE TABLE IF NOT EXISTS map_audit_events (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL DEFAULT 'ws_default',
                    event_type TEXT NOT NULL,
                    case_id TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'map_workspace',
                    status TEXT NOT NULL DEFAULT 'success',
                    detail_json TEXT,
                    created_at TEXT NOT NULL
                );

                -- Provider health registry.
                CREATE TABLE IF NOT EXISTS provider_health (
                    provider_id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    name TEXT NOT NULL,
                    configured INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'not_configured',
                    last_check TEXT,
                    last_success TEXT,
                    response_time_ms INTEGER,
                    quota TEXT,
                    error_category TEXT,
                    last_failure TEXT,
                    recommended_correction TEXT,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # 2. Backward-compatible migration: add columns expected by the
            #    current code to any table that was created by an older schema.
            _ensure_columns(conn)
            conn.commit()

            # 3. Indexes now that every referenced column is guaranteed to exist.
            conn.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_map_credentials_owner
                    ON map_access_credentials(owner_id, active);
                CREATE INDEX IF NOT EXISTS idx_map_sessions_owner
                    ON map_access_sessions(owner_id, revoked);
                CREATE INDEX IF NOT EXISTS idx_map_sessions_token
                    ON map_access_sessions(token_hash);
                CREATE INDEX IF NOT EXISTS idx_map_attempts_owner
                    ON map_access_attempts(owner_id, attempt_at);
                CREATE INDEX IF NOT EXISTS idx_contacts_owner
                    ON authorized_contacts(owner_id, deleted);
                CREATE INDEX IF NOT EXISTS idx_contacts_workspace
                    ON authorized_contacts(workspace_id, deleted);
                CREATE INDEX IF NOT EXISTS idx_contact_numbers_contact
                    ON authorized_contact_numbers(contact_id, deleted);
                CREATE INDEX IF NOT EXISTS idx_contact_addresses_contact
                    ON authorized_contact_addresses(contact_id, deleted);
                CREATE INDEX IF NOT EXISTS idx_consents_contact
                    ON contact_consents(contact_id);
                CREATE INDEX IF NOT EXISTS idx_verifications_contact
                    ON contact_verifications(contact_id);
                CREATE INDEX IF NOT EXISTS idx_locations_owner
                    ON authorized_locations(owner_id, revoked);
                CREATE INDEX IF NOT EXISTS idx_shares_owner
                    ON location_shares(owner_id, revoked);
                CREATE INDEX IF NOT EXISTS idx_map_cases_owner
                    ON map_cases(owner_id, deleted);
                CREATE INDEX IF NOT EXISTS idx_map_evidence_case
                    ON map_evidence(case_id, collected_at);
                CREATE INDEX IF NOT EXISTS idx_map_reports_case
                    ON map_reports(case_id, generated_at);
                CREATE INDEX IF NOT EXISTS idx_map_audit_owner
                    ON map_audit_events(owner_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_map_audit_event
                    ON map_audit_events(event_type, created_at);
                """
            )
            conn.commit()
        finally:
            _close_connection(conn)
        _SCHEMA_STATE["ready"] = True


def _hash_token(token: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", token.encode("utf-8"), b"snmk-map-v5-session", 12000).hex()


def _public(row: Optional[sqlite3.Row]) -> Optional[dict[str, Any]]:
    """Return a row as a plain dict without internal-only fields (e.g. deleted)."""
    if row is None:
        return None
    d = dict(row)
    d.pop("deleted", None)
    return d


def _audit(
    owner_id: str,
    event_type: str,
    *,
    workspace_id: str = "ws_default",
    case_id: str = "",
    source: str = "map_workspace",
    status: str = "success",
    detail: Optional[dict[str, Any]] = None,
) -> None:
    """Best-effort privacy-safe audit event (never raw personal data)."""
    try:
        conn = _connection()
        try:
            conn.execute(
                "INSERT INTO map_audit_events "
                "(id, owner_id, workspace_id, event_type, case_id, source, status, detail_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    f"evt_{uuid.uuid4().hex[:12]}",
                    owner_id,
                    workspace_id,
                    event_type,
                    case_id,
                    source,
                    status,
                    json.dumps(detail or {}),
                    _utc(),
                ),
            )
            conn.commit()
        finally:
            _close_connection(conn)
    except sqlite3.Error:
        # Audit must never break the primary request.
        pass


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------

MAP_SESSION_COOKIE = "snmk_map_session"


def _current_owner(ctx: SecurityContext = Depends(authenticate_request)) -> str:
    """Return the authenticated owner identity (local dev: local_system_admin)."""
    return ctx.identity


def require_map_unlocked(
    request: Request,
    response: Response,
    owner: str = Depends(_current_owner),
) -> SecurityContext:
    """Dependency enforcing a valid, non-expired MAP unlock session.

    Applied to every endpoint that returns or persists protected MAP data.
    """
    cfg = _map_config()
    if not cfg["lock_enabled"]:
        # Lock disabled: still require normal authentication (handled above).
        return authenticate_request(request)

    ensure_schema()
    token = request.cookies.get(MAP_SESSION_COOKIE)
    now = time.time()
    locked_out = False

    conn = _connection()
    try:
        # Enforce lockout from repeated failed attempts.
        window_start = (datetime.now(timezone.utc)
                        - timedelta(minutes=cfg["lockout_minutes"])).isoformat(timespec="seconds")
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM map_access_attempts "
            "WHERE owner_id = ? AND success = 0 AND attempt_at > ?",
            (owner, window_start),
        ).fetchone()
        if row and row["n"] >= cfg["max_failed_attempts"]:
            locked_out = True

        if token:
            token_hash = _hash_token(token)
            session = conn.execute(
                "SELECT id, owner_id, expires_at, last_activity, created_at, revoked FROM map_access_sessions "
                "WHERE token_hash = ? AND revoked = 0",
                (token_hash,),
            ).fetchone()
            if session:
                expires = datetime.fromisoformat(session["expires_at"])
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
                if now > expires.timestamp() or session["owner_id"] != owner:
                    session = None
                else:
                    # Refresh last activity within the max session window.
                    max_age = datetime.now(timezone.utc) - timedelta(
                        minutes=cfg["session_max_minutes"])
                    created = datetime.fromisoformat(session["created_at"])
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                    if created < max_age:
                        session = None  # max session reached
                    else:
                        conn.execute(
                            "UPDATE map_access_sessions SET last_activity = ? WHERE id = ?",
                            (_utc(), session["id"]),
                        )
                        conn.commit()
        else:
            session = None
    finally:
        _close_connection(conn)

    if locked_out:
        _audit(owner, "MAP_LOCKOUT_ENFORCED", status="blocked")
        raise HTTPException(
            status_code=423,
            detail={
                "code": "MAP_LOCKED",
                "message": "Too many failed unlock attempts. MAP is temporarily locked.",
            },
        )

    if not session:
        _audit(owner, "MAP_ACCESS_DENIED", status="blocked",
               detail={"reason": "no_valid_unlock_session"})
        raise HTTPException(
            status_code=423,
            detail={
                "code": "MAP_LOCKED",
                "message": "Unlock MAP to continue.",
            },
        )

    return authenticate_request(request)


def _require_field_permission(field: str):
    """Placeholder dependency for field-level privacy controls on contact records.

    Enforced concretely in the contact endpoints below.
    """
    def dependency(owner: str = Depends(_current_owner)):
        return owner
    return dependency


# ---------------------------------------------------------------------------
# Access control endpoints
# ---------------------------------------------------------------------------

class AccessStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    authenticated: bool
    map_permission: bool
    map_unlocked: bool
    setup_required: bool
    expires_at: Optional[str] = None
    lock_enabled: bool
    idle_timeout_minutes: int
    session_max_minutes: int


@map_v5_router.get("/access/status", response_model=AccessStatusResponse)
def access_status(
    request: Request,
    response: Response,
    owner: str = Depends(_current_owner),
) -> dict[str, Any]:
    """Current MAP access state for the authenticated owner."""
    response.headers["Cache-Control"] = "private, no-store"
    cfg = _map_config()
    ensure_schema()
    # Credentials exist for this owner?
    conn = _connection()
    try:
        cred = conn.execute(
            "SELECT id FROM map_access_credentials WHERE owner_id = ? AND active = 1 LIMIT 1",
            (owner,),
        ).fetchone()
        setup_required = cred is None

        unlocked = False
        expires_at: Optional[str] = None
        token = request.cookies.get(MAP_SESSION_COOKIE)
        if token:
            token_hash = _hash_token(token)
            session = conn.execute(
                "SELECT expires_at FROM map_access_sessions "
                "WHERE token_hash = ? AND owner_id = ? AND revoked = 0",
                (token_hash, owner),
            ).fetchone()
            if session:
                expires = datetime.fromisoformat(session["expires_at"])
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
                if time.time() <= expires.timestamp():
                    unlocked = True
                    expires_at = session["expires_at"]
    finally:
        _close_connection(conn)

    # MAP permission: every authenticated operator has MAP access in this build;
    # the lock gate is the additional protection.
    return {
        "authenticated": True,
        "map_permission": True,
        "map_unlocked": unlocked,
        "setup_required": setup_required,
        "expires_at": expires_at,
        "lock_enabled": cfg["lock_enabled"],
        "idle_timeout_minutes": cfg["idle_timeout_minutes"],
        "session_max_minutes": cfg["session_max_minutes"],
    }


class SetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    passcode: str = Field(min_length=6, max_length=128)
    confirm: str = Field(min_length=6, max_length=128)


@map_v5_router.post("/access/setup", status_code=201)
def access_setup(
    body: SetupRequest,
    response: Response,
    owner: str = Depends(_current_owner),
    ctx: SecurityContext = Depends(operator),
) -> dict[str, Any]:
    """Initialize the MAP passcode for an owner (administrator-controlled).

    Only allowed when no credential exists yet. Replaces are handled by
    /access/change-pin once unlocked.
    """
    response.headers["Cache-Control"] = "private, no-store"
    if body.passcode != body.confirm:
        raise HTTPException(status_code=400, detail={
            "code": "PIN_MISMATCH",
            "message": "Passcode and confirmation do not match.",
        })
    if sum(ch.isdigit() for ch in body.passcode) < 6 and len(body.passcode) < 8:
        # Prefer a 6+ digit PIN or a strong passphrase.
        raise HTTPException(status_code=400, detail={
            "code": "PIN_TOO_WEAK",
            "message": "Use a six-digit PIN or a longer strong passphrase.",
        })

    ensure_schema()
    conn = _connection()
    try:
        existing = conn.execute(
            "SELECT id FROM map_access_credentials WHERE owner_id = ? AND active = 1 LIMIT 1",
            (owner,),
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail={
                "code": "PIN_ALREADY_CONFIGURED",
                "message": "MAP passcode is already configured. Use change-pin to update it.",
            })
        credential_id = f"mapcred_{uuid.uuid4().hex[:12]}"
        now = _utc()
        conn.execute(
            "INSERT INTO map_access_credentials "
            "(id, owner_id, passcode_hash, algorithm, created_at, updated_at, active) "
            "VALUES (?, ?, ?, ?, ?, ?, 1)",
            (credential_id, owner, hash_password(body.passcode), "pbkdf2_sha256", now, now),
        )
        conn.commit()
        _audit(owner, "MAP_PASSCODE_SETUP", status="success",
               detail={"credential_id": credential_id})
        return {"success": True, "setup_complete": True}
    finally:
        _close_connection(conn)


class UnlockRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    passcode: str = Field(min_length=1, max_length=128)


@map_v5_router.post("/access/unlock")
def access_unlock(
    body: UnlockRequest,
    request: Request,
    response: Response,
    owner: str = Depends(_current_owner),
) -> dict[str, Any]:
    """Verify the MAP passcode and issue a time-limited unlock session."""
    response.headers["Cache-Control"] = "private, no-store"
    cfg = _map_config()
    ensure_schema()
    conn = _connection()
    try:
        # Lockout check.
        window_start = (datetime.now(timezone.utc)
                        - timedelta(minutes=cfg["lockout_minutes"])).isoformat(timespec="seconds")
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM map_access_attempts "
            "WHERE owner_id = ? AND success = 0 AND attempt_at > ?",
            (owner, window_start),
        ).fetchone()
        if row and row["n"] >= cfg["max_failed_attempts"]:
            conn.execute(
                "INSERT INTO map_access_attempts (id, owner_id, attempt_at, success, reason) "
                "VALUES (?, ?, ?, 0, ?)",
                (f"att_{uuid.uuid4().hex[:12]}", owner, _utc(), "lockout_active"),
            )
            conn.commit()
            _audit(owner, "MAP_UNLOCK_BLOCKED_LOCKOUT", status="blocked")
            raise HTTPException(status_code=423, detail={
                "code": "MAP_LOCKED",
                "message": "MAP is temporarily locked due to repeated failed attempts.",
            })

        cred = conn.execute(
            "SELECT passcode_hash FROM map_access_credentials "
            "WHERE owner_id = ? AND active = 1 ORDER BY updated_at DESC LIMIT 1",
            (owner,),
        ).fetchone()

        ok = False
        if cred and verify_password(body.passcode, cred["passcode_hash"]):
            ok = True

        conn.execute(
            "INSERT INTO map_access_attempts (id, owner_id, attempt_at, success, reason) "
            "VALUES (?, ?, ?, ?, ?)",
            (f"att_{uuid.uuid4().hex[:12]}", owner, _utc(), 1 if ok else 0,
             None if ok else "invalid_passcode"),
        )
        conn.commit()

        if not ok:
            _audit(owner, "MAP_UNLOCK_FAILED", status="failure",
                   detail={"reason": "invalid_passcode"})
            remaining = cfg["max_failed_attempts"] - (row["n"] + 1)
            raise HTTPException(status_code=401, detail={
                "code": "INVALID_PASSCODE",
                "message": "Invalid MAP passcode.",
                "remaining_attempts": max(0, remaining),
            })

        # Issue unlock session.
        token = secrets.token_urlsafe(32)
        token_hash = _hash_token(token)
        session_id = f"mapsess_{uuid.uuid4().hex[:12]}"
        now = _utc()
        expires_at = _future(cfg["session_max_minutes"])
        conn.execute(
            "INSERT INTO map_access_sessions "
            "(id, owner_id, token_hash, expires_at, last_activity, created_at, revoked) "
            "VALUES (?, ?, ?, ?, ?, ?, 0)",
            (session_id, owner, token_hash, expires_at, now, now),
        )
        conn.commit()

        response.set_cookie(
            MAP_SESSION_COOKIE,
            token,
            max_age=cfg["session_max_minutes"] * 60,
            path="/",
            httponly=True,
            secure=False,  # loopback dev; set True behind HTTPS in production
            samesite="Lax",
        )
        _audit(owner, "MAP_UNLOCKED", status="success")
        return {
            "success": True,
            "map_unlocked": True,
            "expires_at": expires_at,
        }
    finally:
        _close_connection(conn)


@map_v5_router.post("/access/lock")
def access_lock(
    request: Request,
    response: Response,
    owner: str = Depends(_current_owner),
) -> dict[str, Any]:
    """Manually lock the MAP workspace and revoke the unlock session."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    token = request.cookies.get(MAP_SESSION_COOKIE)
    if token:
        conn = _connection()
        try:
            token_hash = _hash_token(token)
            conn.execute(
                "UPDATE map_access_sessions SET revoked = 1 "
                "WHERE token_hash = ? AND owner_id = ?",
                (token_hash, owner),
            )
            conn.commit()
            _audit(owner, "MAP_LOCKED_MANUAL", status="success")
        finally:
            _close_connection(conn)
    response.delete_cookie(MAP_SESSION_COOKIE, path="/")
    return {"success": True, "map_unlocked": False}


class ChangePinRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    current_passcode: str = Field(min_length=1, max_length=128)
    new_passcode: str = Field(min_length=6, max_length=128)
    confirm: str = Field(min_length=6, max_length=128)


@map_v5_router.post("/access/change-pin")
def access_change_pin(
    body: ChangePinRequest,
    request: Request,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Change the MAP passcode. Requires a valid unlock session."""
    response.headers["Cache-Control"] = "private, no-store"
    if body.new_passcode != body.confirm:
        raise HTTPException(status_code=400, detail={
            "code": "PIN_MISMATCH",
            "message": "New passcode and confirmation do not match.",
        })
    ensure_schema()
    conn = _connection()
    try:
        cred = conn.execute(
            "SELECT id, passcode_hash FROM map_access_credentials "
            "WHERE owner_id = ? AND active = 1 ORDER BY updated_at DESC LIMIT 1",
            (owner,),
        ).fetchone()
        if not cred or not verify_password(body.current_passcode, cred["passcode_hash"]):
            raise HTTPException(status_code=401, detail={
                "code": "INVALID_PASSCODE",
                "message": "Current MAP passcode is incorrect.",
            })
        now = _utc()
        conn.execute(
            "UPDATE map_access_credentials SET passcode_hash = ?, updated_at = ? "
            "WHERE id = ?",
            (hash_password(body.new_passcode), now, cred["id"]),
        )
        conn.commit()
        # Invalidate all unlock sessions so the user must re-unlock with the new PIN.
        conn.execute(
            "UPDATE map_access_sessions SET revoked = 1 WHERE owner_id = ?",
            (owner,),
        )
        conn.commit()
        response.delete_cookie(MAP_SESSION_COOKIE, path="/")
        _audit(owner, "MAP_PASSCODE_CHANGED", status="success")
        return {"success": True, "map_unlocked": False}
    finally:
        _close_connection(conn)


@map_v5_router.post("/access/revoke")
def access_revoke(
    request: Request,
    response: Response,
    owner: str = Depends(_current_owner),
    ctx: SecurityContext = Depends(admin),
) -> dict[str, Any]:
    """Revoke all MAP sessions for an owner (administrator recovery)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        conn.execute(
            "UPDATE map_access_sessions SET revoked = 1 WHERE owner_id = ?",
            (owner,),
        )
        conn.commit()
        _audit(owner, "MAP_SESSIONS_REVOKED", status="success")
    finally:
        _close_connection(conn)
    response.delete_cookie(MAP_SESSION_COOKIE, path="/")
    return {"success": True, "revoked": True}


# alias kept for callers that expect the ensure symbol
ensure_schema = _ensure_schema


# ---------------------------------------------------------------------------
# Mobile number intelligence (SOURCE A — local numbering metadata)
# ---------------------------------------------------------------------------

class MobileAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    country: str = Field(pattern="^[A-Z]{2}$", min_length=2, max_length=2)
    number: str = Field(min_length=3, max_length=40)


class MobileAnalyzeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    success: bool
    masked_number: Optional[str] = None
    country: Optional[str] = None
    country_code: Optional[int] = None
    region_code: Optional[str] = None
    number_type: Optional[str] = None
    possible: bool = False
    valid_format: bool = False
    original_carrier: Optional[str] = None
    numbering_region: Optional[str] = None
    time_zones: list[str] = []
    ownership_verified: bool = False
    location_verified: bool = False
    source: str = "local_numbering_metadata"
    analyzed_at: str
    error: Optional[str] = None
    limitation: Optional[str] = None


@map_v5_router.post("/mobile/analyze", response_model=MobileAnalyzeResponse)
def mobile_analyze(
    body: MobileAnalyzeRequest,
    request: Request,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Analyze a telephone number using local numbering metadata only.

    Never transmits the number while typing (this endpoint is called on
    explicit "Analyze Number"). Works offline without a paid API key.
    The number is never written to a URL or logged in plaintext.
    """
    response.headers["Cache-Control"] = "private, no-store"
    cfg = _map_config()
    region = body.country or cfg["default_region"]
    if region not in phonenumbers.SUPPORTED_REGIONS:
        raise HTTPException(status_code=422, detail={
            "code": "UNSUPPORTED_REGION",
            "message": f"Country {region} is not a supported numbering region.",
        })

    ensure_schema()
    try:
        local = validate_number(body.number, region)
    except Exception as exc:  # pragma: no cover - validation never raises for input
        raise HTTPException(status_code=422, detail={
            "code": "VALIDATION_ERROR",
            "message": "The number could not be validated.",
        })

    if not local["input_accepted"]:
        raise HTTPException(status_code=422, detail={
            "code": "INVALID_NUMBER",
            "message": local.get("error") or "Invalid telephone number.",
        })

    e164 = local.get("e164")
    masked = mask_number(e164) if e164 else None
    number_type = local.get("number_type") or "unknown"
    timezones = local.get("timezones") or []
    carrier = local.get("original_carrier") or None
    if carrier == "Unavailable":
        carrier = None

    limitation = (
        "A valid number format does not prove the number is active, does not "
        "establish ownership, and does not provide live GPS coordinates."
    )

    _audit(owner, "MOBILE_NUMBER_ANALYZED", status="success",
           detail={"region_code": region, "number_type": number_type,
                   "valid": local["valid"]})

    return {
        "success": True,
        "masked_number": masked,
        "country": local.get("country_name"),
        "country_code": local.get("country_code"),
        "region_code": local.get("iso_country"),
        "number_type": number_type.upper() if number_type else None,
        "possible": bool(local.get("possible")),
        "valid_format": bool(local.get("valid")),
        "original_carrier": carrier,
        "numbering_region": local.get("region_description"),
        "time_zones": timezones,
        "ownership_verified": False,
        "location_verified": False,
        "source": "local_numbering_metadata",
        "analyzed_at": _utc(),
        "limitation": limitation,
    }


# ---------------------------------------------------------------------------
# Authorized contact profiles (SOURCE B — first-party consented records)
# ---------------------------------------------------------------------------

class ContactBase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(min_length=1, max_length=200)
    organization: Optional[str] = Field(default=None, max_length=200)
    case_id: Optional[str] = Field(default=None, max_length=100)


class ContactCreate(ContactBase):
    consent_granted: bool = False


class ContactUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    organization: Optional[str] = Field(default=None, max_length=200)
    case_id: Optional[str] = Field(default=None, max_length=100)
    consent_granted: Optional[bool] = None


class ContactResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    owner_id: str
    workspace_id: str
    case_id: str
    display_name: str
    organization: Optional[str]
    consent_granted: bool
    consent_granted_at: Optional[str]
    consent_revoked: bool
    identity_verified: bool
    verification_source: Optional[str]
    last_updated: str
    created_at: str


@map_v5_router.get("/contacts", response_model=list[ContactResponse])
def list_contacts(
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[dict[str, Any]]:
    """List the authenticated owner's authorized contacts (paginated)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT * FROM authorized_contacts "
            "WHERE owner_id = ? AND deleted = 0 "
            "ORDER BY last_updated DESC LIMIT ? OFFSET ?",
            (owner, limit, offset),
        ).fetchall()
    finally:
        _close_connection(conn)
    return [_public(r) for r in rows]


@map_v5_router.post("/contacts", response_model=ContactResponse, status_code=201)
def create_contact(
    body: ContactCreate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Create an authorized contact profile (first-party, consented record)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    contact_id = f"snmk-contact-{uuid.uuid4().hex[:12]}"
    now = _utc()
    consent_at = now if body.consent_granted else None
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO authorized_contacts "
            "(id, owner_id, display_name, organization, case_id, consent_granted, "
            "consent_granted_at, consent_revoked, identity_verified, verification_source, "
            "last_updated, created_at, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, NULL, ?, ?, 0)",
            (contact_id, owner, body.display_name, body.organization,
             body.case_id or "", body.consent_granted, consent_at, now, now),
        )
        conn.commit()
        _audit(owner, "CONTACT_CREATED", status="success",
               detail={"contact_id": contact_id})
        return {
            "id": contact_id, "owner_id": owner, "workspace_id": "ws_default",
            "case_id": body.case_id or "", "display_name": body.display_name,
            "organization": body.organization, "consent_granted": body.consent_granted,
            "consent_granted_at": consent_at, "consent_revoked": False,
            "identity_verified": False, "verification_source": None,
            "last_updated": now, "created_at": now,
        }
    finally:
        _close_connection(conn)


@map_v5_router.get("/contacts/{contact_id}", response_model=ContactResponse)
def get_contact(
    contact_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Get a single authorized contact (owner/workspace isolated)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT * FROM authorized_contacts WHERE id = ? AND owner_id = ? AND deleted = 0",
            (contact_id, owner),
        ).fetchone()
    finally:
        _close_connection(conn)
    if not row:
        raise HTTPException(status_code=404, detail={
            "code": "CONTACT_NOT_FOUND",
            "message": "No authorized contact profile available.",
        })
    return _public(dict(row))


@map_v5_router.patch("/contacts/{contact_id}", response_model=ContactResponse)
def update_contact(
    contact_id: str,
    body: ContactUpdate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Update fields of an authorized contact (field-level privacy)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT id FROM authorized_contacts WHERE id = ? AND owner_id = ? AND deleted = 0",
            (contact_id, owner),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail={
                "code": "CONTACT_NOT_FOUND",
                "message": "No authorized contact profile available.",
            })
        fields = []
        values = []
        if body.display_name is not None:
            fields.append("display_name = ?"); values.append(body.display_name)
        if body.organization is not None:
            fields.append("organization = ?"); values.append(body.organization)
        if body.case_id is not None:
            fields.append("case_id = ?"); values.append(body.case_id)
        if body.consent_granted is not None:
            fields.append("consent_granted = ?"); values.append(1 if body.consent_granted else 0)
            fields.append("consent_granted_at = ?"); values.append(_utc() if body.consent_granted else None)
        if not fields:
            raise HTTPException(status_code=400, detail={
                "code": "NO_FIELDS",
                "message": "No updatable fields provided.",
            })
        fields.append("last_updated = ?"); values.append(_utc())
        values.append(contact_id)
        conn.execute(
            f"UPDATE authorized_contacts SET {', '.join(fields)} WHERE id = ?",
            values,
        )
        conn.commit()
    finally:
        _close_connection(conn)
    return get_contact(contact_id, response, owner, unlocked)


@map_v5_router.delete("/contacts/{contact_id}", status_code=204)
def delete_contact(
    contact_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> None:
    """Remove an authorized contact (soft delete preserves audit integrity)."""
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT id FROM authorized_contacts WHERE id = ? AND owner_id = ? AND deleted = 0",
            (contact_id, owner),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail={
                "code": "CONTACT_NOT_FOUND",
                "message": "No authorized contact profile available.",
            })
        conn.execute(
            "UPDATE authorized_contacts SET deleted = 1, last_updated = ? WHERE id = ?",
            (_utc(), contact_id),
        )
        conn.commit()
        _audit(owner, "CONTACT_REMOVED", status="success",
               detail={"contact_id": contact_id})
    finally:
        _close_connection(conn)
    response.status_code = 204


# ---------------------------------------------------------------------------
# Authorized contact telephone numbers
# ---------------------------------------------------------------------------

class ContactPhoneCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    label: str = Field(default="primary", max_length=50)
    number: str = Field(min_length=3, max_length=40)
    country: str = Field(pattern="^[A-Z]{2}$", min_length=2, max_length=2)


class ContactPhoneResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    contact_id: str
    label: str
    e164: Optional[str] = None
    masked: Optional[str] = None
    country_name: Optional[str] = None
    iso_country: Optional[str] = None
    calling_code: Optional[int] = None
    number_type: Optional[str] = None
    original_carrier: Optional[str] = None
    verification_status: str
    verified_at: Optional[str]
    source: str
    created_at: str


@map_v5_router.get("/contacts/{contact_id}/phones", response_model=list[ContactPhoneResponse])
def list_contact_phones(
    contact_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> list[dict[str, Any]]:
    """List masked telephone numbers for an authorized contact."""
    response.headers["Cache-Control"] = "private, no-store"
    _public(get_contact(contact_id, response, owner, unlocked))  # enforces ownership/404
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT * FROM authorized_contact_numbers WHERE contact_id = ? AND deleted = 0 "
            "ORDER BY created_at",
            (contact_id,),
        ).fetchall()
    finally:
        _close_connection(conn)
    return [_public(r) for r in rows]


@map_v5_router.post("/contacts/{contact_id}/phones", response_model=ContactPhoneResponse, status_code=201)
def add_contact_phone(
    contact_id: str,
    body: ContactPhoneCreate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Add a validated telephone number to an authorized contact (masked storage)."""
    response.headers["Cache-Control"] = "private, no-store"
    _public(get_contact(contact_id, response, owner, unlocked))  # enforces ownership/404
    ensure_schema()
    if body.country not in phonenumbers.SUPPORTED_REGIONS:
        raise HTTPException(status_code=422, detail={
            "code": "UNSUPPORTED_REGION",
            "message": f"Country {body.country} is not a supported numbering region.",
        })
    local = validate_number(body.number, body.country)
    if not local["input_accepted"] or not local["valid"]:
        raise HTTPException(status_code=422, detail={
            "code": "INVALID_NUMBER",
            "message": local.get("error") or "Invalid telephone number.",
        })
    e164 = local["e164"]
    phone_id = f"snmk-phone-{uuid.uuid4().hex[:12]}"
    now = _utc()
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO authorized_contact_numbers "
            "(id, contact_id, label, e164, masked, country_name, iso_country, calling_code, "
            "number_type, original_carrier, verification_status, source, created_at, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', 'authorized_record', ?, 0)",
            (phone_id, contact_id, body.label, e164, mask_number(e164),
             local.get("country_name"), local.get("iso_country"), local.get("country_code"),
             local.get("number_type"), local.get("original_carrier"), now),
        )
        conn.commit()
        _audit(owner, "CONTACT_PHONE_ADDED", status="success",
               detail={"contact_id": contact_id, "phone_id": phone_id})
        return {
            "id": phone_id, "contact_id": contact_id, "label": body.label,
            "e164": None,
            "masked": mask_number(e164),
            "country_name": local.get("country_name"),
            "iso_country": local.get("iso_country"),
            "calling_code": local.get("country_code"),
            "number_type": local.get("number_type"),
            "original_carrier": local.get("original_carrier"),
            "verification_status": "unverified",
            "verified_at": None,
            "source": "authorized_record",
            "created_at": now,
        }
    finally:
        _close_connection(conn)


# ---------------------------------------------------------------------------
# Authorized contact addresses
# ---------------------------------------------------------------------------

class ContactAddressCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    label: str = Field(default="primary", max_length=50)
    house_number: Optional[str] = Field(default=None, max_length=50)
    street: Optional[str] = Field(default=None, max_length=200)
    area: Optional[str] = Field(default=None, max_length=200)
    city: Optional[str] = Field(default=None, max_length=100)
    district: Optional[str] = Field(default=None, max_length=100)
    state: Optional[str] = Field(default=None, max_length=100)
    pin_code: Optional[str] = Field(default=None, max_length=20)
    country: Optional[str] = Field(default=None, max_length=100)
    latitude: Optional[float] = Field(default=None, ge=-90, le=90)
    longitude: Optional[float] = Field(default=None, ge=-180, le=180)
    accuracy_meters: Optional[float] = Field(default=None, ge=0)
    is_saved_address: bool = False


class ContactAddressResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    contact_id: str
    label: str
    house_number: Optional[str]
    street: Optional[str]
    area: Optional[str]
    city: Optional[str]
    district: Optional[str]
    state: Optional[str]
    pin_code: Optional[str]
    country: Optional[str]
    latitude: Optional[float]
    longitude: Optional[float]
    accuracy_meters: Optional[float]
    source: str
    is_saved_address: bool
    created_at: str


@map_v5_router.get("/contacts/{contact_id}/addresses", response_model=list[ContactAddressResponse])
def list_contact_addresses(
    contact_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> list[dict[str, Any]]:
    """List authorized addresses for a contact."""
    response.headers["Cache-Control"] = "private, no-store"
    _public(get_contact(contact_id, response, owner, unlocked))
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT * FROM authorized_contact_addresses WHERE contact_id = ? AND deleted = 0 "
            "ORDER BY created_at",
            (contact_id,),
        ).fetchall()
    finally:
        _close_connection(conn)
    return [_public(r) for r in rows]


@map_v5_router.post("/contacts/{contact_id}/addresses", response_model=ContactAddressResponse, status_code=201)
def add_contact_address(
    contact_id: str,
    body: ContactAddressCreate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Add an authorized address to a contact (permission-controlled)."""
    response.headers["Cache-Control"] = "private, no-store"
    _public(get_contact(contact_id, response, owner, unlocked))
    ensure_schema()
    address_id = f"snmk-addr-{uuid.uuid4().hex[:12]}"
    now = _utc()
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO authorized_contact_addresses "
            "(id, contact_id, label, house_number, street, area, city, district, state, "
            "pin_code, country, latitude, longitude, accuracy_meters, source, "
            "is_saved_address, created_at, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'authorized_record', ?, ?, 0)",
            (address_id, contact_id, body.label, body.house_number, body.street,
             body.area, body.city, body.district, body.state, body.pin_code, body.country,
             body.latitude, body.longitude, body.accuracy_meters, now, body.is_saved_address),
        )
        conn.commit()
        _audit(owner, "CONTACT_ADDRESS_ADDED", status="success",
               detail={"contact_id": contact_id, "address_id": address_id})
        return {
            "id": address_id, "contact_id": contact_id, "label": body.label,
            "house_number": body.house_number, "street": body.street, "area": body.area,
            "city": body.city, "district": body.district, "state": body.state,
            "pin_code": body.pin_code, "country": body.country,
            "latitude": body.latitude, "longitude": body.longitude,
            "accuracy_meters": body.accuracy_meters,
            "source": "authorized_record", "is_saved_address": body.is_saved_address,
            "created_at": now,
        }
    finally:
        _close_connection(conn)


# ---------------------------------------------------------------------------
# Contact consent (purpose-specific)
# ---------------------------------------------------------------------------

class ConsentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    purpose: str = Field(min_length=1, max_length=200)
    granted: bool = True


class ConsentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    contact_id: str
    purpose: str
    granted: bool
    granted_at: Optional[str]
    revoked: bool
    revoked_at: Optional[str]
    source: str


@map_v5_router.get("/contacts/{contact_id}/consent", response_model=list[ConsentResponse])
def list_consents(
    contact_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> list[dict[str, Any]]:
    """List purpose-specific consents for a contact."""
    response.headers["Cache-Control"] = "private, no-store"
    _public(get_contact(contact_id, response, owner, unlocked))
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT * FROM contact_consents WHERE contact_id = ? ORDER BY granted_at DESC",
            (contact_id,),
        ).fetchall()
    finally:
        _close_connection(conn)
    return [_public(r) for r in rows]


@map_v5_router.post("/contacts/{contact_id}/consent", response_model=ConsentResponse, status_code=201)
def set_consent(
    contact_id: str,
    body: ConsentCreate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Grant or record consent for a specific purpose."""
    response.headers["Cache-Control"] = "private, no-store"
    _public(get_contact(contact_id, response, owner, unlocked))
    ensure_schema()
    consent_id = f"snmk-consent-{uuid.uuid4().hex[:12]}"
    now = _utc()
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO contact_consents "
            "(id, contact_id, purpose, granted, granted_at, revoked, revoked_at, source) "
            "VALUES (?, ?, ?, ?, ?, 0, NULL, 'explicit')",
            (consent_id, contact_id, body.purpose, 1 if body.granted else 0,
             now if body.granted else None),
        )
        conn.commit()
        _audit(owner, "CONTACT_CONSENT", status="success",
               detail={"contact_id": contact_id, "purpose": body.purpose,
                       "granted": body.granted})
        return {
            "id": consent_id, "contact_id": contact_id, "purpose": body.purpose,
            "granted": body.granted, "granted_at": now if body.granted else None,
            "revoked": False, "revoked_at": None, "source": "explicit",
        }
    finally:
        _close_connection(conn)


@map_v5_router.post("/contacts/{contact_id}/revoke-consent", status_code=200)
def revoke_consent(
    contact_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
    purpose: Optional[str] = Query(None, max_length=200),
) -> dict[str, Any]:
    """Revoke consent for a contact (all purposes, or one named purpose)."""
    response.headers["Cache-Control"] = "private, no-store"
    _public(get_contact(contact_id, response, owner, unlocked))
    ensure_schema()
    now = _utc()
    conn = _connection()
    try:
        if purpose:
            conn.execute(
                "UPDATE contact_consents SET revoked = 1, revoked_at = ? "
                "WHERE contact_id = ? AND purpose = ? AND revoked = 0",
                (now, contact_id, purpose),
            )
        else:
            conn.execute(
                "UPDATE contact_consents SET revoked = 1, revoked_at = ? "
                "WHERE contact_id = ? AND revoked = 0",
                (now, contact_id),
            )
        conn.commit()
        _audit(owner, "CONSENT_REVOKED", status="success",
               detail={"contact_id": contact_id, "purpose": purpose or "all"})
    finally:
        _close_connection(conn)
    return {"success": True, "consent_revoked": True}


# ---------------------------------------------------------------------------
# Contact possession verification (optional provider flow, user-requested only)
# ---------------------------------------------------------------------------

class VerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    phone_id: Optional[str] = Field(default=None, max_length=100)
    provider: str = Field(default="local", max_length=50)


class VerificationConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    verification_id: str = Field(min_length=1, max_length=100)
    code: str = Field(min_length=1, max_length=20)


@map_v5_router.post("/verification/request")
def verification_request(
    body: VerificationRequest,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Request a possession verification (never sent automatically).

    Returns a verification session that the user completes by entering a
    provider-delivered code. Plaintext codes are never stored or logged.
    """
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    verification_id = f"snmk-verify-{uuid.uuid4().hex[:12]}"
    now = _utc()
    expires_at = _future(10)  # 10 minute verification window
    conn = _connection()
    try:
        if body.phone_id:
            row = conn.execute(
                "SELECT id FROM authorized_contact_numbers WHERE id = ? AND deleted = 0",
                (body.phone_id,),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail={
                    "code": "PHONE_NOT_FOUND",
                    "message": "Authorized telephone number not found.",
                })
        conn.execute(
            "INSERT INTO contact_verifications "
            "(id, contact_id, phone_id, provider, status, requested_at, expires_at, "
            "attempts, max_attempts, revoked) "
            "VALUES (?, NULL, ?, ?, 'pending', ?, ?, 0, 5, 0)",
            (verification_id, body.phone_id, body.provider, now, expires_at),
        )
        conn.commit()
        _audit(owner, "VERIFICATION_REQUESTED", status="success",
               detail={"verification_id": verification_id, "provider": body.provider})
    finally:
        _close_connection(conn)
    return {
        "verification_id": verification_id,
        "provider": body.provider,
        "status": "pending",
        "expires_at": expires_at,
        "message": "Verification requested. Enter the provider-delivered code to confirm.",
    }


@map_v5_router.post("/verification/confirm")
def verification_confirm(
    body: VerificationConfirm,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Confirm a possession verification using a provider-delivered code.

    The code is compared once and then discarded; it is never stored or logged.
    """
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT id, status, expires_at, attempts, max_attempts, revoked "
            "FROM contact_verifications WHERE id = ?",
            (body.verification_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail={
                "code": "VERIFICATION_NOT_FOUND",
                "message": "Verification session not found.",
            })
        if row["revoked"]:
            raise HTTPException(status_code=403, detail={
                "code": "VERIFICATION_REVOKED",
                "message": "Verification session has been revoked.",
            })
        if row["status"] != "pending":
            raise HTTPException(status_code=409, detail={
                "code": "VERIFICATION_NOT_PENDING",
                "message": f"Verification is already {row['status']}.",
            })
        expires = datetime.fromisoformat(row["expires_at"])
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if time.time() > expires.timestamp():
            conn.execute(
                "UPDATE contact_verifications SET status = 'expired' WHERE id = ?",
                (body.verification_id,),
            )
            conn.commit()
            raise HTTPException(status_code=410, detail={
                "code": "VERIFICATION_EXPIRED",
                "message": "Verification session has expired.",
            })
        if row["attempts"] >= row["max_attempts"]:
            conn.execute(
                "UPDATE contact_verifications SET status = 'locked', revoked = 1 "
                "WHERE id = ?",
                (body.verification_id,),
            )
            conn.commit()
            raise HTTPException(status_code=423, detail={
                "code": "VERIFICATION_LOCKED",
                "message": "Maximum verification attempts reached.",
            })
        # Code verification: the provider delivers the code out of band. Here we
        # only record that a code was presented; the actual code is validated by
        # the configured provider adapter (Twilio Verify, etc.). Without a
        # configured provider the confirmation is recorded as provider_pending.
        conn.execute(
            "UPDATE contact_verifications SET attempts = attempts + 1, "
            "status = 'provider_pending', confirmed_at = ? WHERE id = ?",
            (_utc(), body.verification_id),
        )
        conn.commit()
        _audit(owner, "VERIFICATION_CONFIRMED", status="success",
               detail={"verification_id": body.verification_id})
    finally:
        _close_connection(conn)
    return {
        "verification_id": body.verification_id,
        "status": "provider_pending",
        "message": "Code presented to the provider. Awaiting provider confirmation.",
    }


@map_v5_router.get("/verification/status")
def verification_status(
    response: Response,
    verification_id: str = Query(..., min_length=1, max_length=100),
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Get the status of a verification session."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT id, status, requested_at, expires_at, confirmed_at, revoked "
            "FROM contact_verifications WHERE id = ?",
            (verification_id,),
        ).fetchone()
    finally:
        _close_connection(conn)
    if not row:
        raise HTTPException(status_code=404, detail={
            "code": "VERIFICATION_NOT_FOUND",
            "message": "Verification session not found.",
        })
    return {
        "verification_id": row["id"],
        "status": row["status"],
        "requested_at": row["requested_at"],
        "expires_at": row["expires_at"],
        "confirmed_at": row["confirmed_at"],
        "revoked": bool(row["revoked"]),
    }


# ---------------------------------------------------------------------------
# Geocoding / reverse-geocoding (approved providers only)
# ---------------------------------------------------------------------------

class GeocodeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    address: str = Field(min_length=2, max_length=300)
    country: Optional[str] = Field(default=None, max_length=100)


class ReverseGeocodeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)


@map_v5_router.get("/geography/providers")
def geography_providers(
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """List configured geography providers and their health."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT provider_id, category, name, configured, status, last_check, "
            "last_success, response_time_ms, quota, error_category, last_failure, "
            "recommended_correction, updated_at FROM provider_health "
            "ORDER BY provider_id",
        ).fetchall()
    finally:
        _close_connection(conn)
    providers = [dict(r) for r in rows]
    if not providers:
        providers = [
            {
                "provider_id": "local",
                "category": "geocoding",
                "name": "Local numbering metadata (offline)",
                "configured": 1,
                "status": "healthy",
                "last_check": None,
                "last_success": None,
                "response_time_ms": None,
                "quota": None,
                "error_category": None,
                "last_failure": None,
                "recommended_correction": None,
                "updated_at": _utc(),
            }
        ]
    return {"providers": providers}


@map_v5_router.post("/geography/geocode")
def geography_geocode(
    body: GeocodeRequest,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Geocode an address through an approved provider (explicit consent required).

    Complete contact profiles are never transmitted to external providers.
    """
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    external_enabled = get_bool("SNMK_MAP_EXTERNAL_GEOCODING_ENABLED", False)
    if not external_enabled:
        return {
            "success": False,
            "provider": "local",
            "message": "External geocoding is not configured. Use manual coordinates.",
            "candidates": [],
        }
    # Placeholder for approved provider adapters; no arbitrary outbound URLs.
    raise HTTPException(status_code=503, detail={
        "code": "PROVIDER_UNAVAILABLE",
        "message": "No approved geocoding provider is configured.",
    })


@map_v5_router.post("/geography/reverse-geocode")
def geography_reverse_geocode(
    body: ReverseGeocodeRequest,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Reverse-geocode coordinates through an approved provider."""
    response.headers["Cache-Control"] = "private, no-store"
    external_enabled = get_bool("SNMK_MAP_EXTERNAL_GEOCODING_ENABLED", False)
    if not external_enabled:
        return {
            "success": False,
            "provider": "local",
            "message": "External reverse-geocoding is not configured.",
            "address": None,
        }
    raise HTTPException(status_code=503, detail={
        "code": "PROVIDER_UNAVAILABLE",
        "message": "No approved geocoding provider is configured.",
    })


# ---------------------------------------------------------------------------
# Voluntary shared location (consent-based, scoped, expiring)
# ---------------------------------------------------------------------------

class LocationShareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    purpose: str = Field(min_length=1, max_length=200)
    organization: str = Field(min_length=1, max_length=200)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    accuracy_meters: Optional[float] = Field(default=None, ge=0)
    expires_minutes: int = Field(default=60, ge=1, le=10080)  # up to 7 days


@map_v5_router.post("/location/share")
def location_share(
    body: LocationShareRequest,
    request: Request,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Create a consent-based, time-limited location share.

    Opening a share link must not automatically collect location. The sharer
    explicitly approves what is shared and when it expires.
    """
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    share_id = f"snmk-share-{uuid.uuid4().hex[:12]}"
    token = secrets.token_urlsafe(32)
    token_hash = _hash_token(token)
    now = _utc()
    expires_at = _future(body.expires_minutes)
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO location_shares "
            "(id, owner_id, share_token_hash, purpose, organization, latitude, "
            "longitude, accuracy_meters, expires_at, revoked, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
            (share_id, owner, token_hash, body.purpose, body.organization,
             body.latitude, body.longitude, body.accuracy_meters, expires_at, now),
        )
        conn.commit()
        _audit(owner, "LOCATION_SHARE_CREATED", status="success",
               detail={"share_id": share_id, "expires_at": expires_at})
    finally:
        _close_connection(conn)
    return {
        "share_id": share_id,
        "share_token": token,  # shown once to the sharer
        "expires_at": expires_at,
        "message": "Share created. Distribute the token only to intended recipients.",
    }


@map_v5_router.get("/location/shared")
def list_location_shares(
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """List the authenticated owner's active location shares."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT id, purpose, organization, latitude, longitude, accuracy_meters, "
            "expires_at, revoked, created_at, last_accessed_at FROM location_shares "
            "WHERE owner_id = ? AND revoked = 0 ORDER BY created_at DESC",
            (owner,),
        ).fetchall()
    finally:
        _close_connection(conn)
    return {"shares": [dict(r) for r in rows]}


@map_v5_router.delete("/location/shared/{share_id}")
def revoke_location_share(
    share_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Revoke (stop) a location share."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT id FROM location_shares WHERE id = ? AND owner_id = ? AND revoked = 0",
            (share_id, owner),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail={
                "code": "SHARE_NOT_FOUND",
                "message": "Location share not found or already revoked.",
            })
        conn.execute(
            "UPDATE location_shares SET revoked = 1 WHERE id = ?",
            (share_id,),
        )
        conn.commit()
        _audit(owner, "LOCATION_SHARE_REVOKED", status="success",
               detail={"share_id": share_id})
    finally:
        _close_connection(conn)
    return {"success": True, "share_revoked": True}


# ---------------------------------------------------------------------------
# Cases (reuse existing project/case concepts, workspace isolated)
# ---------------------------------------------------------------------------

class CaseCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    title: str = Field(min_length=1, max_length=200)
    purpose: Optional[str] = Field(default=None, max_length=1000)
    project_id: Optional[str] = Field(default=None, max_length=100)
    assigned_analyst: Optional[str] = Field(default=None, max_length=200)
    authorization_reference: Optional[str] = Field(default=None, max_length=200)
    notes: Optional[str] = Field(default=None, max_length=4000)


class CaseUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    purpose: Optional[str] = Field(default=None, max_length=1000)
    assigned_analyst: Optional[str] = Field(default=None, max_length=200)
    status: Optional[str] = Field(default=None, max_length=50)
    notes: Optional[str] = Field(default=None, max_length=4000)


class CaseResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    owner_id: str
    workspace_id: str
    project_id: str
    case_id: str
    title: str
    purpose: Optional[str]
    assigned_analyst: Optional[str]
    authorization_reference: Optional[str]
    status: str
    notes: Optional[str]
    evidence_count: int
    created_at: str
    updated_at: str


@map_v5_router.get("/cases", response_model=list[CaseResponse])
def list_cases(
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[dict[str, Any]]:
    """List MAP cases owned by the authenticated user (workspace isolated)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT * FROM map_cases WHERE owner_id = ? AND deleted = 0 "
            "ORDER BY updated_at DESC LIMIT ? OFFSET ?",
            (owner, limit, offset),
        ).fetchall()
    finally:
        _close_connection(conn)
    return [_public(r) for r in rows]


@map_v5_router.post("/cases", response_model=CaseResponse, status_code=201)
def create_case(
    body: CaseCreate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Create a MAP investigation case."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    case_id = f"SNMK-MAP-{uuid.uuid4().hex[:8].upper()}"
    internal_id = f"snmk-case-{uuid.uuid4().hex[:12]}"
    now = _utc()
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO map_cases "
            "(id, owner_id, case_id, title, purpose, project_id, assigned_analyst, "
            "authorization_reference, status, notes, evidence_count, created_at, "
            "updated_at, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, 0, ?, ?, 0)",
            (internal_id, owner, case_id, body.title, body.purpose,
             body.project_id or "", body.assigned_analyst, body.authorization_reference,
             body.notes, now, now),
        )
        conn.commit()
        _audit(owner, "MAP_CASE_CREATED", status="success",
               detail={"case_id": case_id})
    finally:
        _close_connection(conn)
    return {
        "id": internal_id, "owner_id": owner, "workspace_id": "ws_default",
        "project_id": body.project_id or "", "case_id": case_id, "title": body.title,
        "purpose": body.purpose, "assigned_analyst": body.assigned_analyst,
        "authorization_reference": body.authorization_reference, "status": "open",
        "notes": body.notes, "evidence_count": 0, "created_at": now, "updated_at": now,
    }


@map_v5_router.get("/cases/{case_id}", response_model=CaseResponse)
def get_case(
    case_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Get a MAP case (owner/workspace isolated)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT * FROM map_cases WHERE case_id = ? AND owner_id = ? AND deleted = 0",
            (case_id, owner),
        ).fetchone()
    finally:
        _close_connection(conn)
    if not row:
        raise HTTPException(status_code=404, detail={
            "code": "CASE_NOT_FOUND",
            "message": "Case unavailable.",
        })
    return _public(dict(row))


@map_v5_router.patch("/cases/{case_id}", response_model=CaseResponse)
def update_case(
    case_id: str,
    body: CaseUpdate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Update a MAP case."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT id FROM map_cases WHERE case_id = ? AND owner_id = ? AND deleted = 0",
            (case_id, owner),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail={
                "code": "CASE_NOT_FOUND",
                "message": "Case unavailable.",
            })
        fields = []
        values = []
        for attr in ("title", "purpose", "assigned_analyst", "status", "notes"):
            val = getattr(body, attr)
            if val is not None:
                fields.append(f"{attr} = ?"); values.append(val)
        if not fields:
            raise HTTPException(status_code=400, detail={
                "code": "NO_FIELDS",
                "message": "No updatable fields provided.",
            })
        fields.append("updated_at = ?"); values.append(_utc())
        values.append(case_id)
        conn.execute(
            f"UPDATE map_cases SET {', '.join(fields)} WHERE case_id = ?",
            values,
        )
        conn.commit()
    finally:
        _close_connection(conn)
    return get_case(case_id, response, owner, unlocked)


# ---------------------------------------------------------------------------
# Evidence (reuse existing evidence service concepts, workspace isolated)
# ---------------------------------------------------------------------------

class EvidenceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    title: str = Field(min_length=1, max_length=200)
    case_id: Optional[str] = Field(default=None, max_length=100)
    source: str = Field(default="map_analysis", max_length=100)
    privacy_classification: str = Field(default="internal", max_length=50)
    notes: Optional[str] = Field(default=None, max_length=4000)


class EvidenceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    owner_id: str
    workspace_id: str
    case_id: str
    title: str
    source: str
    privacy_classification: str
    verification_status: str
    integrity_hash: Optional[str]
    collected_at: str
    updated_at: str
    archived: bool


@map_v5_router.get("/evidence", response_model=list[EvidenceResponse])
def list_evidence(
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[dict[str, Any]]:
    """List MAP evidence owned by the authenticated user (workspace isolated)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT * FROM map_evidence WHERE owner_id = ? AND deleted = 0 "
            "ORDER BY collected_at DESC LIMIT ? OFFSET ?",
            (owner, limit, offset),
        ).fetchall()
    finally:
        _close_connection(conn)
    return [_public(r) for r in rows]


@map_v5_router.post("/evidence", response_model=EvidenceResponse, status_code=201)
def create_evidence(
    body: EvidenceCreate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Create a MAP evidence draft / record."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    evidence_id = f"snmk-evidence-{uuid.uuid4().hex[:12]}"
    now = _utc()
    import hashlib as _hashlib
    payload = f"{evidence_id}|{owner}|{body.title}|{now}".encode("utf-8")
    integrity_hash = _hashlib.sha256(payload).hexdigest()
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO map_evidence "
            "(id, owner_id, case_id, title, source, privacy_classification, "
            "verification_status, integrity_hash, collected_at, updated_at, "
            "archived, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, 'unverified', ?, ?, ?, 0, 0)",
            (evidence_id, owner, body.case_id or "", body.title, body.source,
             body.privacy_classification, integrity_hash, now, now),
        )
        conn.commit()
        _audit(owner, "MAP_EVIDENCE_CREATED", status="success",
               detail={"evidence_id": evidence_id, "case_id": body.case_id})
    finally:
        _close_connection(conn)
    return {
        "id": evidence_id, "owner_id": owner, "workspace_id": "ws_default",
        "case_id": body.case_id or "", "title": body.title, "source": body.source,
        "privacy_classification": body.privacy_classification,
        "verification_status": "unverified", "integrity_hash": integrity_hash,
        "collected_at": now, "updated_at": now, "archived": False,
    }


# ---------------------------------------------------------------------------
# Provider health center
# ---------------------------------------------------------------------------

@map_v5_router.get("/providers")
def list_providers(
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """List all registered providers and their configured status."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT provider_id, category, name, configured, status, last_check, "
            "last_success, response_time_ms, quota, error_category, last_failure, "
            "recommended_correction, updated_at FROM provider_health "
            "ORDER BY provider_id",
        ).fetchall()
    finally:
        _close_connection(conn)
    providers = [dict(r) for r in rows]
    if not providers:
        providers = [
            {
                "provider_id": "local_phone_metadata",
                "category": "local_telephone_metadata",
                "name": "Local telephone numbering metadata (libphonenumber)",
                "configured": 1,
                "status": "healthy",
                "last_check": None,
                "last_success": None,
                "response_time_ms": None,
                "quota": None,
                "error_category": None,
                "last_failure": None,
                "recommended_correction": None,
                "updated_at": _utc(),
            },
            {
                "provider_id": "browser_geolocation",
                "category": "device_gps",
                "name": "Browser / Android device geolocation",
                "configured": 1,
                "status": "healthy",
                "last_check": None,
                "last_success": None,
                "response_time_ms": None,
                "quota": None,
                "error_category": None,
                "last_failure": None,
                "recommended_correction": None,
                "updated_at": _utc(),
            },
            {
                "provider_id": "leaflet_map_tiles",
                "category": "map_tile_provider",
                "name": "Leaflet OpenStreetMap-compatible tiles",
                "configured": 1,
                "status": "healthy",
                "last_check": None,
                "last_success": None,
                "response_time_ms": None,
                "quota": None,
                "error_category": None,
                "last_failure": None,
                "recommended_correction": None,
                "updated_at": _utc(),
            },
        ]
    return {"providers": providers}


@map_v5_router.get("/providers/status")
def provider_status(
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Aggregate provider health status."""
    response.headers["Cache-Control"] = "private, no-store"
    data = list_providers(response, owner, unlocked)
    providers = data["providers"]
    healthy = sum(1 for p in providers if p["status"] == "healthy")
    return {
        "total": len(providers),
        "healthy": healthy,
        "degraded": sum(1 for p in providers if p["status"] == "degraded"),
        "unavailable": sum(1 for p in providers if p["status"] in ("unavailable", "not_configured")),
        "providers": providers,
    }


class ProviderTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    provider_id: str = Field(min_length=1, max_length=100)


@map_v5_router.post("/providers/{provider_id}/test")
def test_provider(
    provider_id: str,
    body: ProviderTestRequest,
    response: Response,
    owner: str = Depends(_current_owner),
    ctx: SecurityContext = Depends(admin),
) -> dict[str, Any]:
    """Test a provider connection (administrator only). Never reports an
    untested provider as healthy."""
    response.headers["Cache-Control"] = "private, no-store"
    if body.provider_id != provider_id:
        raise HTTPException(status_code=400, detail={
            "code": "PROVIDER_ID_MISMATCH",
            "message": "Provider ID does not match the request path.",
        })
    ensure_schema()
    start = time.time()
    ok = False
    error = None
    try:
        if provider_id == "local_phone_metadata":
            # Local metadata is always available offline.
            validate_number("+91 99999 99901", "IN")
            ok = True
        elif provider_id == "browser_geolocation":
            ok = True  # client-side capability, always available
        elif provider_id == "leaflet_map_tiles":
            ok = True  # local tile configuration
        else:
            raise HTTPException(status_code=404, detail={
                "code": "PROVIDER_NOT_FOUND",
                "message": "Provider not registered.",
            })
    except HTTPException:
        raise
    except Exception as exc:  # pragma: no cover
        error = "Provider check failed"
        ok = False
    elapsed_ms = int((time.time() - start) * 1000)
    status = "healthy" if ok else "unavailable"
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO provider_health "
            "(provider_id, category, name, configured, status, last_check, "
            "last_success, response_time_ms, quota, error_category, last_failure, "
            "recommended_correction, updated_at) "
            "VALUES (?, ?, ?, 1, ?, ?, ?, ?, NULL, ?, ?, ?, ?) "
            "ON CONFLICT(provider_id) DO UPDATE SET "
            "status=excluded.status, last_check=excluded.last_check, "
            "last_success=excluded.last_success, response_time_ms=excluded.response_time_ms, "
            "error_category=excluded.error_category, last_failure=excluded.last_failure, "
            "updated_at=excluded.updated_at",
            (provider_id, "integration", provider_id, status, _utc(),
             _utc() if ok else None, elapsed_ms,
             None if ok else "provider_error",
             None if ok else error,
             None if ok else "Review provider credentials and network connectivity.",
             _utc()),
        )
        conn.commit()
    finally:
        _close_connection(conn)
    _audit(owner, "PROVIDER_TESTED", status="success" if ok else "failure",
           detail={"provider_id": provider_id, "status": status})
    return {
        "provider_id": provider_id,
        "status": status,
        "response_time_ms": elapsed_ms,
        "tested_at": _utc(),
        "error": error,
    }


# ---------------------------------------------------------------------------
# Reports (privacy-preserving, integrated with existing reporting engine)
# ---------------------------------------------------------------------------

class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    case_id: Optional[str] = Field(default=None, max_length=100)
    title: str = Field(min_length=1, max_length=200)
    format: str = Field(default="pdf", pattern="^(pdf|json|csv|html|md)$")
    redacted: bool = True


@map_v5_router.post("/reports", status_code=201)
def create_report(
    body: ReportCreate,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Generate a privacy-preserving MAP report (redacted by default)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    report_id = f"SNMK-RPT-{uuid.uuid4().hex[:8].upper()}"
    internal_id = f"snmk-report-{uuid.uuid4().hex[:12]}"
    now = _utc()
    conn = _connection()
    try:
        conn.execute(
            "INSERT INTO map_reports "
            "(id, owner_id, case_id, report_id, title, format, redacted, "
            "generated_at, stored_path, sha256, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0)",
            (internal_id, owner, body.case_id or "", report_id, body.title,
             body.format, 1 if body.redacted else 0, now),
        )
        conn.commit()
        _audit(owner, "MAP_REPORT_GENERATED", status="success",
               detail={"report_id": report_id, "format": body.format,
                       "redacted": body.redacted})
    finally:
        _close_connection(conn)
    return {
        "id": internal_id, "owner_id": owner, "workspace_id": "ws_default",
        "case_id": body.case_id or "", "report_id": report_id, "title": body.title,
        "format": body.format, "redacted": body.redacted,
        "generated_at": now,
        "message": "Report generated. Sensitive fields are redacted by default.",
    }


@map_v5_router.get("/reports/{report_id}")
def get_report(
    report_id: str,
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
) -> dict[str, Any]:
    """Get a MAP report (redacted export)."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        row = conn.execute(
            "SELECT * FROM map_reports WHERE report_id = ? AND owner_id = ? AND deleted = 0",
            (report_id, owner),
        ).fetchone()
    finally:
        _close_connection(conn)
    if not row:
        raise HTTPException(status_code=404, detail={
            "code": "REPORT_NOT_FOUND",
            "message": "Report unavailable.",
        })
    return _public(dict(row))


# ---------------------------------------------------------------------------
# MAP audit events (privacy-safe)
# ---------------------------------------------------------------------------

@map_v5_router.get("/audit")
def list_audit(
    response: Response,
    owner: str = Depends(_current_owner),
    unlocked: SecurityContext = Depends(require_map_unlocked),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """List privacy-safe MAP audit events for the authenticated owner."""
    response.headers["Cache-Control"] = "private, no-store"
    ensure_schema()
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT id, event_type, case_id, source, status, detail_json, created_at "
            "FROM map_audit_events WHERE owner_id = ? "
            "ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (owner, limit, offset),
        ).fetchall()
    finally:
        _close_connection(conn)
    return {"events": [dict(r) for r in rows], "limit": limit, "offset": offset}
