"""Authorized contact directory and saved locations for SNMK MAP.

Privacy design
--------------
* The phone number is stored only as a keyed HMAC index plus a masked display
  value - never in clear.
* Sensitive personal fields are encrypted with the platform credential vault
  before storage.
* Without ``CONTACT_LOOKUP_HMAC_KEY`` (or the platform secret) the directory is
  disabled rather than stored weakly.
* Access audits never contain the number or personal values.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from core.database import db

logger = logging.getLogger("snmk.map.mobile.store")

SENSITIVE_FIELDS = ("full_name", "parent_name", "alternate_phone", "email", "address")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hmac_key() -> str:
    return (os.environ.get("CONTACT_LOOKUP_HMAC_KEY")
            or os.environ.get("SNMK_SECRET_KEY")
            or os.environ.get("SWA_SECRET_KEY")
            or "")


def directory_enabled() -> bool:
    return bool(_hmac_key()) and os.environ.get("MOBILE_DIRECTORY_ENABLED", "false").lower() in ("1", "true", "yes")


def phone_index(e164: str) -> str | None:
    """Keyed HMAC index: an unsalted hash would allow number enumeration."""
    key = _hmac_key()
    if not key:
        return None
    return hmac.new(key.encode(), e164.encode(), hashlib.sha256).hexdigest()


def _encrypt(value: str | None) -> str | None:
    if not value:
        return value
    try:
        from core.credentials import encrypt_secret_value
        return encrypt_secret_value(value)
    except Exception:  # noqa: BLE001
        logger.warning("Contact encryption unavailable; sensitive field not stored.")
        return None


def _decrypt(value: str | None) -> str | None:
    if not value:
        return value
    try:
        from core.credentials import decrypt_secret_value
        return decrypt_secret_value(value)
    except Exception:  # noqa: BLE001
        return None


class MapMobileStore:
    def __init__(self, database=None):
        self.db = database or db
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        statements = [
            """CREATE TABLE IF NOT EXISTS authorized_contacts (
                id TEXT PRIMARY KEY, org_id TEXT NOT NULL, record_owner TEXT NOT NULL,
                phone_hmac TEXT NOT NULL, primary_phone_masked TEXT,
                full_name_enc TEXT, parent_name_enc TEXT, alternate_phone_enc TEXT,
                email_enc TEXT, address_enc TEXT,
                organization TEXT, department TEXT, designation TEXT,
                city TEXT, district TEXT, state TEXT, country TEXT, postal_code TEXT,
                notes TEXT, verification_status TEXT, data_source TEXT,
                consent_status TEXT, consent_timestamp TEXT, consent_expiry TEXT,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL, deleted_at TEXT)""",
            """CREATE TABLE IF NOT EXISTS contact_consents (
                id TEXT PRIMARY KEY, contact_id TEXT NOT NULL, scope TEXT,
                granted_by TEXT, granted_at TEXT NOT NULL, expires_at TEXT, revoked_at TEXT)""",
            """CREATE TABLE IF NOT EXISTS authorized_locations (
                id TEXT PRIMARY KEY, org_id TEXT NOT NULL, record_owner TEXT NOT NULL,
                label TEXT, latitude REAL NOT NULL, longitude REAL NOT NULL,
                accuracy REAL, created_at TEXT NOT NULL, expires_at TEXT, deleted_at TEXT)""",
            """CREATE TABLE IF NOT EXISTS map_access_audits (
                id TEXT PRIMARY KEY, actor TEXT, action TEXT NOT NULL, target_ref TEXT,
                outcome TEXT, detail TEXT, created_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS idx_contacts_hmac ON authorized_contacts (phone_hmac)",
            "CREATE INDEX IF NOT EXISTS idx_contacts_owner ON authorized_contacts (record_owner)",
            "CREATE INDEX IF NOT EXISTS idx_consents_contact ON contact_consents (contact_id)",
            "CREATE INDEX IF NOT EXISTS idx_map_audits_created ON map_access_audits (created_at)",
        ]
        with self.db.get_connection() as conn:
            for statement in statements:
                conn.execute(statement)
            conn.commit()

    # -- contacts ------------------------------------------------------------
    def create_contact(self, data: dict[str, Any], owner: str, org: str) -> dict[str, Any]:
        if not directory_enabled():
            raise PermissionError("Authorized directory is disabled (MOBILE_DIRECTORY_ENABLED / HMAC key).")
        index = phone_index(data["primary_phone_e164"])
        if not index:
            raise PermissionError("Contact lookup key is not configured.")
        contact_id = f"ct_{uuid.uuid4().hex[:12]}"
        now = _now()
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT INTO authorized_contacts (id, org_id, record_owner, phone_hmac, primary_phone_masked,
                    full_name_enc, parent_name_enc, alternate_phone_enc, email_enc, address_enc,
                    organization, department, designation, city, district, state, country, postal_code,
                    notes, verification_status, data_source, consent_status, consent_timestamp, consent_expiry,
                    created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (contact_id, org, owner, index, data.get("primary_phone_masked"),
                 _encrypt(data.get("full_name")), _encrypt(data.get("parent_name")),
                 _encrypt(data.get("alternate_phone")), _encrypt(data.get("email")), _encrypt(data.get("address")),
                 data.get("organization"), data.get("department"), data.get("designation"),
                 data.get("city"), data.get("district"), data.get("state"), data.get("country"),
                 data.get("postal_code"), data.get("notes"), data.get("verification_status", "UNVERIFIED"),
                 data.get("data_source", "manual_entry"), data.get("consent_status", "PENDING"),
                 now if data.get("consent_status") == "GRANTED" else None, data.get("consent_expiry"),
                 now, now),
            )
            conn.commit()
        return {"id": contact_id, "created_at": now}

    def find_by_number(self, e164: str, owner: str | None = None) -> list[dict[str, Any]]:
        index = phone_index(e164)
        if not index or not directory_enabled():
            return []
        query = "SELECT * FROM authorized_contacts WHERE phone_hmac = ? AND deleted_at IS NULL"
        params: list[Any] = [index]
        if owner:
            query += " AND record_owner = ?"
            params.append(owner)
        with self.db.get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def get_contact(self, contact_id: str, owner: str) -> dict[str, Any] | None:
        with self.db.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM authorized_contacts WHERE id = ? AND record_owner = ? AND deleted_at IS NULL",
                (contact_id, owner)).fetchone()
        return dict(row) if row else None

    def list_contacts(self, owner: str) -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM authorized_contacts WHERE record_owner = ? AND deleted_at IS NULL ORDER BY created_at DESC",
                (owner,)).fetchall()
        return [dict(r) for r in rows]

    def update_contact(self, contact_id: str, owner: str, updates: dict[str, Any]) -> bool:
        allowed = ("organization", "department", "designation", "city", "district", "state",
                   "country", "postal_code", "notes", "verification_status", "consent_status",
                   "consent_expiry")
        sets, params = [], []
        for key in allowed:
            if key in updates:
                sets.append(f"{key} = ?")
                params.append(updates[key])
        for key in SENSITIVE_FIELDS:
            if key in updates:
                sets.append(f"{key}_enc = ?")
                params.append(_encrypt(updates[key]))
        if not sets:
            return False
        sets.append("updated_at = ?")
        params.append(_now())
        with self.db.get_connection() as conn:
            cur = conn.execute(
                f"UPDATE authorized_contacts SET {', '.join(sets)} WHERE id = ? AND record_owner = ? AND deleted_at IS NULL",
                [*params, contact_id, owner])
            conn.commit()
        return (cur.rowcount or 0) > 0

    def delete_contact(self, contact_id: str, owner: str) -> bool:
        with self.db.get_connection() as conn:
            cur = conn.execute(
                "UPDATE authorized_contacts SET deleted_at = ?, updated_at = ? WHERE id = ? AND record_owner = ? AND deleted_at IS NULL",
                (_now(), _now(), contact_id, owner))
            conn.commit()
        return (cur.rowcount or 0) > 0

    @staticmethod
    def reveal(record: dict[str, Any]) -> dict[str, Any]:
        """Decrypts permitted fields for an already-authorized caller."""
        out = dict(record)
        for key in SENSITIVE_FIELDS:
            out[key] = _decrypt(out.pop(f"{key}_enc", None))
        return out

    # -- saved locations -------------------------------------------------------
    def save_location(self, label: str, latitude: float, longitude: float,
                      accuracy: float | None, owner: str, org: str,
                      expires_at: str | None = None) -> dict[str, Any]:
        location_id = f"loc_{uuid.uuid4().hex[:12]}"
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT INTO authorized_locations (id, org_id, record_owner, label, latitude, longitude,
                    accuracy, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                (location_id, org, owner, label, latitude, longitude, accuracy, _now(), expires_at))
            conn.commit()
        return {"id": location_id}

    def list_locations(self, owner: str) -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM authorized_locations WHERE record_owner = ? AND deleted_at IS NULL ORDER BY created_at DESC",
                (owner,)).fetchall()
        return [dict(r) for r in rows]

    def delete_location(self, location_id: str, owner: str) -> bool:
        with self.db.get_connection() as conn:
            cur = conn.execute(
                "UPDATE authorized_locations SET deleted_at = ? WHERE id = ? AND record_owner = ? AND deleted_at IS NULL",
                (_now(), location_id, owner))
            conn.commit()
        return (cur.rowcount or 0) > 0

    # -- audit -------------------------------------------------------------------
    def audit(self, actor: str, action: str, target_ref: str | None,
              outcome: str, detail: str = "") -> None:
        with self.db.get_connection() as conn:
            conn.execute(
                "INSERT INTO map_access_audits (id, actor, action, target_ref, outcome, detail, created_at) VALUES (?,?,?,?,?,?,?)",
                (f"aud_{uuid.uuid4().hex[:10]}", actor, action, target_ref, outcome, detail[:300], _now()))
            conn.commit()

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.get_connection() as conn:
            rows = conn.execute("SELECT * FROM map_access_audits ORDER BY created_at DESC LIMIT ?",
                                (limit,)).fetchall()
        return [dict(r) for r in rows]


def contact_masked_summary(record: dict[str, Any]) -> dict[str, Any]:
    """Masked-by-default view of a contact (no decryption)."""
    return {
        "id": record.get("id"),
        "primary_phone_masked": record.get("primary_phone_masked"),
        "organization": record.get("organization"),
        "department": record.get("department"),
        "designation": record.get("designation"),
        "city": record.get("city"),
        "state": record.get("state"),
        "country": record.get("country"),
        "verification_status": record.get("verification_status"),
        "consent_status": record.get("consent_status"),
        "consent_expiry": record.get("consent_expiry"),
        "data_source": record.get("data_source"),
        "updated_at": record.get("updated_at"),
        "sensitive_fields": [k for k in SENSITIVE_FIELDS if record.get(f"{k}_enc")],
    }


map_mobile_store = MapMobileStore()
