"""Telegram link challenges for the MAP Mobile Number workspace.

Security model
--------------
* A link token is 32 random bytes (base64url, no padding) and is persisted only
  as a digest.
* The token never contains a phone number, coordinates or a server credential.
* The bot chat binds a *pending* claim; the original signed-in SNMK user must
  then confirm it. Consumption is atomic and single-use.
* Telegram proves control of the linked chat for this interaction - not civil
  identity, number ownership or consent to location sharing.
* No outbound message is ever sent to a number; the Bot API is only called for
  an explicit operator action (getMe / configured delivery).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from core.database import db

logger = logging.getLogger("snmk.map.telegram")

LINK_TTL_SECONDS = int(os.environ.get("TELEGRAM_LINK_CODE_TTL_SECONDS", "300"))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat()


def _link_key() -> str:
    return (os.environ.get("TELEGRAM_LINK_SECRET")
            or os.environ.get("SNMK_SECRET_KEY")
            or os.environ.get("SWA_SECRET_KEY")
            or "")


def digest_token(token: str) -> str:
    """HMAC-SHA256 when a platform key exists, SHA-256 otherwise (still one-way)."""
    key = _link_key()
    if key:
        return hmac.new(key.encode(), token.encode(), hashlib.sha256).hexdigest()
    return hashlib.sha256(token.encode()).hexdigest()


def telegram_enabled() -> bool:
    return os.environ.get("TELEGRAM_ENABLED", "false").lower() in ("1", "true", "yes")


class TelegramLinkStore:
    def __init__(self, database=None):
        self.db = database or db
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        statements = [
            """CREATE TABLE IF NOT EXISTS telegram_link_challenges (
                id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, user_id TEXT NOT NULL,
                workspace_id TEXT NOT NULL, purpose TEXT NOT NULL, created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL, pending_chat_id TEXT, pending_sender_id TEXT,
                pending_at TEXT, consumed_at TEXT, confirmed_at TEXT)""",
            """CREATE TABLE IF NOT EXISTS telegram_links (
                user_id TEXT NOT NULL, workspace_id TEXT NOT NULL, chat_id TEXT NOT NULL,
                sender_id TEXT, linked_at TEXT NOT NULL, revoked_at TEXT,
                PRIMARY KEY (user_id, workspace_id))""",
            """CREATE TABLE IF NOT EXISTS telegram_update_dedup (
                update_id TEXT PRIMARY KEY, received_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS idx_tg_challenge_digest ON telegram_link_challenges (digest)",
            "CREATE INDEX IF NOT EXISTS idx_tg_challenge_user ON telegram_link_challenges (user_id, workspace_id)",
        ]
        with self.db.get_connection() as conn:
            for statement in statements:
                conn.execute(statement)
            conn.commit()

    # -- challenges ----------------------------------------------------------
    def create_challenge(self, user_id: str, workspace_id: str, purpose: str) -> dict[str, Any]:
        token = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
        challenge_id = f"tgc_{uuid.uuid4().hex[:12]}"
        created = _now()
        expires = created + timedelta(seconds=LINK_TTL_SECONDS)
        with self.db.get_connection() as conn:
            conn.execute(
                """INSERT INTO telegram_link_challenges
                   (id, digest, user_id, workspace_id, purpose, created_at, expires_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (challenge_id, digest_token(token), user_id, workspace_id, purpose, _iso(created), _iso(expires)))
            conn.commit()
        return {"challenge_id": challenge_id, "start_parameter": token, "expires_at": _iso(expires),
                "ttl_seconds": LINK_TTL_SECONDS}

    def _find(self, conn, digest: str):
        return conn.execute("SELECT * FROM telegram_link_challenges WHERE digest = ?", (digest,)).fetchone()

    def bind_pending(self, token: str, chat_id: str, sender_id: str) -> dict[str, Any]:
        """Bot side: binds a private chat to a pending challenge (single claim)."""
        digest = digest_token(token)
        with self.db.get_connection() as conn:
            row = self._find(conn, digest)
            if not row:
                return {"ok": False, "reason": "unknown_or_expired"}
            data = dict(row)
            if data["consumed_at"]:
                return {"ok": False, "reason": "already_used"}
            if datetime.fromisoformat(data["expires_at"]) < _now():
                return {"ok": False, "reason": "expired"}
            if data["pending_chat_id"]:
                if data["pending_chat_id"] == chat_id and data["pending_sender_id"] == sender_id:
                    return {"ok": True, "reason": "already_pending", "challenge_id": data["id"]}
                return {"ok": False, "reason": "claimed_by_another_chat"}
            cur = conn.execute(
                """UPDATE telegram_link_challenges SET pending_chat_id = ?, pending_sender_id = ?, pending_at = ?
                   WHERE id = ? AND pending_chat_id IS NULL AND consumed_at IS NULL""",
                (chat_id, sender_id, _iso(_now()), data["id"]))
            conn.commit()
            if (cur.rowcount or 0) != 1:
                return {"ok": False, "reason": "raced"}
        return {"ok": True, "reason": "pending", "challenge_id": data["id"]}

    def confirm(self, challenge_id: str, user_id: str, workspace_id: str) -> dict[str, Any]:
        """Original signed-in user confirms the pending chat; consumes atomically."""
        with self.db.get_connection() as conn:
            row = conn.execute("SELECT * FROM telegram_link_challenges WHERE id = ?", (challenge_id,)).fetchone()
            if not row:
                return {"ok": False, "reason": "unknown"}
            data = dict(row)
            if data["user_id"] != user_id or data["workspace_id"] != workspace_id:
                return {"ok": False, "reason": "not_owner"}
            if data["consumed_at"]:
                return {"ok": False, "reason": "already_used"}
            if datetime.fromisoformat(data["expires_at"]) < _now():
                return {"ok": False, "reason": "expired"}
            if not data["pending_chat_id"]:
                return {"ok": False, "reason": "not_linked_in_telegram"}
            cur = conn.execute(
                """UPDATE telegram_link_challenges SET consumed_at = ?, confirmed_at = ?
                   WHERE id = ? AND consumed_at IS NULL""",
                (_iso(_now()), _iso(_now()), challenge_id))
            if (cur.rowcount or 0) != 1:
                conn.commit()
                return {"ok": False, "reason": "raced"}
            conn.execute(
                """INSERT INTO telegram_links (user_id, workspace_id, chat_id, sender_id, linked_at)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(user_id, workspace_id) DO UPDATE SET chat_id = excluded.chat_id,
                       sender_id = excluded.sender_id, linked_at = excluded.linked_at, revoked_at = NULL""",
                (user_id, workspace_id, data["pending_chat_id"], data["pending_sender_id"], _iso(_now())))
            conn.commit()
        return {"ok": True, "chat_id": data["pending_chat_id"]}

    def unlink(self, user_id: str, workspace_id: str) -> bool:
        with self.db.get_connection() as conn:
            cur = conn.execute(
                "UPDATE telegram_links SET revoked_at = ? WHERE user_id = ? AND workspace_id = ? AND revoked_at IS NULL",
                (_iso(_now()), user_id, workspace_id))
            conn.execute(
                "UPDATE telegram_link_challenges SET consumed_at = COALESCE(consumed_at, ?) WHERE user_id = ? AND workspace_id = ? AND consumed_at IS NULL",
                (_iso(_now()), user_id, workspace_id))
            conn.commit()
        return (cur.rowcount or 0) > 0

    def link_status(self, user_id: str, workspace_id: str) -> dict[str, Any]:
        with self.db.get_connection() as conn:
            link = conn.execute(
                "SELECT * FROM telegram_links WHERE user_id = ? AND workspace_id = ? AND revoked_at IS NULL",
                (user_id, workspace_id)).fetchone()
            pending = conn.execute(
                """SELECT id, created_at, expires_at, pending_chat_id FROM telegram_link_challenges
                   WHERE user_id = ? AND workspace_id = ? AND consumed_at IS NULL AND expires_at > ?
                   ORDER BY created_at DESC LIMIT 1""",
                (user_id, workspace_id, _iso(_now()))).fetchone()
        return {
            "linked": link is not None,
            "chat_id_masked": (str(link["chat_id"])[:3] + "***") if link else None,
            "linked_at": link["linked_at"] if link else None,
            "pending_challenge": dict(pending) if pending else None,
        }

    def dedupe_update(self, update_id: str | int) -> bool:
        """True when the update is new; False when it is a replay."""
        with self.db.get_connection() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO telegram_update_dedup (update_id, received_at) VALUES (?,?)",
                (str(update_id), _iso(_now())))
            conn.commit()
        return (cur.rowcount or 0) == 1


telegram_link_store = TelegramLinkStore()
