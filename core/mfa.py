"""
SNMK Multi-Factor Authentication (TOTP, RFC 6238)
=================================================
Standard-library TOTP for the operator login, plus one-time recovery codes.

The secret lives in configuration (``SNMK_OPERATOR_TOTP_SECRET``); it is never
written to disk or returned again after setup. Codes are single-use: a code
that was already accepted for a time step is rejected on reuse.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from pathlib import Path
from urllib.parse import quote

DIGITS = 6
PERIOD = 30

# secret -> highest accepted counter (replay protection)
_LAST_USED: dict[str, int] = {}


def generate_totp_secret(length: int = 20) -> str:
    """Returns a fresh base32 secret (160 bits by default)."""
    return base64.b32encode(secrets.token_bytes(length)).decode("ascii").rstrip("=")


def _normalize_secret(secret: str) -> bytes:
    padded = (secret or "").strip().upper().replace(" ", "")
    padded += "=" * (-len(padded) % 8)
    return base64.b32decode(padded, casefold=True)


def totp_counter(timestamp: float | None = None, period: int = PERIOD) -> int:
    return int((time.time() if timestamp is None else timestamp) // period)


def totp_code(
    secret: str,
    timestamp: float | None = None,
    digits: int = DIGITS,
    period: int = PERIOD,
) -> str:
    """Computes the TOTP code for a secret at a timestamp (RFC 6238, HMAC-SHA1)."""
    counter = totp_counter(timestamp, period)
    digest = hmac.new(_normalize_secret(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** digits)).zfill(digits)


def verify_totp(
    secret: str,
    code: str,
    timestamp: float | None = None,
    window: int = 1,
    digits: int = DIGITS,
    period: int = PERIOD,
    enforce_replay: bool = True,
) -> bool:
    """Checks a code within +/- window steps and rejects replayed codes."""
    if not secret or not code:
        return False
    candidate = str(code).strip().replace(" ", "")
    if not candidate.isdigit() or len(candidate) != digits:
        return False
    current = totp_counter(timestamp, period)
    for offset in range(-window, window + 1):
        counter = current + offset
        expected = totp_code(secret, counter * period, digits, period)
        if hmac.compare_digest(expected, candidate):
            if enforce_replay and _LAST_USED.get(secret, -1) >= counter:
                return False
            _LAST_USED[secret] = counter
            return True
    return False


def provisioning_uri(secret: str, account: str = "operator", issuer: str = "SNMK") -> str:
    """otpauth:// URI for authenticator apps."""
    return (
        f"otpauth://totp/{quote(issuer)}:{quote(account)}"
        f"?secret={secret}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD}"
    )


def generate_recovery_codes(count: int = 8) -> list[str]:
    return [secrets.token_hex(5) for _ in range(count)]


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256((code or "").strip().lower().encode("utf-8")).hexdigest()


# Only hashes of unused recovery codes are stored; a used code is deleted.
RECOVERY_STORE_PATH = os.environ.get(
    "SNMK_MFA_RECOVERY_STORE",
    str(Path(__file__).resolve().parent.parent / "data" / "mfa_recovery_codes.json"),
)


def _load_recovery_hashes() -> list[str]:
    try:
        with open(RECOVERY_STORE_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        return [str(item) for item in data if isinstance(item, str)]
    except (OSError, ValueError):
        return []


def _save_recovery_hashes(hashes: list[str]) -> None:
    path = Path(RECOVERY_STORE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(hashes, fh)
    os.replace(tmp, path)


def store_recovery_codes(codes: list[str]) -> int:
    """Persists hashes of freshly generated recovery codes."""
    hashes = [hash_recovery_code(code) for code in codes]
    _save_recovery_hashes(hashes)
    return len(hashes)


def recovery_codes_remaining() -> int:
    return len(_load_recovery_hashes())


def redeem_recovery_code(code: str) -> bool:
    """Consumes a recovery code. Each code works exactly once."""
    if not (code or "").strip():
        return False
    hashes = _load_recovery_hashes()
    candidate = hash_recovery_code(code)
    if candidate not in hashes:
        return False
    hashes.remove(candidate)
    _save_recovery_hashes(hashes)
    return True
