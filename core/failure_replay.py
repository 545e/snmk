"""
SNMK API Failure Capture & Replay
=================================
Captures sanitized API failures, classifies them and replays them safely
against an isolated target.

Safety rules:

* Credentials are removed before anything is stored: authorization headers,
  cookies, API keys and password-like JSON fields never reach the database.
* Replay is restricted to the SNMK scope policy (no arbitrary internet hosts).
* Non-idempotent methods are refused unless the caller explicitly opts in,
  and that opt-in is only allowed against a loopback base URL.
"""

from __future__ import annotations

import datetime
import json
import re
import time
import uuid
from typing import Any

from core.error_sanitizer import safe_log_text

# --- Redaction --------------------------------------------------------------

_SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "api-key",
    "x-auth-token", "proxy-authorization", "x-csrf-token",
}
_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|authorization|cookie|session|credential|private[_-]?key)",
    re.IGNORECASE,
)
_MAX_BODY_CHARS = 2000


def _mask(value: Any) -> str:
    text = str(value or "")
    if not text:
        return ""
    return f"[REDACTED:{len(text)} chars]"


def sanitize_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Drops/masks credential-bearing headers."""
    clean: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if str(key).lower() in _SENSITIVE_HEADERS:
            clean[str(key)] = _mask(value)
        else:
            clean[str(key)] = str(value)[:_MAX_BODY_CHARS]
    return clean


def sanitize_payload(payload: Any, depth: int = 0) -> Any:
    """Recursively redacts password-like fields from JSON-ish payloads."""
    if depth > 8:
        return "[TRUNCATED]"
    if isinstance(payload, dict):
        return {
            str(k): (_mask(v) if _SENSITIVE_KEY.search(str(k)) else sanitize_payload(v, depth + 1))
            for k, v in payload.items()
        }
    if isinstance(payload, list):
        return [sanitize_payload(item, depth + 1) for item in payload[:50]]
    if isinstance(payload, str):
        return payload[:_MAX_BODY_CHARS]
    return payload


# --- Classification ---------------------------------------------------------

ROUTE_FAILURE = "API_ROUTE_FAILURE"
VALIDATION_FAILURE = "API_VALIDATION_FAILURE"
AUTH_FAILURE = "API_AUTH_FAILURE"
AUTHORIZATION_FAILURE = "API_AUTHORIZATION_FAILURE"
TIMEOUT = "API_TIMEOUT"
EXTERNAL_SERVICE_FAILURE = "API_EXTERNAL_SERVICE_FAILURE"
DATABASE_FAILURE = "API_DATABASE_FAILURE"
RESPONSE_FAILURE = "API_RESPONSE_FAILURE"
PARSING_FAILURE = "API_PARSING_FAILURE"
RATE_LIMIT_FAILURE = "API_RATE_LIMIT_FAILURE"
CONFIGURATION_FAILURE = "API_CONFIGURATION_FAILURE"

_DB_HINTS = ("sqlite", "database", "operationalerror", "no such table", "integrityerror")


def classify_failure(status_code: int | None, detail: str = "") -> str:
    """Maps an HTTP status + error text to a stable failure category."""
    text = (detail or "").lower()
    if any(hint in text for hint in _DB_HINTS):
        return DATABASE_FAILURE
    if status_code is None:
        return TIMEOUT if "timeout" in text or "timed out" in text else EXTERNAL_SERVICE_FAILURE
    if status_code in (401,):
        return AUTH_FAILURE
    if status_code in (403,):
        return AUTHORIZATION_FAILURE
    if status_code in (404, 405):
        return ROUTE_FAILURE
    if status_code in (400, 415, 422):
        return VALIDATION_FAILURE
    if status_code in (408, 504):
        return TIMEOUT
    if status_code == 429:
        return RATE_LIMIT_FAILURE
    if status_code in (502, 503):
        return EXTERNAL_SERVICE_FAILURE
    if status_code == 500:
        return RESPONSE_FAILURE
    if "json" in text and ("decode" in text or "parse" in text):
        return PARSING_FAILURE
    if "config" in text or "environment" in text:
        return CONFIGURATION_FAILURE
    return RESPONSE_FAILURE


# --- Records ----------------------------------------------------------------

INDEX_SCAN_ID = "api_failures"
INDEX_RESULT_TYPE = "index"


def build_failure_record(
    method: str,
    path: str,
    status_code: int | None,
    headers: dict[str, Any] | None = None,
    body: Any = None,
    detail: str = "",
    correlation_id: str | None = None,
) -> dict[str, Any]:
    """Creates the sanitized, persistable failure record."""
    safe_detail = safe_log_text(detail or "")[:500]
    return {
        "id": f"apifail_{uuid.uuid4().hex[:10]}",
        "correlation_id": correlation_id or "",
        "method": (method or "GET").upper(),
        "path": (path or "").split("?")[0][:300],
        "status_code": status_code,
        "category": classify_failure(status_code, safe_detail),
        "detail": safe_detail,
        "headers": sanitize_headers(headers),
        "body": sanitize_payload(body),
        "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


class FailureStore:
    """Persists failures in ``scan_results`` and keeps a bounded in-memory view."""

    def __init__(self, store: Any | None = None, max_memory: int = 200, max_persist: int = 100):
        self._store = store
        self._memory: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []
        self._max_memory = max_memory
        # Bounds database growth when a client hammers a failing endpoint.
        self._max_persist = max_persist
        self._persisted = 0

    def record(self, failure: dict[str, Any]) -> dict[str, Any]:
        failure_id = failure["id"]
        self._memory[failure_id] = failure
        self._order.append(failure_id)
        while len(self._order) > self._max_memory:
            self._memory.pop(self._order.pop(0), None)
        if self._store is not None and self._persisted < self._max_persist:
            try:
                self._store.record_result(f"apifail_{failure_id}", "api_failure", failure)
                index = self.list_recent(limit=self._max_memory)
                self._store.record_result(
                    INDEX_SCAN_ID,
                    INDEX_RESULT_TYPE,
                    {"ids": [item["id"] for item in index], "updated_at": failure["captured_at"]},
                )
                self._persisted += 1
            except Exception:
                failure["persistence_error"] = "failure record could not be persisted"
        return failure

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        return [self._memory[fid] for fid in reversed(self._order[-limit:]) if fid in self._memory]

    def get(self, failure_id: str) -> dict[str, Any] | None:
        return self._memory.get(failure_id)


# --- Safe replay ------------------------------------------------------------

class ReplayRefused(Exception):
    """The replay would be unsafe or out of scope."""


_IDEMPOTENT_METHODS = {"GET", "HEAD", "OPTIONS"}


def validate_replay_target(
    base_url: str,
    method: str,
    allow_state_change: bool = False,
) -> str:
    """Returns the normalized base URL or raises ReplayRefused.

    Replay is restricted to the loopback interface: it is an isolated
    debugging environment, not a way to re-send traffic to production.
    """
    from urllib.parse import urlparse

    if not base_url:
        raise ReplayRefused("A base_url for the isolated replay environment is required.")
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ReplayRefused("base_url must be an http(s) URL with a host.")

    host = parsed.hostname.strip("[]").lower()
    # Explicit loopback allowlist (the only accepted replay destination).
    if host != "127.0.0.1" and host != "localhost" and host != "::1":
        raise ReplayRefused("Replay is restricted to loopback (127.0.0.1, localhost, ::1).")

    if method.upper() not in _IDEMPOTENT_METHODS and not allow_state_change:
        raise ReplayRefused(
            f"{method.upper()} replay is disabled by default; pass allow_state_change=true."
        )
    return f"{parsed.scheme}://{parsed.netloc}"


def replay_failure(
    failure: dict[str, Any],
    base_url: str,
    *,
    headers: dict[str, str] | None = None,
    body: Any = None,
    expected_status: int | None = None,
    allow_state_change: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Replays a captured request against an isolated environment."""
    import httpx

    from urllib.parse import urlparse

    method = str(failure.get("method") or "GET").upper()
    target = validate_replay_target(base_url, method, allow_state_change)

    path = str(failure.get("path") or "/")
    if not path.startswith("/") or "://" in path or "@" in path:
        raise ReplayRefused("Stored failure path is not a relative API path.")
    # Percent-encode every path segment so no stored value can rewrite the
    # authority or smuggle a scheme into the request URL.
    from urllib.parse import quote

    encoded_path = "/".join(quote(segment, safe="") for segment in path.split("/"))
    url = target + encoded_path

    # Re-validate the final URL (path could smuggle a different authority).
    final = urlparse(url)
    final_host = (final.hostname or "").strip("[]").lower()
    if final_host != "127.0.0.1" and final_host != "localhost" and final_host != "::1":
        raise ReplayRefused("Replay URL resolved to a non-loopback host.")

    started = time.monotonic()
    try:
        # The base URL (validated loopback) is fixed on the client; only the
        # percent-encoded path is passed per request.
        with httpx.Client(base_url=target, timeout=timeout, follow_redirects=False, verify=True) as client:
            response = client.request(
                method,
                encoded_path,
                headers=headers or {},
                content=json.dumps(body) if body is not None else None,
            )
        actual_status = response.status_code
        actual_body = response.text[:_MAX_BODY_CHARS]
    except httpx.TimeoutException:
        actual_status, actual_body = None, "timeout"
    except httpx.HTTPError as exc:
        # Only the exception type is returned; messages may embed the URL.
        actual_status, actual_body = None, f"transport error ({type(exc).__name__})"

    duration_ms = round((time.monotonic() - started) * 1000, 2)
    return {
        "failure_id": failure.get("id"),
        "replayed_url": url,
        "method": method,
        "original_status": failure.get("status_code"),
        "expected_status": expected_status,
        "actual_status": actual_status,
        "matched": (expected_status is not None and actual_status == expected_status),
        "duration_ms": duration_ms,
        "response_preview": sanitize_payload(actual_body),
        "replayed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def default_store() -> FailureStore:
    from core.persistent_store import persistent_store

    return FailureStore(store=persistent_store)


failure_store = default_store()
