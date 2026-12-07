"""
SNMK HTTP Transaction Tracker
=============================
Records every observed HTTP request/response - or transport failure - with
its ACTUAL status code. A request without a response is stored with
``http_status_code = NULL`` plus an error type; it is never recorded as 0 and
never assumed to be HTTP 200.

One endpoint may have many observations (e.g. a 302 redirect followed by a
200); each is stored separately so history is never overwritten.
"""

from __future__ import annotations

import datetime
import socket
import ssl
import uuid
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from core.failure_replay import sanitize_headers

ERROR_TYPES = (
    "DNS_RESOLUTION_FAILURE",
    "CONNECTION_REFUSED",
    "CONNECTION_TIMEOUT",
    "TLS_HANDSHAKE_FAILURE",
    "NETWORK_UNREACHABLE",
    "REQUEST_TIMEOUT",
    "INVALID_RESPONSE",
    "CANCELLED",
    "UNKNOWN_TRANSPORT_ERROR",
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class HTTPTransaction(BaseModel):
    """One observed HTTP request/response pair or transport failure."""

    id: str = Field(default_factory=lambda: f"httptxn_{uuid.uuid4().hex[:12]}")
    scan_id: str
    assessment_id: str | None = None
    finding_id: str | None = None
    evidence_id: str | None = None
    asset: str | None = None
    endpoint_id: str | None = None
    request_url: str
    endpoint_path: str
    request_method: str = "GET"
    http_status_code: int | None = None
    reason_phrase: str | None = None
    http_version: str | None = None
    response_time_ms: float | None = None
    content_type: str | None = None
    response_size: int | None = None
    redirect_chain: list[dict[str, Any]] = Field(default_factory=list)
    final_response_url: str | None = None
    request_timestamp: str = Field(default_factory=_utc_now)
    response_timestamp: str | None = None
    scanner_name: str = "SNMK"
    scanner_version: str | None = None
    auth_context_ref: str | None = None
    request_headers: dict[str, str] = Field(default_factory=dict)
    response_headers: dict[str, str] = Field(default_factory=dict)
    error_type: str | None = None
    error_message: str | None = None
    created_at: str = Field(default_factory=_utc_now)


def classify_transport_error(exc: BaseException) -> str:
    """Maps a transport exception to a stable error type."""
    if isinstance(exc, socket.gaierror):
        return "DNS_RESOLUTION_FAILURE"
    if isinstance(exc, ssl.SSLError):
        return "TLS_HANDSHAKE_FAILURE"
    if isinstance(exc, ConnectionRefusedError):
        return "CONNECTION_REFUSED"
    if isinstance(exc, TimeoutError) or isinstance(exc, socket.timeout):
        return "REQUEST_TIMEOUT"
    if isinstance(exc, ConnectionResetError) or isinstance(exc, ConnectionAbortedError):
        return "UNKNOWN_TRANSPORT_ERROR"
    if isinstance(exc, OSError):
        message = str(exc).lower()
        if "unreachable" in message or "network is unreachable" in message:
            return "NETWORK_UNREACHABLE"
        if "timed out" in message:
            return "CONNECTION_TIMEOUT"
        if "refused" in message:
            return "CONNECTION_REFUSED"
    if isinstance(exc, ValueError):
        return "INVALID_RESPONSE"
    return "UNKNOWN_TRANSPORT_ERROR"


def status_family(status_code: int | None) -> str:
    """1xx..5xx, or NO_RESPONSE when there was no HTTP response."""
    if status_code is None:
        return "NO_RESPONSE"
    try:
        code = int(status_code)
    except (TypeError, ValueError):
        return "NO_RESPONSE"
    if 100 <= code <= 599:
        return f"{code // 100}xx"
    return "INVALID"


def from_http_response(
    *,
    scan_id: str,
    url: str,
    method: str,
    response: Any,
    duration_ms: float | None,
    scanner_name: str = "SNMK",
    scanner_version: str | None = None,
    finding_id: str | None = None,
    auth_context_ref: str | None = None,
    redirect_chain: list[dict[str, Any]] | None = None,
) -> HTTPTransaction:
    """Builds a transaction from a real HTTP response object."""
    parsed = urlparse(url)
    headers = dict(getattr(response, "headers", {}) or {})
    content = getattr(response, "content", None)
    return HTTPTransaction(
        scan_id=scan_id,
        finding_id=finding_id,
        asset=parsed.netloc,
        request_url=url,
        endpoint_path=parsed.path or "/",
        request_method=method.upper(),
        http_status_code=int(response.status_code),
        reason_phrase=getattr(response, "reason_phrase", None),
        http_version=getattr(response, "http_version", None),
        response_time_ms=duration_ms,
        content_type=headers.get("content-type") or headers.get("Content-Type"),
        response_size=len(content) if content is not None else None,
        redirect_chain=list(redirect_chain or []),
        final_response_url=str(getattr(response, "url", url)),
        response_timestamp=_utc_now(),
        scanner_name=scanner_name,
        scanner_version=scanner_version,
        auth_context_ref=auth_context_ref,
        response_headers=sanitize_headers(headers),
    )


def from_transport_error(
    *,
    scan_id: str,
    url: str,
    method: str,
    exc: BaseException,
    duration_ms: float | None,
    scanner_name: str = "SNMK",
    finding_id: str | None = None,
) -> HTTPTransaction:
    """Builds a transaction for a request that produced no HTTP response."""
    parsed = urlparse(url)
    return HTTPTransaction(
        scan_id=scan_id,
        finding_id=finding_id,
        asset=parsed.netloc,
        request_url=url,
        endpoint_path=parsed.path or "/",
        request_method=method.upper(),
        http_status_code=None,
        response_time_ms=duration_ms,
        final_response_url=None,
        response_timestamp=_utc_now(),
        scanner_name=scanner_name,
        error_type=classify_transport_error(exc),
        error_message=f"{type(exc).__name__}: {exc}"[:300],
    )
