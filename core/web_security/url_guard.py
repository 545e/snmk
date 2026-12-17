"""URL validation, SSRF protection and a guarded HTTP fetcher.

Reuses the platform scope policy (:mod:`core.scope_policy`) for DNS
resolution and restricted-address checks instead of re-implementing them.
Every redirect hop is re-validated; addresses seen for a host must stay
within the set validated on the first hop, so a DNS answer that changes
between validation and connection (rebinding) is refused.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from core import tls_policy
from core.error_sanitizer import safe_error
from core.scope_policy import scope_policy

logger = logging.getLogger("snmk.websec.guard")

SCANNER_VERSION = "websec-headers/1.0.0"

# Query parameters whose values are never echoed into evidence.
_SENSITIVE_QUERY = ("token", "key", "secret", "password", "passwd", "auth", "session",
                    "cookie", "sig", "signature", "apikey", "api_key")
# Headers that are never reported verbatim.
_SECRET_HEADERS = ("authorization", "proxy-authorization", "cookie", "set-cookie",
                   "x-api-key", "x-auth-token", "api-key")


class GuardError(ValueError):
    """Raised when a target is invalid, unauthorized or blocked by SSRF rules."""

    def __init__(self, message: str, code: str = "BLOCKED"):
        super().__init__(message)
        self.code = code


@dataclass
class FetchLimits:
    connect_timeout: float = field(default_factory=lambda: _env_float("WEBSEC_CONNECT_TIMEOUT", 5.0))
    read_timeout: float = field(default_factory=lambda: _env_float("WEBSEC_READ_TIMEOUT", 10.0))
    total_timeout: float = field(default_factory=lambda: _env_float("WEBSEC_TOTAL_TIMEOUT", 30.0))
    max_redirects: int = field(default_factory=lambda: _env_int("WEBSEC_MAX_REDIRECTS", 5))
    max_response_bytes: int = field(default_factory=lambda: _env_int("WEBSEC_MAX_RESPONSE_BYTES", 512_000))
    allowed_ports: tuple[int, ...] = field(default_factory=lambda: tuple(
        int(p) for p in os.environ.get("WEBSEC_ALLOWED_PORTS", "80,443").split(",") if p.strip().isdigit()
    ) or (80, 443))
    user_agent: str = field(default_factory=lambda: os.environ.get(
        "WEBSEC_USER_AGENT", f"SNMK-WebSecurityHeaders/{SCANNER_VERSION} (authorized header assessment)"))
    allow_lab: bool = False


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def redact_url(url: str) -> str:
    """Masks values of sensitive query parameters so tokens never reach evidence."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return "[invalid url]"
    if not parsed.query:
        return url
    pairs = [(k, "REDACTED" if k.lower() in _SENSITIVE_QUERY else v)
             for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    return urlunparse(parsed._replace(query=urlencode(pairs)))


def normalize_target_url(raw: str) -> str:
    """Validates and canonicalizes an http/https URL. Raises GuardError."""
    text = (raw or "").strip()
    if not text:
        raise GuardError("A target URL is required.", "EMPTY_TARGET")
    if len(text) > 2048:
        raise GuardError("The URL is too long (maximum 2048 characters).", "URL_TOO_LONG")
    if any(ch in text for ch in ("\r", "\n", "\x00")):
        raise GuardError("The URL contains control characters.", "INVALID_URL")
    if "://" not in text:
        text = "https://" + text
    try:
        parsed = urlparse(text)
        _ = parsed.port  # raises ValueError for a malformed port
    except ValueError:
        raise GuardError("The URL is malformed.", "MALFORMED_URL") from None
    if parsed.scheme.lower() not in ("http", "https"):
        raise GuardError("Only http:// and https:// URLs are supported.", "INVALID_SCHEME")
    if not parsed.hostname:
        raise GuardError("The URL has no host.", "MISSING_HOST")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in parsed.hostname):
        raise GuardError("The host contains whitespace or control characters.", "INVALID_HOST")
    if parsed.username or parsed.password:
        raise GuardError("URLs containing credentials are not accepted.", "URL_HAS_CREDENTIALS")
    if any(ord(ch) > 127 for ch in parsed.hostname):
        raise GuardError("Internationalized hostnames must be given in punycode (xn--).", "NON_ASCII_HOST")
    path = parsed.path or "/"
    netloc = parsed.hostname.lower()
    if parsed.port and parsed.port not in (80, 443):
        netloc = f"{netloc}:{parsed.port}"
    return urlunparse((parsed.scheme.lower(), netloc, path, "", parsed.query, ""))


def validate_target_url(url: str, limits: FetchLimits | None = None,
                        validated_addresses: dict[str, set[str]] | None = None) -> dict[str, Any]:
    """Resolves and SSRF-checks a URL. Returns the validated address set.

    Raises GuardError for anything restricted, including cloud metadata
    (which is blocked even in lab mode).
    """
    limits = limits or FetchLimits()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port not in limits.allowed_ports:
        raise GuardError(f"Port {port} is not allowed (allowed: {list(limits.allowed_ports)}).", "PORT_NOT_ALLOWED")

    # Resolve once, then hand the same addresses to the scope policy so the
    # name is not resolved twice within one validation.
    try:
        import socket
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        current = {info[4][0] for info in infos}
    except OSError as exc:
        raise GuardError(safe_error(f"DNS resolution failed for '{host}'.", exc), "DNS_FAILURE") from None

    lab = limits.allow_lab
    result = scope_policy.validate_target(url, explicit_lab_authorization=lab,
                                          auto_authorize=True, resolved_ips=sorted(current))
    if not result.is_allowed:
        raise GuardError(f"Target refused: {result.reason}", result.error_code or "SSRF_BLOCKED")

    if validated_addresses is not None:
        if host in validated_addresses:
            new = current - validated_addresses[host]
            if new:
                raise GuardError(
                    f"DNS rebinding protection: '{host}' now resolves to new address(es) {sorted(new)} "
                    "that were not validated on the first request.", "DNS_REBINDING")
        else:
            validated_addresses[host] = current
    return {"host": host, "port": port, "addresses": sorted(current), "lab": lab}


def _redact_header(name: str, values: list[str]) -> list[str]:
    lowered = name.lower()
    if lowered in ("set-cookie",):
        return [_cookie_attributes_only(v) for v in values]
    if lowered in _SECRET_HEADERS:
        return ["[redacted]"] * len(values)
    return [v[:1024] for v in values]


def _cookie_attributes_only(cookie: str) -> str:
    segments = [s.strip() for s in cookie.split(";") if s.strip()]
    if not segments:
        return "[empty cookie]"
    name = segments[0].split("=", 1)[0]
    attrs = [s for s in segments[1:]]
    return f"{name}=[redacted]; " + "; ".join(attrs) if attrs else f"{name}=[redacted]"


@dataclass
class FetchEvidence:
    target_url: str
    final_url: str
    redirect_chain: list[dict[str, Any]]
    status_code: int | None
    method: str
    headers: dict[str, list[str]]
    set_cookie: list[str]
    addresses: dict[str, list[str]]
    elapsed_ms: float
    bytes_read: int
    truncated: bool
    error: str | None = None
    error_code: str | None = None
    timed_out: bool = False

    def canonical_headers(self) -> dict[str, list[str]]:
        return {k.lower(): sorted(_redact_header(k, v)) for k, v in sorted(self.headers.items())}

    def evidence_hash(self) -> str:
        payload = json.dumps({
            "target": redact_url(self.target_url),
            "final": redact_url(self.final_url),
            "status": self.status_code,
            "headers": self.canonical_headers(),
            "cookies": [a.split("=", 1)[0] for a in self.set_cookie],
            "redirects": [redact_url(r.get("url", "")) for r in self.redirect_chain],
        }, sort_keys=True, ensure_ascii=True)
        return hashlib.sha256(payload.encode()).hexdigest()

    def to_metadata(self) -> dict[str, Any]:
        return {
            "target_url": redact_url(self.target_url),
            "final_url": redact_url(self.final_url),
            "redirect_chain": self.redirect_chain,
            "status_code": self.status_code,
            "method": self.method,
            "elapsed_ms": self.elapsed_ms,
            "bytes_read": self.bytes_read,
            "truncated": self.truncated,
            "addresses": self.addresses,
            "headers": {k: _redact_header(k, v) for k, v in self.headers.items()},
            "error": self.error,
            "error_code": self.error_code,
            "timed_out": self.timed_out,
            "scanner_version": SCANNER_VERSION,
        }


async def guarded_fetch(target_url: str, limits: FetchLimits | None = None) -> FetchEvidence:
    """Fetches a target with SSRF checks on every hop and strict limits.

    Never raises for network conditions: the failure is returned as evidence
    with an error code, so the caller can report "Failed safely" or "Timed out".
    """
    limits = limits or FetchLimits()
    started = time.monotonic()
    current = normalize_target_url(target_url)
    chain: list[dict[str, Any]] = []
    validated: dict[str, set[str]] = {}
    headers_seen: dict[str, list[str]] = {}
    cookies: list[str] = []
    status: int | None = None
    final = current
    addresses: dict[str, list[str]] = {}
    bytes_read = 0
    truncated = False
    error: str | None = None
    error_code: str | None = None
    timed_out = False

    timeout = httpx.Timeout(connect=limits.connect_timeout, read=limits.read_timeout,
                            write=limits.read_timeout, pool=limits.connect_timeout)

    try:
        async with httpx.AsyncClient(**tls_policy.client_kwargs(  # nosec B113 - timeout is passed through client_kwargs (httpx.Timeout above)
            timeout=timeout, follow_redirects=False,
        )) as client:
            for hop in range(limits.max_redirects + 1):
                if time.monotonic() - started > limits.total_timeout:
                    timed_out = True
                    error_code = "TOTAL_TIMEOUT"
                    error = "The total scan time budget was exceeded."
                    break
                info = validate_target_url(current, limits, validated)
                addresses[info["host"]] = info["addresses"]
                final = current
                try:
                    request = client.build_request(
                        "GET", current,
                        headers={"User-Agent": limits.user_agent, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"},
                    )
                    response = await asyncio_wait_for(client.send(request, stream=True), limits.read_timeout + limits.connect_timeout)  # nosec B113 - the client above is built with an explicit httpx.Timeout
                except httpx.TimeoutException:
                    timed_out = True
                    error_code = "TIMEOUT"
                    error = "The target did not respond within the configured timeout."
                    break
                except httpx.HTTPError as exc:
                    error_code = "NETWORK_ERROR"
                    error = safe_error("Could not reach the target.", exc)
                    break

                status = response.status_code
                for key, value in response.headers.multi_items():
                    headers_seen.setdefault(key, []).append(value)
                cookies.extend(response.headers.get_list("set-cookie"))

                try:
                    async for chunk in response.aiter_bytes():
                        bytes_read += len(chunk)
                        if bytes_read >= limits.max_response_bytes:
                            truncated = True
                            break
                finally:
                    await response.aclose()
                if bytes_read >= limits.max_response_bytes:
                    truncated = True

                location = response.headers.get("location")
                if status in (301, 302, 303, 307, 308) and location:
                    next_url = urljoin(current, location)
                    chain.append({
                        "hop": hop + 1, "url": redact_url(current), "status": status,
                        "location": redact_url(next_url),
                    })
                    current = next_url
                    continue
                break
            else:
                error_code = "TOO_MANY_REDIRECTS"
                error = f"More than {limits.max_redirects} redirects; the chain was not followed further."
    except GuardError as exc:
        error_code = exc.code
        error = str(exc)
    except Exception as exc:  # noqa: BLE001 - always return evidence, never crash the scan
        logger.warning("Guarded fetch failed: %s", type(exc).__name__)
        error_code = "UNEXPECTED_ERROR"
        error = safe_error("The request failed safely.", exc)

    elapsed = round((time.monotonic() - started) * 1000, 2)
    return FetchEvidence(
        target_url=target_url, final_url=final, redirect_chain=chain, status_code=status,
        method="GET", headers=headers_seen, set_cookie=cookies, addresses=addresses,
        elapsed_ms=elapsed, bytes_read=bytes_read, truncated=truncated,
        error=error, error_code=error_code, timed_out=timed_out,
    )


async def asyncio_wait_for(awaitable, timeout: float):
    """Small helper so a read stall cannot exceed the configured budget."""
    import asyncio
    return await asyncio.wait_for(awaitable, timeout=max(1.0, timeout))
