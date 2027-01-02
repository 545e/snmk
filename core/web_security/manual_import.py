"""SNMK — Free Local Security Headers Manual Import & Redaction Analyzer.

Zero network calls. Pure defensive analysis reusing :func:`analyze_headers`.
Redacts cookies, credentials, and sensitive header values BEFORE storage or display.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

from core.web_security.headers_analyzer import analyze_headers

CORE_SECURITY_HEADERS: tuple[str, ...] = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-amz-security-token",
    "private-token",
})

_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s+.*)?$", re.IGNORECASE)
_BEARER_RE = re.compile(r"(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_COOKIE_PAIR_RE = re.compile(r"^([^=;]+)=(.*)$")
_ALLOWED_ATTRS = frozenset({"secure", "httponly", "samesite", "path", "domain", "expires", "max-age", "partitioned"})


def redact_set_cookie_value(raw: str) -> str:
    """Keep cookie name and security attributes; redact secret cookie value."""
    parts = [p.strip() for p in (raw or "").split(";") if p.strip()]
    if not parts:
        return "[REDACTED]"
    out: list[str] = []
    m = _COOKIE_PAIR_RE.match(parts[0])
    if m:
        out.append(f"{m.group(1).strip()}=[REDACTED]")
    else:
        out.append("[REDACTED]")
    for attr in parts[1:]:
        key = attr.split("=", 1)[0].strip().lower()
        if key in _ALLOWED_ATTRS:
            out.append(attr)
    return "; ".join(out)


def redact_header_value(name: str, value: str) -> str:
    """Redact credentials, cookies, tokens, and Authorization values."""
    low = (name or "").strip().lower()
    if low == "set-cookie":
        return redact_set_cookie_value(value)
    if low in SENSITIVE_HEADER_NAMES or "token" in low or "secret" in low or "password" in low or "api-key" in low:
        return "[REDACTED]"
    return _BEARER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", value or "")


def parse_raw_headers(raw_text: str) -> dict[str, Any]:
    """Parse pasted raw HTTP response headers safely without crashing on malformed lines."""
    headers: dict[str, list[str]] = {}
    set_cookie: list[str] = []
    redacted_headers: dict[str, list[str]] = {}
    redacted_set_cookie: list[str] = []
    malformed_lines: list[str] = []
    redacted_count = 0
    status_code: int | None = None

    for raw_line in (raw_text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        sm = _STATUS_LINE_RE.match(line)
        if sm and status_code is None:
            status_code = int(sm.group(1))
            continue
        if ":" not in line:
            malformed_lines.append(line[:120])
            continue
        name, val = line.split(":", 1)
        name = name.strip()
        val = val.strip()
        if not name or not re.match(r"^[A-Za-z0-9-]+$", name):
            malformed_lines.append(line[:120])
            continue
        low = name.lower()
        redacted_val = redact_header_value(name, val)
        if redacted_val != val:
            redacted_count += 1
        if low == "set-cookie":
            set_cookie.append(val)
            redacted_set_cookie.append(redacted_val)
        else:
            headers.setdefault(low, []).append(val)
            redacted_headers.setdefault(low, []).append(redacted_val)

    return {
        "headers": headers,
        "set_cookie": set_cookie,
        "redacted_headers": redacted_headers,
        "redacted_set_cookie": redacted_set_cookie,
        "status_code": status_code,
        "malformed_lines": malformed_lines,
        "redacted_count": redacted_count,
    }


def _normalize_core_state(header_name: str, obs: dict[str, Any] | None, findings: list[dict[str, Any]]) -> str:
    if obs is None:
        return "unknown"
    raw_st = str(obs.get("status") or "").lower()
    if raw_st == "not applicable":
        return "unknown"
    if raw_st == "missing":
        return "missing"
    if raw_st == "present":
        # Check if any High/Medium/Low finding flags this header as weak/misconfigured
        h_low = header_name.lower()
        for f in findings:
            title = str(f.get("title") or "").lower()
            sev = str(f.get("severity") or "").lower()
            if sev in ("critical", "high", "medium", "low") and (
                h_low in title
                or (h_low == "content-security-policy" and "csp" in title)
                or (h_low == "strict-transport-security" and "hsts" in title)
            ):
                return "misconfigured"
        return "present"
    return "unknown"


def analyze_manual_headers(raw_text: str, target_url: str = "https://manual-import.local/") -> dict[str, Any]:
    """Analyze pasted HTTP response headers locally with full redaction & normalized states."""
    parsed = parse_raw_headers(raw_text)
    safe_url = (target_url or "https://manual-import.local/").strip()
    if not urlparse(safe_url).scheme:
        safe_url = "https://" + safe_url

    total_parsed = sum(len(v) for v in parsed["headers"].values()) + len(parsed["set_cookie"])
    if total_parsed == 0:
        return {
            "empty": True,
            "target_url": safe_url,
            "status_code": parsed["status_code"],
            "score": None,
            "grade": "N/A",
            "observations": [],
            "core_summary": [
                {"header": h, "state": "unknown", "value": None, "recommendation": "Provide valid HTTP response headers to analyze."}
                for h in CORE_SECURITY_HEADERS
            ],
            "findings": [],
            "redacted_headers": {},
            "redacted_set_cookie": [],
            "redacted_count": 0,
            "malformed_lines": parsed["malformed_lines"],
            "evidence_sha256": hashlib.sha256(b"").hexdigest(),
            "source": "manual_local_import",
            "score_explanation": "No valid HTTP headers were parsed.",
        }

    # Analyze with SNMK's pure header analyzer (no network calls)
    analysis = analyze_headers(
        headers=parsed["headers"],
        set_cookie=parsed["set_cookie"],
        final_url=safe_url,
        status_code=parsed["status_code"],
    )

    # Redact any values echoed inside observations or findings BEFORE returning/storing
    safe_obs: list[dict[str, Any]] = []
    obs_by_name: dict[str, dict[str, Any]] = {}
    for o in analysis.get("observations", []):
        o_copy = dict(o)
        if o_copy.get("value") is not None:
            o_copy["value"] = redact_header_value(str(o_copy.get("header") or ""), str(o_copy["value"]))
        safe_obs.append(o_copy)
        obs_by_name[str(o_copy.get("header") or "").lower()] = o_copy

    safe_findings: list[dict[str, Any]] = []
    for f in analysis.get("findings", []):
        f_copy = dict(f)
        ev = str(f_copy.get("evidence") or "")
        # Scrub any raw cookie/token fragments inside finding evidence
        ev = _BEARER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", ev)
        if "set-cookie:" in ev.lower():
            ev = re.sub(r"(set-cookie:\s*)([^\n]+)", lambda m: m.group(1) + redact_set_cookie_value(m.group(2)), ev, flags=re.IGNORECASE)
        f_copy["evidence"] = ev
        safe_findings.append(f_copy)

    # Build explicit 6-header summary with present / missing / misconfigured / unknown states
    core_summary: list[dict[str, Any]] = []
    for h_name in CORE_SECURITY_HEADERS:
        obs = obs_by_name.get(h_name.lower())
        state = _normalize_core_state(h_name, obs, safe_findings)
        core_summary.append({
            "header": h_name,
            "state": state,
            "value": obs.get("value") if obs else None,
            "risk": obs.get("risk") if obs else "Informational",
            "cwe": obs.get("cwe") if obs else None,
            "recommendation": obs.get("remediation") if obs else "",
            "impact": obs.get("impact") if obs else "",
        })

    # Compute deterministic SHA-256 over REDACTED headers only (never store raw secrets)
    canonical = "\n".join(
        [f"{k}: {v}" for k in sorted(parsed["redacted_headers"]) for v in parsed["redacted_headers"][k]]
        + [f"set-cookie: {v}" for v in parsed["redacted_set_cookie"]]
    )
    evidence_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return {
        "empty": False,
        "target_url": safe_url,
        "status_code": parsed["status_code"],
        "score": analysis["score"],
        "grade": analysis["grade"],
        "severity_counts": analysis["severity_counts"],
        "observations": safe_obs,
        "core_summary": core_summary,
        "findings": safe_findings,
        "redacted_headers": parsed["redacted_headers"],
        "redacted_set_cookie": parsed["redacted_set_cookie"],
        "redacted_count": parsed["redacted_count"],
        "malformed_lines": parsed["malformed_lines"],
        "evidence_sha256": evidence_sha256,
        "source": "manual_local_import",
        "score_explanation": analysis.get("score_explanation", ""),
        "limitations": analysis.get("limitations", ""),
    }
