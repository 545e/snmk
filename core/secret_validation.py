"""Offline identity validation for secrets reported by the GhostJS scanner.

The scanner in ``core.js_intelligence`` detects candidate secrets with regexes
and Shannon entropy, then masks them.  A detection, however, says nothing about
whether the value is *structurally* a real credential of the claimed provider.

This module answers exactly that question, offline:

* it recognises the provider from the value's own shape (prefix, length,
  alphabet), not only from the scanner's label;
* it reports ``format_valid`` when the value matches the provider's documented
  public format, ``False`` when it provably cannot, and ``None`` when the shape
  is unknown and only a generic high-entropy heuristic applies;
* for JWTs it decodes header/claims metadata (algorithm, claim *names*,
  ``exp``/``iat``) without ever returning claim values;
* it never performs network calls, never logs, and never returns the raw
  secret - every result carries only a masked preview.

Why no live check: proving a credential is active requires using it against
the provider, which touches someone else's account and traffic.  That decision
belongs to the operator, with authorization - so ``live_check`` is always
``"not_performed"`` here and the caller decides whether to escalate.

Usage::

    from core.secret_validation import classify_secret
    info = classify_secret("GitHub Token", value)
    if info["format_valid"]:
        ...
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.error
import urllib.parse
import urllib.request

__all__ = [
    "classify_secret",
    "mask_secret",
    "decode_jwt_structure",
    "validate_online",
]

# A result never contains the raw value; keep previews short.
_MASK_KEEP = 4


def mask_secret(value: str) -> str:
    """Return a display-safe preview: first/last few chars, middle starred."""
    if not value:
        return ""
    if len(value) <= _MASK_KEEP * 2:
        return "*" * len(value)
    return value[:_MASK_KEEP] + "*" * (len(value) - _MASK_KEEP * 2) + value[-_MASK_KEEP:]


# ---------------------------------------------------------------------------
# Provider identity rules
# ---------------------------------------------------------------------------
# Each rule: (kind, label, compiled regex of the *documented public format*).
# Ordered: the first shape that matches wins, because prefixes are distinctive.
_IDENTITY_RULES = [
    ("aws_access_key_id", "AWS access key ID",
     re.compile(r"^(?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ANVA|APKA)[A-Z0-9]{16}$")),
    ("github_token", "GitHub token",
     re.compile(r"^(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})$")),
    ("stripe_key", "Stripe API key",
     re.compile(r"^(?:sk|rk)_(live|test)_[A-Za-z0-9]{10,}$")),
    ("openai_key", "OpenAI API key",
     re.compile(r"^sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}$")),
    ("slack_token", "Slack token",
     re.compile(r"^xox[baprs]-[A-Za-z0-9-]{10,}$")),
    ("slack_webhook", "Slack webhook URL",
     re.compile(r"^https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+$")),
    ("google_api_key", "Google API key",
     re.compile(r"^AIza[0-9A-Za-z_-]{35}$")),
    ("twilio_sid", "Twilio account SID",
     re.compile(r"^AC[0-9a-f]{32}$")),
    ("sendgrid_key", "SendGrid API key",
     re.compile(r"^SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$")),
    ("npm_token", "npm token",
     re.compile(r"^npm_[A-Za-z0-9]{36}$")),
    ("wireguard_key", "WireGuard private key",
     re.compile(r"^[A-Za-z0-9+/]{43}=$")),
]

_DB_URI_RE = re.compile(
    r"^(?P<scheme>mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|amqp)://"
    r"(?P<userinfo>[^@/\s]+)@(?P<host>[^/\s:]+)(?::(?P<port>\d{1,5}))?",
    re.IGNORECASE,
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_AWS_SECRET_RE = re.compile(r"^[A-Za-z0-9/+=]{40}$")


def _b64url_decode(segment: str) -> bytes:
    """Decode one base64url segment, tolerating missing padding."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt_structure(value: str) -> dict:
    """Decode a JWT's *structure* only - never its claim values.

    Returns ``{"valid": bool, "alg": str|None, "typ": str|None,
    "claim_names": [str], "exp": int|None, "iat": int|None}``.
    """
    result = {
        "valid": False,
        "alg": None,
        "typ": None,
        "claim_names": [],
        "exp": None,
        "iat": None,
    }
    if not _JWT_RE.match(value or ""):
        return result
    try:
        header = json.loads(_b64url_decode(value.split(".")[0]))
        payload = json.loads(_b64url_decode(value.split(".")[1]))
    except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError):
        return result
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return result
    result["valid"] = True
    result["alg"] = str(header.get("alg")) if header.get("alg") is not None else None
    result["typ"] = str(header.get("typ")) if header.get("typ") is not None else None
    # Claim *names* are metadata; claim values may contain PII or secrets.
    result["claim_names"] = sorted(str(k) for k in payload.keys())
    for claim in ("exp", "iat"):
        raw = payload.get(claim)
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            result[claim] = int(raw)
    return result


def _classify_db_uri(value: str) -> dict | None:
    match = _DB_URI_RE.match(value)
    if not match:
        return None
    userinfo = match.group("userinfo") or ""
    has_password = ":" in userinfo and bool(userinfo.split(":", 1)[1])
    scheme = match.group("scheme").lower()
    notes = [
        f"{scheme} connection URI",
        f"host={match.group('host')}",
        f"port={match.group('port') or 'default'}",
    ]
    if has_password:
        notes.append("embeds a password in the userinfo section")
    else:
        notes.append("no password in the userinfo section")
    return {
        "kind": "database_uri",
        "label": f"{scheme} connection URI",
        "format_valid": True,
        "notes": notes,
    }


def classify_secret(secret_name: str, value: str) -> dict:
    """Classify a detected secret offline and without exposing its value.

    ``secret_name`` is the scanner's label, used only as a hint in notes.
    The returned dict always contains:

    * ``kind`` - recognised provider/shape, or ``"generic"``;
    * ``label`` - human-readable description;
    * ``format_valid`` - ``True`` / ``False`` / ``None`` (unknown offline);
    * ``live_check`` - always ``"not_performed"`` (see module docstring);
    * ``masked`` - display-safe preview;
    * ``notes`` - non-secret observations.
    """
    raw = (value or "").strip()
    base = {
        "kind": "generic",
        "label": "unrecognised secret shape",
        "format_valid": None,
        "live_check": "not_performed",
        "masked": mask_secret(raw),
        "notes": [],
    }
    if not raw:
        base["format_valid"] = False
        base["notes"].append("empty value")
        return base

    # Database URIs (credentials embedded in a URL).
    db = _classify_db_uri(raw)
    if db:
        base.update(db)
        base["notes"].extend(
            ["cannot verify the credentials without contacting the server"]
        )
        return base

    # PEM private keys: the header is decisive; the body is not inspected.
    key_match = _PRIVATE_KEY_RE.search(raw)
    if key_match:
        body = raw[key_match.end():]
        body = body.split("-----END", 1)[0]
        body_chars = re.sub(r"\s+", "", body)
        base.update({
            "kind": "private_key",
            "label": "PEM private key",
            "format_valid": len(body_chars) > 0,
            "notes": [
                "PEM header found",
                f"body length={len(body_chars)} base64 chars",
                "no live check is possible offline",
            ],
        })
        return base

    # JWTs: structural decode, never values.
    if _JWT_RE.match(raw):
        jwt = decode_jwt_structure(raw)
        base.update({
            "kind": "jwt",
            "label": "JSON Web Token",
            "format_valid": jwt["valid"],
            "notes": [
                f"alg={jwt['alg']}",
                f"typ={jwt['typ']}",
                "claims=" + ",".join(jwt["claim_names"][:12]),
            ] + ([f"exp={jwt['exp']}"] if jwt["exp"] is not None else []),
        })
        return base

    for kind, label, pattern in _IDENTITY_RULES:
        match = pattern.match(raw)
        if not match:
            continue
        notes = ["matches the provider's documented public format"]
        if kind == "stripe_key":
            mode = match.group(1)
            notes.append(f"{mode} mode key")
            if mode == "test":
                notes.append("test key - not a production credential")
        if kind == "aws_access_key_id":
            notes.append("access key ID only - the paired secret access key is required to authenticate")
        if kind in ("github_token", "openai_key", "slack_token", "sendgrid_key", "npm_token"):
            notes.append("provider-issued token - revoke it at the provider if it leaked")
        note_name = (secret_name or "").strip()
        if note_name and note_name.lower() not in label.lower():
            notes.append(f"scanner label: {note_name}")
        base.update({
            "kind": kind,
            "label": label,
            "format_valid": True,
            "notes": notes,
        })
        return base

    # AWS secret access key: 40 chars of base64 alphabet, but that shape is
    # also shared by many non-secrets, so it is only a weak hint.
    if _AWS_SECRET_RE.match(raw):
        base.update({
            "kind": "aws_secret_access_key_candidate",
            "label": "AWS secret access key candidate",
            "format_valid": None,
            "notes": ["40-char base64 shape; cannot be confirmed without its access key ID"],
        })
        return base

    # Unknown shape: keep the honest answer.
    base["notes"].append("shape not recognised; treat as unverified high-entropy string")
    return base


# ---------------------------------------------------------------------------
# Opt-in live validation
# ---------------------------------------------------------------------------
# Only read-only authenticated GET endpoints on these exact hosts.  The token
# travels as a bearer header, never as a URL parameter, so it cannot leak into
# provider access logs as a query string.
_ALLOWED_PROVIDER_ENDPOINTS = {
    "github_token": ("api.github.com", "/user"),
    "openai_key": ("api.openai.com", "/v1/models"),
    "stripe_key": ("api.stripe.com", "/v1/account"),
    "slack_token": ("slack.com", "/api/auth.test"),
}


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: an allowlisted host must not forward the credential."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_online(
    kind: str,
    value: str,
    *,
    consent: bool = False,
    timeout: float = 5.0,
) -> dict:
    """Check whether a credential is live - only with explicit consent.

    This is the one operation that touches the network, so it is deliberately
    hard to run by accident:

    * ``consent`` must be ``True``; otherwise nothing is sent;
    * only provider endpoints in the fixed allowlist are contacted, always
      ``https``, always a read-only GET, with the credential in an
      ``Authorization: Bearer`` header (never in the URL);
    * redirects are refused, so the credential cannot be forwarded elsewhere;
    * the response body is never read into the result, and the raw secret is
      never returned or logged.

    Using someone else's credential may be illegal or violate the provider's
    terms.  Only run this on credentials you own or are authorized to test.

    Returns ``{"kind", "checked", "status", "reason", "http_status"}`` where
    ``status`` is ``"active"``, ``"inactive"`` or ``"unknown"``.
    """
    result = {
        "kind": kind,
        "checked": False,
        "status": "unknown",
        "reason": "not_performed",
        "http_status": None,
    }
    if not value:
        result["reason"] = "empty_value"
        return result
    if not consent:
        result["reason"] = "consent_required"
        return result
    endpoint = _ALLOWED_PROVIDER_ENDPOINTS.get(kind)
    if endpoint is None:
        result["reason"] = "no_safe_endpoint"
        return result

    host, path = endpoint
    request = urllib.request.Request(
        f"https://{host}{path}",
        headers={
            "Authorization": f"Bearer {value}",
            "Accept": "application/json",
            "User-Agent": "snmk-secret-validator/1.0",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(_RejectRedirects())
    try:
        with opener.open(request, timeout=timeout) as response:
            result["checked"] = True
            result["http_status"] = getattr(response, "status", None)
            result["status"] = "active"
            result["reason"] = "provider accepted the credential"
    except urllib.error.HTTPError as exc:
        result["checked"] = True
        result["http_status"] = exc.code
        if exc.code in (401, 403):
            result["status"] = "inactive"
            result["reason"] = "provider rejected the credential"
        elif exc.code == 429:
            result["reason"] = "provider rate limit"
        else:
            result["reason"] = f"provider returned HTTP {exc.code}"
    except Exception as exc:  # network, TLS, timeout - never echo the message
        result["reason"] = f"network error ({type(exc).__name__})"
    return result

