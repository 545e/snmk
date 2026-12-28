"""SNMK V4.5 Email Security, Typo Detection, Header Analysis & HIBP v3 Service.

Privacy & safety rules:
- Never silently modifies user-entered email addresses.
- Never reports "0 breaches" when a lookup was not performed.
- Never scrapes HIBP, bypasses API requirements, or returns leaked passwords.
- Strips HTML tags from external breach descriptions to prevent XSS.
- Never logs raw email addresses or API keys.
"""

from __future__ import annotations

import email
import html as html_lib
import logging
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any

import httpx
from email_validator import EmailNotValidError, validate_email

_COMMON_DOMAINS: tuple[str, ...] = (
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "yahoo.co.in",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
    "zoho.com",
    "yandex.com",
    "gmx.com",
    "mail.com",
)

_PROVIDER_MAP: dict[str, str] = {
    "gmail.com": "Google Gmail",
    "googlemail.com": "Google Gmail",
    "outlook.com": "Microsoft Outlook",
    "hotmail.com": "Microsoft Outlook/Hotmail",
    "live.com": "Microsoft Live",
    "msn.com": "Microsoft MSN",
    "yahoo.com": "Yahoo Mail",
    "yahoo.co.in": "Yahoo Mail (India)",
    "icloud.com": "Apple iCloud Mail",
    "me.com": "Apple iCloud Mail",
    "proton.me": "Proton Mail",
    "protonmail.com": "Proton Mail",
    "zoho.com": "Zoho Mail",
    "aol.com": "AOL Mail",
}

_DATA_CATEGORY_GROUPS: dict[str, tuple[str, ...]] = {
    "IDENTITY_DATA": ("name", "username", "date of birth", "gender", "age", "bio", "job title", "social"),
    "CONTACT_DATA": ("email", "phone", "physical address", "postal", "mailing", "home address"),
    "ACCOUNT_SECURITY_DATA": ("password", "security question", "hint", "auth token", "session", "mfa", "pin", "passcode"),
    "FINANCIAL_DATA": ("credit card", "bank", "payment", "financial", "iban", "cvv", "billing", "transaction"),
    "TECHNICAL_DATA": ("ip address", "device", "browser", "user agent", "operating system", "mac address"),
    "SENSITIVE_DATA": ("government", "ssn", "passport", "aadhaar", "pan ", "tax", "health", "medical", "employer"),
}

_CHECKLIST_ITEMS: list[dict[str, str]] = [
    {"id": "change_pw", "label": "Changed affected passwords"},
    {"id": "unique_pw", "label": "Replaced reused passwords with unique ones"},
    {"id": "enable_mfa", "label": "Enabled multi-factor authentication (MFA)"},
    {"id": "enable_passkey", "label": "Enabled passkeys where supported"},
    {"id": "review_logins", "label": "Reviewed recent login history"},
    {"id": "remove_devices", "label": "Removed unfamiliar signed-in devices"},
    {"id": "recovery_email", "label": "Reviewed recovery email address"},
    {"id": "recovery_phone", "label": "Reviewed recovery phone number"},
    {"id": "forwarding_rules", "label": "Reviewed email forwarding & filter rules"},
    {"id": "third_party_apps", "label": "Reviewed connected third-party applications"},
    {"id": "breach_alerts", "label": "Enabled breach notifications"},
    {"id": "financial_check", "label": "Reviewed financial activity where applicable"},
    {"id": "update_software", "label": "Updated device OS and browser software"},
]

_HTML_TAG_RE = re.compile(r"<[^<>]+>")

_AUDIT_LOG = logging.getLogger("snmk.email_security")
_HIBP_RATE_EVENTS: dict[str, list[float]] = {}


def _safe_log_token(value: str) -> str:
    """Strip CR, LF, and control characters to prevent log injection."""
    cleaned = str(value or "").replace("\r", "").replace("\n", "")
    return re.sub(r"[\x00-\x1f\x7f]", "", cleaned)


def _audit_hibp_event(address: str, event: str, status: str) -> None:
    """Audit HIBP activity without recording raw email addresses or secrets."""
    _AUDIT_LOG.info(
        "hibp_event=%s email=%s status=%s",
        _safe_log_token(event),
        _safe_log_token(mask_email(address)),
        _safe_log_token(status),
    )


def _hibp_rate_limited(address: str) -> bool:
    """Bound HIBP lookups per masked account within this process."""
    now = time.monotonic()
    window = max(10, min(int(os.environ.get("HIBP_RATE_WINDOW_SECONDS", "60")), 3600))
    limit = max(1, min(int(os.environ.get("HIBP_RATE_LIMIT", "10")), 100))
    key = mask_email(address).lower()
    events = [stamp for stamp in _HIBP_RATE_EVENTS.get(key, []) if now - stamp < window]
    if len(events) >= limit:
        _HIBP_RATE_EVENTS[key] = events
        return True
    events.append(now)
    _HIBP_RATE_EVENTS[key] = events
    return False


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sanitize_text(value: str) -> str:
    """Strip HTML tags and unescape entities safely for display/reports."""
    stripped = _HTML_TAG_RE.sub("", str(value or ""))
    return html_lib.unescape(stripped).strip()


def mask_email(address: str) -> str:
    raw = str(address or "").strip()
    if "@" not in raw:
        return "***"
    local, domain = raw.rsplit("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = local[0] + "*"
    else:
        masked_local = local[0] + ("*" * min(4, len(local) - 2)) + local[-1]
    return f"{masked_local}@{domain}"


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def detect_domain_typo(domain: str) -> dict[str, Any] | None:
    d = str(domain or "").strip().lower()
    if not d or d in _COMMON_DOMAINS:
        return None
    best: tuple[int, str] | None = None
    for candidate in _COMMON_DOMAINS:
        if abs(len(d) - len(candidate)) > 2:
            continue
        dist = _levenshtein(d, candidate)
        if 0 < dist <= 2 and (best is None or dist < best[0]):
            best = (dist, candidate)
    if not best:
        return None
    return {
        "possible_typo": True,
        "entered_domain": d,
        "suggested_domain": best[1],
        "edit_distance": best[0],
        "message": f"Possible spelling mistake detected. Did you mean {best[1]}?",
        "note": "SNMK never silently changes your email address or assumes a similar domain is fraudulent.",
    }


def validate_email_address(raw_input: str) -> dict[str, Any]:
    raw = str(raw_input or "")
    trimmed = raw.strip()
    now = _utc()
    if not trimmed:
        return {
            "status": "INVALID_SYNTAX",
            "valid": False,
            "reason": "Email address is empty.",
            "checked_at_utc": now,
        }
    if len(trimmed) > 320:
        return {
            "status": "INVALID_SYNTAX",
            "valid": False,
            "reason": "Email address exceeds maximum supported length (320 characters).",
            "checked_at_utc": now,
        }
    if any(ch.isspace() for ch in trimmed):
        return {
            "status": "INVALID_SYNTAX",
            "valid": False,
            "reason": "Email address must not contain whitespace.",
            "checked_at_utc": now,
        }
    if trimmed.count("@") == 0:
        return {
            "status": "INVALID_SYNTAX",
            "valid": False,
            "reason": "Missing '@' symbol.",
            "checked_at_utc": now,
        }
    if trimmed.count("@") > 1:
        return {
            "status": "INVALID_SYNTAX",
            "valid": False,
            "reason": "Multiple '@' symbols found.",
            "checked_at_utc": now,
        }
    try:
        parsed = validate_email(trimmed, check_deliverability=False)
    except EmailNotValidError:
        return {
            "status": "INVALID_SYNTAX",
            "valid": False,
            "reason": "Invalid email address syntax.",
            "checked_at_utc": now,
        }
    domain = parsed.domain.lower()
    typo = detect_domain_typo(domain)
    status = "POSSIBLE_TYPO" if typo else "VALID_SYNTAX"
    return {
        "status": status,
        "valid": True,
        "masked_email": mask_email(parsed.normalized),
        "domain": domain,
        "normalized_domain": parsed.ascii_domain.lower(),
        "idn_domain": parsed.domain.lower(),
        "recognized_provider": _PROVIDER_MAP.get(domain, ""),
        "domain_status": "DOMAIN_NOT_CHECKED",
        "ownership_status": "OWNERSHIP_UNVERIFIED",
        "breach_status": "NOT_CHECKED",
        "typo_suggestion": typo,
        "checked_at_utc": now,
        "source": "email-validator (local syntax only)",
        "limitations": "A valid email format does not prove that the mailbox exists or is active.",
    }


def classify_data_classes(classes: list[str]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {k: [] for k in _DATA_CATEGORY_GROUPS}
    grouped["OTHER"] = []
    seen: set[str] = set()
    for raw in classes or []:
        c = str(raw or "").strip()
        if not c or c.lower() in seen:
            continue
        seen.add(c.lower())
        low = c.lower()
        placed = False
        for group, keywords in _DATA_CATEGORY_GROUPS.items():
            if any(k in low for k in keywords):
                grouped[group].append(c)
                placed = True
                break
        if not placed:
            grouped["OTHER"].append(c)
    return {k: v for k, v in grouped.items() if v}


def assess_priority(breaches: list[dict[str, Any]]) -> dict[str, Any]:
    if not breaches:
        return {
            "priority": "UNKNOWN",
            "reasons": ["No verified breach matches available from a completed provider lookup."],
            "note": "No known matching breaches does not guarantee complete security.",
        }
    all_classes: list[str] = []
    for b in breaches:
        all_classes.extend(b.get("data_classes") or [])
    grouped = classify_data_classes(all_classes)
    reasons: list[str] = []
    if "FINANCIAL_DATA" in grouped:
        reasons.append("Financial data categories were reported.")
    if "ACCOUNT_SECURITY_DATA" in grouped:
        reasons.append("Password or authentication-related data categories were reported.")
    if "SENSITIVE_DATA" in grouped:
        reasons.append("Sensitive identity/government/health categories were reported.")
    if "IDENTITY_DATA" in grouped:
        reasons.append("Identity data categories were reported.")
    if "CONTACT_DATA" in grouped:
        reasons.append("Contact data (email/phone/address) categories were reported.")

    if "FINANCIAL_DATA" in grouped or ("ACCOUNT_SECURITY_DATA" in grouped and any("password" in x.lower() for x in all_classes)):
        level = "URGENT"
    elif "ACCOUNT_SECURITY_DATA" in grouped or "SENSITIVE_DATA" in grouped:
        level = "HIGH"
    elif "IDENTITY_DATA" in grouped:
        level = "MEDIUM"
    else:
        level = "LOW"
    return {
        "priority": level,
        "reasons": reasons or ["Breach metadata reported without high-risk categories."],
        "grouped_categories": grouped,
        "note": "Historical breach exposure does not prove active compromise. Breach-wide categories do not prove every record contained every field.",
    }


def generate_recommendations(grouped_categories: dict[str, list[str]]) -> list[dict[str, Any]]:
    recs: list[dict[str, Any]] = []
    if "ACCOUNT_SECURITY_DATA" in grouped_categories:
        recs.append({
            "category": "Password & Auth Exposure",
            "priority": "URGENT",
            "actions": [
                "Change the affected password immediately.",
                "Replace reused passwords across other accounts.",
                "Use a trusted password manager for unique passwords.",
                "Enable MFA or passkeys where supported.",
                "Review signed-in devices and revoke unfamiliar sessions.",
            ],
        })
    if "FINANCIAL_DATA" in grouped_categories:
        recs.append({
            "category": "Financial Information Exposure",
            "priority": "URGENT",
            "actions": [
                "Review recent bank and card transactions.",
                "Contact your financial institution through official channels.",
                "Report unauthorized activity promptly.",
            ],
        })
    if "IDENTITY_DATA" in grouped_categories or "SENSITIVE_DATA" in grouped_categories:
        recs.append({
            "category": "Identity & Sensitive Data",
            "priority": "HIGH",
            "actions": [
                "Watch for impersonation attempts.",
                "Protect identity documents and monitor account activity.",
            ],
        })
    # Always include baseline email hygiene
    recs.append({
        "category": "Email & Phishing Protection",
        "priority": "MEDIUM",
        "actions": [
            "Watch for phishing messages and unexpected account alerts.",
            "Review email forwarding rules and recovery settings.",
            "Never disclose OTPs or passwords via email/phone/SMS.",
        ],
    })
    return recs


def build_checklist(completed_ids: list[str] | None = None) -> dict[str, Any]:
    done = {str(x) for x in (completed_ids or [])}
    items = [
        {"id": item["id"], "label": item["label"], "completed": item["id"] in done, "source": "user-reported"}
        for item in _CHECKLIST_ITEMS
    ]
    done_count = sum(1 for i in items if i["completed"])
    total = len(items)
    return {
        "items": items,
        "completed_count": done_count,
        "remaining_count": total - done_count,
        "total": total,
        "completion_pct": round((done_count / total) * 100) if total else 0,
        "updated_at_utc": _utc(),
    }


def _normalize_hibp_breach(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(raw.get("Name") or ""),
        "title": str(raw.get("Title") or raw.get("Name") or "Unknown breach"),
        "domain": str(raw.get("Domain") or ""),
        "breach_date": str(raw.get("BreachDate") or ""),
        "added_date": str(raw.get("AddedDate") or ""),
        "modified_date": str(raw.get("ModifiedDate") or ""),
        "pwn_count": int(raw.get("PwnCount") or 0),
        "description": sanitize_text(str(raw.get("Description") or "")),
        "data_classes": [str(c) for c in (raw.get("DataClasses") or [])],
        "is_verified": bool(raw.get("IsVerified")),
        "is_fabricated": bool(raw.get("IsFabricated")),
        "is_sensitive": bool(raw.get("IsSensitive")),
        "is_retired": bool(raw.get("IsRetired")),
        "is_spam_list": bool(raw.get("IsSpamList")),
        "is_malware": bool(raw.get("IsMalware")),
        "source": "Have I Been Pwned API v3",
    }


async def check_hibp_breaches(
    address: str,
    consent: bool = False,
    ownership_verified: bool = False,
) -> dict[str, Any]:
    """Official HIBP v3 breachedaccount lookup with strict consent & privacy gates."""
    val = validate_email_address(address)
    if not val["valid"]:
        return {"status": "INVALID_SYNTAX", "reason": val.get("reason", "Invalid email"), "breaches": [], "lookup_performed": False}

    api_key = os.environ.get("HIBP_API_KEY", "").strip()
    hibp_enabled = os.environ.get("HIBP_ENABLED", "false").lower() in ("1", "true", "yes")
    require_consent = os.environ.get("EMAIL_REQUIRE_CONSENT", "true").lower() in ("1", "true", "yes")
    require_owner = os.environ.get("EMAIL_REQUIRE_OWNERSHIP", "true").lower() in ("1", "true", "yes")

    if not hibp_enabled or not api_key:
        return {
            "status": "NOT_CONFIGURED",
            "masked_email": val["masked_email"],
            "message": "HIBP API is not configured. You can check your email through the official website.",
            "official_url": "https://haveibeenpwned.com/",
            "breaches": [],
            "lookup_performed": False,
        }
    if require_consent and not consent:
        return {
            "status": "CONSENT_REQUIRED",
            "masked_email": val["masked_email"],
            "message": "Explicit consent is required before sending an email address to Have I Been Pwned.",
            "breaches": [],
            "lookup_performed": False,
        }
    if require_owner and not ownership_verified:
        _audit_hibp_event(address, "lookup_blocked", "OWNERSHIP_REQUIRED")
        return {
            "status": "OWNERSHIP_REQUIRED",
            "masked_email": val["masked_email"],
            "message": "Confirm authorized ownership before running automated breach lookups.",
            "breaches": [],
            "lookup_performed": False,
        }

    if _hibp_rate_limited(address):
        _audit_hibp_event(address, "lookup_blocked", "RATE_LIMITED")
        return {
            "status": "RATE_LIMITED",
            "masked_email": val["masked_email"],
            "message": "SNMK local HIBP rate limit reached. Retry later.",
            "provider": "SNMK local rate limiter",
            "breaches": [],
            "lookup_performed": False,
        }
    _audit_hibp_event(address, "lookup_started", "AUTHORIZED")

    encoded = urllib.parse.quote(address.strip().lower(), safe="")
    if not re.fullmatch(r"[A-Za-z0-9._%+-]+", encoded):
        return {
            "status": "INVALID_SYNTAX",
            "message": "Invalid email address format for breach lookup.",
            "breaches": [],
            "lookup_performed": False,
        }
    headers = {
        "hibp-api-key": api_key,
        "user-agent": os.environ.get("HIBP_USER_AGENT", "SNMK-VAPT/4.5"),
    }
    timeout = max(3, min(int(os.environ.get("HIBP_TIMEOUT_SECONDS", "10")), 30))

    try:
        async with httpx.AsyncClient(base_url="https://haveibeenpwned.com", timeout=timeout) as client:
            res = await client.get(
                f"/api/v3/breachedaccount/{encoded}?truncateResponse=false",
                headers=headers,
            )
    except Exception:
        return {
            "status": "SERVICE_UNAVAILABLE",
            "message": "Unable to reach Have I Been Pwned. Lookup was NOT completed.",
            "breaches": [],
            "lookup_performed": False,
        }

    if res.status_code == 404:
        _audit_hibp_event(address, "lookup_completed", "NO_MATCHES")
        return {
            "status": "NO_MATCHES",
            "message": "No known matching breaches were found in the available provider data. This does not guarantee complete security.",
            "breaches": [],
            "masked_email": val["masked_email"],
            "lookup_performed": True,
            "priority": assess_priority([]),
            "provider": "Have I Been Pwned API v3",
            "checked_at_utc": _utc(),
        }
    if res.status_code == 401:
        _audit_hibp_event(address, "lookup_completed", "INVALID_KEY")
        return {"status": "INVALID_KEY", "masked_email": val["masked_email"], "message": "Invalid or missing HIBP API key.", "breaches": [], "lookup_performed": False}
    if res.status_code == 403:
        _audit_hibp_event(address, "lookup_completed", "PERMISSION_DENIED")
        return {"status": "PERMISSION_DENIED", "masked_email": val["masked_email"], "message": "Access denied by HIBP (check User-Agent or subscription).", "breaches": [], "lookup_performed": False}
    if res.status_code == 429:
        _audit_hibp_event(address, "lookup_completed", "RATE_LIMITED")
        retry_after = res.headers.get("Retry-After", "")
        return {"status": "RATE_LIMITED", "message": "HIBP rate limit reached.", "retry_after": retry_after, "breaches": [], "lookup_performed": False}
    if res.status_code != 200:
        _audit_hibp_event(address, "lookup_completed", "SERVICE_UNAVAILABLE")
        return {"status": "SERVICE_UNAVAILABLE", "message": f"HIBP returned HTTP {res.status_code}.", "breaches": [], "lookup_performed": False}

    try:
        raw_list = res.json()
        if not isinstance(raw_list, list):
            raise ValueError("Unexpected response shape")
    except Exception:
        _audit_hibp_event(address, "lookup_completed", "INVALID_RESPONSE")
        return {"status": "INVALID_RESPONSE", "message": "HIBP returned invalid JSON.", "breaches": [], "lookup_performed": False}

    seen: set[str] = set()
    breaches: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        norm = _normalize_hibp_breach(item)
        key = norm["name"].lower() or norm["title"].lower()
        if key in seen:
            continue
        seen.add(key)
        breaches.append(norm)

    breaches.sort(key=lambda b: b.get("breach_date") or "", reverse=True)
    priority = assess_priority(breaches)
    recs = generate_recommendations(priority.get("grouped_categories") or {})
    _audit_hibp_event(address, "lookup_completed", "MATCHES_FOUND" if breaches else "NO_MATCHES")
    return {
        "status": "MATCHES_FOUND" if breaches else "NO_MATCHES",
        "masked_email": val["masked_email"],
        "breach_count": len(breaches),
        "breaches": breaches,
        "priority": priority,
        "recommendations": recs,
        "provider": "Have I Been Pwned API v3",
        "attribution": "Breach data provided by Have I Been Pwned (https://haveibeenpwned.com/).",
        "lookup_performed": True,
        "checked_at_utc": _utc(),
    }


def analyze_headers(raw_headers: str) -> dict[str, Any]:
    text = str(raw_headers or "").strip()
    if not text:
        return {"status": "EMPTY", "headers": {}, "warnings": []}
    msg = email.message_from_string(text)
    fields = {
        "from": str(msg.get("From") or ""),
        "to": str(msg.get("To") or ""),
        "reply_to": str(msg.get("Reply-To") or ""),
        "return_path": str(msg.get("Return-Path") or ""),
        "subject": str(msg.get("Subject") or ""),
        "date": str(msg.get("Date") or ""),
        "message_id": str(msg.get("Message-ID") or ""),
        "authentication_results": str(msg.get("Authentication-Results") or ""),
        "received_count": len(msg.get_all("Received") or []),
    }
    auth_low = fields["authentication_results"].lower()
    spf = "pass" if "spf=pass" in auth_low else ("fail" if "spf=fail" in auth_low else "unknown")
    dkim = "pass" if "dkim=pass" in auth_low else ("fail" if "dkim=fail" in auth_low else "unknown")
    dmarc = "pass" if "dmarc=pass" in auth_low else ("fail" if "dmarc=fail" in auth_low else "unknown")
    warnings: list[str] = []
    if fields["reply_to"] and fields["from"] and fields["reply_to"].lower() != fields["from"].lower():
        warnings.append("Reply-To differs from From header — verify sender before replying.")
    if spf == "fail":
        warnings.append("SPF check failed in Authentication-Results.")
    if dkim == "fail":
        warnings.append("DKIM check failed in Authentication-Results.")
    if dmarc == "fail":
        warnings.append("DMARC check failed in Authentication-Results.")
    return {
        "status": "ANALYZED",
        "headers": fields,
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "warnings": warnings,
        "note": "Untrusted email headers can be forged. Local read-only inspection only.",
    }


def check_phishing_indicators(message_text: str) -> dict[str, Any]:
    text = str(message_text or "")
    low = text.lower()
    indicators: list[dict[str, str]] = []
    rules = [
        (("urgent", "immediately", "suspended", "24 hours", "act now"), "URGENCY", "Creates artificial urgency to pressure quick action."),
        (("password", "passcode", "login credentials"), "PASSWORD_REQUEST", "Requests or references sensitive password information."),
        (("otp", "one-time", "verification code", "2fa code"), "OTP_REQUEST", "Never share OTP or verification codes with anyone."),
        (("wire transfer", "gift card", "crypto", "urgent payment", "refund"), "PAYMENT_PRESSURE", "Contains unusual payment or refund cues."),
        (("attachment", "invoice.zip", ".exe", ".scr"), "SUSPICIOUS_ATTACHMENT", "Mentions potentially risky attachments — do not open unexpectedly."),
    ]
    for keywords, code, desc in rules:
        if any(k in low for k in keywords):
            indicators.append({"code": code, "description": desc})
    return {
        "indicator_count": len(indicators),
        "indicators": indicators,
        "note": "Local defensive review only. No links were opened or contacted.",
    }


def _safe_csv_cell(value: Any) -> str:
    s = str(value if value is not None else "")
    if s and s[0] in ("=", "+", "-", "@"):
        return "'" + s
    return s


def build_report(payload: dict[str, Any], fmt: str = "json") -> dict[str, Any]:
    masked = mask_email(str(payload.get("email") or "")) if payload.get("email") else str(payload.get("masked_email") or "masked")
    breaches = payload.get("breaches") or []
    report_id = f"email-rpt-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    now = _utc()
    base = {
        "report_id": report_id,
        "generated_at_utc": now,
        "masked_email": masked,
        "lookup_status": str(payload.get("status") or "UNKNOWN"),
        "breach_count": len(breaches),
        "breaches": breaches,
        "recommendations": payload.get("recommendations") or [],
        "limitations": "Privacy-safe report: raw email addresses, credentials, and API keys are excluded.",
    }
    if fmt == "markdown":
        lines = [
            f"# SNMK Email Security Report ({report_id})",
            f"- Generated: {now}",
            f"- Masked Email: `{masked}`",
            f"- Lookup Status: `{base['lookup_status']}`",
            f"- Matching Breaches: `{len(breaches)}`",
            "",
        ]
        for b in breaches:
            lines.append(f"- **{sanitize_text(b.get('title', ''))}** ({b.get('breach_date', 'unknown date')}) — {', '.join(b.get('data_classes') or [])}")
        return {"report_id": report_id, "format": "markdown", "content": "\n".join(lines)}
    if fmt == "csv":
        rows = ["title,domain,breach_date,pwn_count,verified,data_classes"]
        for b in breaches:
            rows.append(",".join([
                f'"{_safe_csv_cell(b.get("title", ""))}"',
                f'"{_safe_csv_cell(b.get("domain", ""))}"',
                f'"{_safe_csv_cell(b.get("breach_date", ""))}"',
                str(int(b.get("pwn_count") or 0)),
                str(bool(b.get("is_verified"))),
                f'"{_safe_csv_cell("; ".join(b.get("data_classes") or []))}"',
            ]))
        return {"report_id": report_id, "format": "csv", "content": "\n".join(rows)}
    return {"report_id": report_id, "format": "json", "content": base}


def analyze_eml_bytes(raw_bytes: bytes, filename: str = "message.eml") -> dict[str, Any]:
    """Safe, read-only local .eml parser. Never executes attachments or visits URLs."""
    if not raw_bytes:
        return {"status": "EMPTY", "headers": {}, "attachments": [], "warnings": ["Empty EML file."]}
    msg = email.message_from_bytes(raw_bytes)
    hdr_result = analyze_headers(raw_bytes.decode("utf-8", errors="replace")[:65536])
    attachments: list[dict[str, Any]] = []
    if msg.is_multipart():
        for part in msg.walk():
            disp = str(part.get_content_disposition() or "").lower()
            fname = part.get_filename()
            if disp == "attachment" or fname:
                payload = part.get_payload(decode=True) or b""
                attachments.append({
                    "filename": str(fname or "unnamed")[:120],
                    "content_type": str(part.get_content_type() or "application/octet-stream"),
                    "size_bytes": len(payload),
                    "executed": False,
                })
    warnings = list(hdr_result.get("warnings") or [])
    if attachments:
        risky = [a["filename"] for a in attachments if a["filename"].lower().endswith((".exe", ".scr", ".js", ".vbs", ".ps1", ".bat", ".zip"))]
        if risky:
            warnings.append(f"Potentially risky attachment extension(s) detected (not executed): {', '.join(risky)}")
    return {
        "status": "ANALYZED",
        "source_filename": filename,
        "size_bytes": len(raw_bytes),
        "headers": hdr_result.get("headers") or {},
        "spf": hdr_result.get("spf", "unknown"),
        "dkim": hdr_result.get("dkim", "unknown"),
        "dmarc": hdr_result.get("dmarc", "unknown"),
        "attachments": attachments,
        "attachment_count": len(attachments),
        "warnings": warnings,
        "note": "Read-only local EML inspection. Attachments were not executed and remote URLs/images were not loaded.",
    }
