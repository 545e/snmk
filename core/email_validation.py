"""Local, single-mailbox syntax validation for the MAP Email workflow.

This module never performs DNS, MX, SMTP or provider lookups. It validates one
address using the maintained ``email-validator`` package with deliverability
checks explicitly disabled, and returns a masked summary suitable for display.

Privacy boundaries
------------------
* The raw address is consumed and never echoed back in the result.
* Local-part case, dots and plus tags are preserved in the normalized value,
  but only a mask of the local part is returned to the client.
* Internationalized domains are reported with both their normalized Unicode
  form and their ASCII (A-label) form when available.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from email_validator import EmailSyntaxError, validate_email

# RFC 5321 path limits. Bound the input before handing it to the parser.
MAX_EMAIL_LENGTH = 254
MAX_LOCAL_PART_LENGTH = 64
MAX_DOMAIN_LENGTH = 255

_CONTROL_CHARS = {chr(code) for code in range(0x20)} | {"\x7f"}
_NOT_CHECKED = ["mailbox existence", "deliverability", "ownership"]


def _empty(error: str | None = None) -> dict[str, Any]:
    return {
        "input_accepted": error is None,
        "syntax_valid": False,
        "error": error,
        "masked_email": None,
        "normalized_domain": None,
        "ascii_domain": None,
        "internationalized_mailbox_required": False,
        "plus_tag_present": False,
        "local_part_case_preserved": False,
        "not_checked": list(_NOT_CHECKED),
        "source": "email-validator (local syntax only)",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def mask_email(address: str) -> str:
    """Masks the local part while keeping the domain useful for verification."""
    local, _, domain = address.rpartition("@")
    if not local:
        return "Unavailable"
    if len(local) == 1:
        masked = "*"
    elif len(local) == 2:
        masked = local[0] + "*"
    else:
        masked = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked}@{domain}"


def validate_email_syntax(raw: str) -> dict[str, Any]:
    """Validates exactly one mailbox. Never raises for bad user input."""
    text = (raw or "").strip()
    if not text:
        return _empty("An email address is required.")
    if len(text) > MAX_EMAIL_LENGTH:
        return _empty("Input is too long to be an email address.")
    if any(ch in _CONTROL_CHARS for ch in text):
        return _empty("Input contains control characters.")
    if any(ch in text for ch in ("\r", "\n", "\x00")):
        return _empty("Input contains header-injection characters.")
    if "," in text or ";" in text:
        return _empty("Enter exactly one email address.")
    if "<" in text or ">" in text:
        return _empty("Display names and angle brackets are not supported; enter only the address.")

    local, sep, domain = text.rpartition("@")
    if not sep or not local or not domain:
        return _empty("An email address must contain one local part and one domain.")
    if len(local) > MAX_LOCAL_PART_LENGTH:
        return _empty("The local part is too long.")
    if len(domain) > MAX_DOMAIN_LENGTH:
        return _empty("The domain is too long.")
    if "@" in local:
        return _empty("Quoted local parts containing @ are not supported.")

    result = _empty()
    try:
        parsed = validate_email(text, check_deliverability=False)
    except EmailSyntaxError as exc:
        result["error"] = str(exc)
        return result

    ascii_email = parsed.ascii_email or ""
    ascii_domain = ascii_email.rpartition("@")[2] or None
    normalized_domain = parsed.domain
    internationalized = bool(ascii_domain and ascii_domain.lower() != normalized_domain.lower())
    if any(ord(ch) > 127 for ch in parsed.local_part):
        internationalized = True

    result.update({
        "syntax_valid": True,
        "error": None,
        "masked_email": mask_email(parsed.normalized),
        "normalized_domain": normalized_domain,
        "ascii_domain": ascii_domain,
        "internationalized_mailbox_required": internationalized,
        "plus_tag_present": "+" in parsed.local_part,
        "local_part_case_preserved": any(ch.isupper() for ch in parsed.local_part),
    })
    return result
