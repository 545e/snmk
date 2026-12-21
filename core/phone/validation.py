"""Local phone-number validation and normalization (Google libphonenumber).

This stage is free, offline and always available. It is the only stage that
sees the raw number; every later stage works from the E.164 value.
"""

from __future__ import annotations

import os
import re
from typing import Any

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, timezone

DEFAULT_REGION = (os.environ.get("PHONE_DEFAULT_COUNTRY") or "IN").strip().upper()

TYPE_LABELS = {
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE: "landline",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
    PhoneNumberType.TOLL_FREE: "toll_free",
    PhoneNumberType.PREMIUM_RATE: "premium_rate",
    PhoneNumberType.SHARED_COST: "shared_cost",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.PERSONAL_NUMBER: "personal_number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "uan",
    PhoneNumberType.VOICEMAIL: "voicemail",
    PhoneNumberType.UNKNOWN: "unknown",
}

# Characters people legitimately type in a phone number.
_ALLOWED_INPUT = re.compile(r"^\+?[0-9 ()\-.\u00a0]+$")
_MAX_INPUT_LEN = 24


def _region_or_default(region: str | None) -> str:
    candidate = (region or "").strip().upper()
    if candidate in phonenumbers.SUPPORTED_REGIONS:
        return candidate
    if DEFAULT_REGION in phonenumbers.SUPPORTED_REGIONS:
        return DEFAULT_REGION
    return "US"


def _empty(error: str | None = None) -> dict[str, Any]:
    return {
        "input_accepted": error is None,
        "valid": False,
        "possible": False,
        "error": error,
        "e164": None,
        "international": None,
        "national": None,
        "country_name": None,
        "iso_country": None,
        "country_code": None,
        "region_description": None,
        "number_type": "unknown",
        "is_mobile": False,
        "is_landline": False,
        "is_voip": False,
        "is_toll_free": False,
        "original_carrier": "Unavailable",
        "timezones": [],
        "formatting_notes": [],
    }


def validate_number(raw: str, region: str | None = None) -> dict[str, Any]:
    """Parses and validates a number. Never raises for bad user input."""
    text = (raw or "").strip()
    if not text:
        return _empty("A phone number is required.")
    if len(text) > _MAX_INPUT_LEN:
        return _empty("Input is too long to be a phone number.")
    if not _ALLOWED_INPUT.match(text):
        return _empty("Input contains characters that are not part of a phone number.")

    result = _empty()
    region_code = _region_or_default(region)
    try:
        parsed = phonenumbers.parse(text, region_code)
    except phonenumbers.NumberParseException as exc:
        message = {
            phonenumbers.NumberParseException.INVALID_COUNTRY_CODE: "Invalid or missing country code.",
            phonenumbers.NumberParseException.NOT_A_NUMBER: "The value is not a recognizable phone number.",
            phonenumbers.NumberParseException.TOO_SHORT_AFTER_IDD: "Number is too short after the international prefix.",
            phonenumbers.NumberParseException.TOO_SHORT_NSN: "National number is too short.",
            phonenumbers.NumberParseException.TOO_LONG: "Number is too long.",
        }.get(exc.error_type, "The number could not be parsed.")
        return _empty(message)

    possible = phonenumbers.is_possible_number(parsed)
    valid = phonenumbers.is_valid_number(parsed)
    result.update({"possible": possible, "valid": valid})
    if not valid:
        result["error"] = "Number is not valid for its country/region numbering plan."
        return result

    ntype = phonenumbers.number_type(parsed)
    type_label = TYPE_LABELS.get(ntype, "unknown")
    region_for_number = phonenumbers.region_code_for_number(parsed) or ""

    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    international = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)

    notes: list[str] = []
    digits_in = re.sub(r"\D", "", text)
    digits_e164 = e164.lstrip("+")
    if digits_in and not digits_e164.endswith(digits_in):
        notes.append("Input digits differ from the parsed number (a trunk prefix or extension may have been dropped).")
    if text != international and text != national and text != e164:
        notes.append("Formatting was normalized to the canonical representation.")

    result.update({
        "e164": e164,
        "international": international,
        "national": national,
        "country_name": geocoder.country_name_for_number(parsed, "en") or region_for_number or None,
        "iso_country": region_for_number or None,
        "country_code": parsed.country_code,
        "region_description": geocoder.description_for_number(parsed, "en") or None,
        "number_type": type_label,
        "is_mobile": ntype == PhoneNumberType.MOBILE,
        "is_landline": ntype == PhoneNumberType.FIXED_LINE,
        "is_voip": ntype == PhoneNumberType.VOIP,
        "is_toll_free": ntype == PhoneNumberType.TOLL_FREE,
        # libphonenumber's carrier map is allocation data: it can be stale after
        # porting, so it is reported as the ORIGINAL carrier, never "current".
        "original_carrier": carrier.name_for_number(parsed, "en") or "Unavailable",
        "timezones": list(timezone.time_zones_for_number(parsed)),
        "formatting_notes": notes,
    })
    return result


def mask_number(e164: str | None, *, national: bool = False) -> str:
    """Show at most two trailing national digits or three international digits."""
    if not e164:
        return "Unavailable"
    digits = re.sub(r"\D", "", e164)
    if len(digits) <= 3:
        return "*" * len(digits)
    visible = 2 if national else 3
    return "+" + "*" * (len(digits) - visible) + digits[-visible:]
