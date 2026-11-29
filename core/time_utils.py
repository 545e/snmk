"""
SNMK Centralized Time Management & Timezone Utilities.

Rules enforced across the platform:
- All persisted and internal timestamps are timezone-aware UTC (`datetime.UTC`).
- Elapsed durations use monotonic clocks (`time.monotonic()`).
- Operator-facing display supports configured timezones, defaulting to
  ``Asia/Kolkata`` (IST, UTC+05:30), with a cross-platform fixed-offset
  fallback when the OS / Python environment lacks the ``tzdata`` database.
"""

from __future__ import annotations

import datetime
import os
import time
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_DISPLAY_TIMEZONE = os.getenv("SNMK_TIMEZONE", "Asia/Kolkata")

_FALLBACK_OFFSETS: dict[str, tuple[int, str]] = {
    "UTC": (0, "UTC"),
    "Etc/UTC": (0, "UTC"),
    "GMT": (0, "GMT"),
    "Asia/Kolkata": (330, "IST"),
    "Asia/Calcutta": (330, "IST"),
    "IST": (330, "IST"),
    "America/New_York": (-300, "EST"),
    "Europe/London": (0, "GMT"),
    "Asia/Singapore": (480, "SGT"),
    "Asia/Tokyo": (540, "JST"),
}


def utc_now() -> datetime.datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.datetime.now(datetime.UTC)


def utc_iso(dt: datetime.datetime | None = None, *, timespec: str = "seconds") -> str:
    """Return an ISO-8601 UTC timestamp string (defaults to current UTC time)."""
    target = dt if dt is not None else utc_now()
    if target.tzinfo is None:
        target = target.replace(tzinfo=datetime.UTC)
    else:
        target = target.astimezone(datetime.UTC)
    return target.isoformat(timespec=timespec)


def parse_utc(value: str | datetime.datetime | None) -> datetime.datetime | None:
    """Parse an ISO-8601 string or datetime into a timezone-aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value.replace(tzinfo=datetime.UTC) if value.tzinfo is None else value.astimezone(datetime.UTC)
    raw = str(value).strip()
    if not raw:
        return None
    if raw.endswith(" UTC"):
        raw = raw[:-4].strip() + "+00:00"
    elif raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(raw)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
            try:
                parsed = datetime.datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=datetime.UTC)
    return parsed.astimezone(datetime.UTC)


def resolve_timezone(tz_name: str | None = None) -> datetime.tzinfo:
    """Resolve an IANA timezone safely across Linux, macOS, and Windows."""
    name = (tz_name or DEFAULT_DISPLAY_TIMEZONE or "Asia/Kolkata").strip()
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, KeyError, ValueError):
        if name in _FALLBACK_OFFSETS:
            mins, abbr = _FALLBACK_OFFSETS[name]
            return datetime.timezone(datetime.timedelta(minutes=mins), abbr)
        return datetime.timezone(datetime.timedelta(minutes=330), "IST")


def format_display_time(
    value: str | datetime.datetime | None = None,
    tz_name: str | None = None,
) -> str:
    """Format a UTC timestamp in the user display timezone (default: Asia/Kolkata)."""
    dt = parse_utc(value) if value is not None else utc_now()
    if dt is None:
        return "N/A"
    target_tz = resolve_timezone(tz_name)
    local_dt = dt.astimezone(target_tz)
    offset = local_dt.strftime("%z")
    if len(offset) == 5:
        offset = f"{offset[:3]}:{offset[3:]}"
    abbr = local_dt.tzname() or "IST"
    return f"{local_dt.strftime('%Y-%m-%d %H:%M:%S')} {abbr} (UTC{offset})"


def format_dual_timestamp(
    value: str | datetime.datetime | None = None,
    tz_name: str | None = None,
) -> dict[str, Any]:
    """Return both authoritative UTC and localized display representations."""
    dt = parse_utc(value) if value is not None else utc_now()
    if dt is None:
        dt = utc_now()
    utc_str = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    display_tz = (tz_name or DEFAULT_DISPLAY_TIMEZONE).strip() or "Asia/Kolkata"
    local_str = format_display_time(dt, tz_name=display_tz)
    return {
        "iso_utc": dt.isoformat(timespec="seconds"),
        "utc": utc_str,
        "local": local_str,
        "timezone": display_tz,
        "combined": f"{utc_str} | {local_str}",
    }


def elapsed_seconds(start_monotonic: float) -> float:
    """Compute non-negative elapsed duration in seconds from time.monotonic()."""
    return round(max(0.0, time.monotonic() - start_monotonic), 3)
