# SNMK Time Management Report

**Date:** 2026-11-29  
**Module:** `core/time_utils.py`, `reports/generator.py`, `core/forensics_engine.py`, `web/static/index.html`, `web/static/map.js`  
**Verification Status:** VERIFIED (UTC internal storage + cross-platform `Asia/Kolkata` display tested)

---

## 1. Root Causes Discovered

1. **Windows `ZoneInfoNotFoundError`:** Executing `ZoneInfo("Asia/Kolkata")` natively on Python 3.12 / Windows without `tzdata` raised `ZoneInfoNotFoundError: No time zone found with key Asia/Kolkata`.
2. **Mislabeled Local Time (`reports/generator.py:710`):** Used `datetime.datetime.now().strftime('%Y-%m-%d %H:%M UTC')`, printing local wall-clock numbers stamped as `"UTC"`.
3. **Deprecated Naive `utcnow()`:** `reports/generator.py` and `core/forensics_engine.py:291` used naive `datetime.utcnow()`.
4. **Hardcoded Geolocation Timezone:** `web/static/index.html` (`tabPane_geolocation`) displayed hardcoded `Asia/Kolkata (UTC+05:30)` and static coordinates instead of live telemetry.

---

## 2. Changes Implemented

- Created `core/time_utils.py` providing:
  - `utc_now()`, `utc_iso()`, `parse_utc()` (timezone-aware `datetime.UTC`).
  - `resolve_timezone()` supporting IANA `ZoneInfo` and fixed-offset fallbacks (`Asia/Kolkata` -> `+05:30 IST`) so Windows hosts never crash.
  - `format_display_time()` & `format_dual_timestamp()` emitting canonical UTC alongside `Asia/Kolkata` (`IST, UTC+05:30`).
  - `elapsed_seconds(start_monotonic)` using `time.monotonic()`.
- Replaced naive `utcnow()` / mislabeled `datetime.now()` calls across `reports/generator.py` and `core/forensics_engine.py`.
- Updated `web/api/reports.py`, `web/server.py::export_latest_report`, and `web/static/map.js` (`geoTimeZone`, dynamic geocoding).

---

## 3. Tests Executed & Results

- `tests/test_enterprise_improvements.py::test_time_utils_utc_and_asia_kolkata`: **PASS** (verified timezone-aware UTC ISO output, `00:00:00Z` -> `05:30:00 IST (UTC+05:30)`, dual timestamp output, and monotonic elapsed measurement).
- `tests/test_report_engine.py`: **16 passed**.
