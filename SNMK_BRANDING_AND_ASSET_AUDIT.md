# SNMK Branding and Visual Asset Audit

**Date:** 2026-11-29  
**Scope:** `web/static/index.html`, `web/static/favicon.svg`, `web/static/manifest.json`, `web/server.py`, `reports/generator.py`  
**Verification Status:** VERIFIED (Original SNMK Shield SVG preserved unmodified; all icon/manifest HTTP `404`s eliminated)

---

## 1. Original Logo Preservation & Findings

- **Original Logo:** Inspected inline SVG in `web/static/index.html:68-73` — dark slate shield (`#17223B`) outlined in azure (`#3478F6`) with glowing cyan/white sensor core (`#00D2FF` / `#FFFFFF`). Zero vector coordinates or colors were modified.
- **Defects Discovered:**
  1. `web/static/manifest.json` referenced `/static/favicon.ico` which returned HTTP `404` because `web/server.py` mounted `STATIC_DIR` only on `/` (not `/static`) and no favicon file existed on disk.
  2. `GET /favicon.ico` in `web/server.py` previously served a legacy generic purple lightning bolt (`#6366f1`, `"SWA electric bolt"`).
  3. `<head>` in `web/static/index.html` lacked `<link rel="icon">` declarations.
  4. `web/static/manifest.json` contained UTF-8 mojibake (`"SNMK â€” Autonomous"`).
  5. `reports/generator.py` HTML reports omitted the SNMK shield emblem and displayed `"SWA AI"`.

---

## 2. Changes Implemented

- Extracted the **exact original SNMK Shield SVG vectors** into `web/static/favicon.svg`.
- Updated `web/server.py` to serve `web/static/favicon.svg` on `/favicon.ico` and `/static/favicon.ico` and mounted `/static` alongside `/`.
- Added `<link rel="icon" type="image/svg+xml" href="/static/favicon.svg">` and `<link rel="alternate icon" href="/favicon.ico">` to `web/static/index.html`.
- Fixed UTF-8 dash in `web/static/manifest.json` (`"SNMK — Autonomous Cybersecurity Platform"`).
- Embedded `_SNMK_SHIELD_SVG` (exact original SVG) into `reports/generator.py` HTML reports.

---

## 3. Tests Executed

- `GET /favicon.ico`, `GET /static/favicon.ico`, `GET /static/favicon.svg`, `GET /static/manifest.json`: all returned **`200`** with `#3478F6` shield vector verified in `tests/test_enterprise_improvements.py`.
- `tests/test_ui_polish.py`: **9 passed**.
