# SNMK Frontend Audit Report

**Date:** 2026-11-29  
**Scope:** `web/static/index.html`, `web/static/app.js`, `web/static/map.js`, `web/static/styles.css`, `web/static/snmk-enhance.css`  
**Verification Status:** VERIFIED (Playwright Chromium browser tests + JS syntax check + XSS safety tests passed)

---

## 1. Findings & Root Causes Resolved

1. **Blank Leaflet Map (`#/map`):** `web/server.py` CSP omitted `https://*.basemaps.cartocdn.com` and `initMapView()` called `loadMapHeaderAndCards()` before `initMapLeaflet()`. Fixed CSP header, initialized Leaflet first with `invalidateSize()` + OpenStreetMap fallback on `tileerror`, and populated all Vantage Point / Active Origin card spans dynamically.
2. **Hardcoded Dummy Data & Fake Alerts in MAP:** Removed hardcoded `krishna`, `192.168.0.0/24`, `25.3 Mbps`, `18.5 Mbps`, `21 ms`, `5 Devices`, and static coordinates (`17.7331, 83.3162`) from `web/static/index.html`, and replaced fake `alert(...)` stubs on `Convert Address -> Lat/Lon` and `Request Device GPS` with live `/api/network/geolocation/forward`, `/reverse`, and `navigator.geolocation` handlers in `web/static/map.js`.
3. **API Keys & AI Models UX Bugs:** Wired `#topbarApiKeysBadge` updates on both `updateApiKeyKPIs()` and `DOMContentLoaded`; replaced `openAddAIModelModal()`'s `alert(...)` stub with a catalog-driven interactive modal (`POST /api/ai/models`); highlighted active `.settings-tab-btn.active` tabs.
4. **Topbar Overflow Clipping (`1280px`–`1520px`):** Added responsive constraints in `web/static/snmk-enhance.css` preventing `Tool Health` and `Operator` controls from clipping off-screen.
5. **DOM XSS Escaping:** Preserved `escapeHtml()` sanitization on MAP packet/device/AI sinks (`tests/test_ui_polish.py`).

---

## 2. Tests Executed

- `node --check web/static/app.js` and `node --check web/static/map.js`: clean (`0`).
- `tests/test_nmap_dashboard_browser.py`: **2 passed in Chromium** (renders 6/6 port rows, search/filter/pagination/export).
- `tests/test_ui_polish.py`: **9 passed**.
