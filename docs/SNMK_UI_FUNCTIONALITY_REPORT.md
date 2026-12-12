# SNMK UI Functionality Report

**Date:** 2026-12-12 · **Served frontend:** `web/static/` (the `frontend/` tree is a legacy copy and is not served)

## 1. Verification performed

### Static dependency map
`core/api_dependency_map` scanned the shipped JS against the live FastAPI route
table: **287 frontend API calls, 0 broken** (`SNMK_API_DEPENDENCY_MAP.md`).

### Real-browser navigation (Playwright + Chromium)
`tests/e2e_navigation_browser_test.py` clicked **every visible sidebar item**:

- 48 navigation items checked.
- Each opened exactly one `.swa-view` container, matching `VIEW_CONTAINER_MAP`.
- **0 failed navigations, 0 uncaught JavaScript exceptions.**
- Returning to the dashboard worked.

### Real-browser MAP workspace
`tests/e2e_map_browser_test.py` exercised the MAP view end to end: all 16
checks passed (12 info cards, packet analyzer with hex view, traffic flows,
network origin, geolocation, device discovery, topology, DNS, Wi-Fi,
performance, AI investigation, report export, back to dashboard), 13
screenshots captured. One benign asyncio proactor `ConnectionResetError`
appears in the log during server shutdown after the checks finish.

### JS syntax
`node --check` passes for `app.js`, `map.js`, `digital_forensics.js`,
`api-client.js`, and `security_modules.js`.

## 2. Changes affecting the UI in this pass

- The SOC posture tile now consumes `/api/posture` aggregated over all
  persisted findings, so it can no longer show "Grade A" while critical
  findings exist. The response shape is backward compatible (extra `scope`
  field only).
- No visual redesign was performed.

## 3. Design system (existing, verified by inspection)

Dark/light tokens in `styles.css` (navy surfaces, semantic critical/success/
warning colours), additive polish in `snmk-enhance.css`, responsive table rules,
and consistent sidebar/topbar structure in `index.html`.

## 4. Not verified

| Area | Status | Reason |
|---|---|---|
| Every button / form / dropdown action | NOT TESTED | Only navigation and the MAP workflows are browser-automated; the static map proves the calls exist, not that each control behaves |
| Light/dark preference persistence | NOT TESTED | Requires a browser run with reload assertions |
| Mobile / tablet layouts | NOT TESTED | No device viewport runs |
| Accessibility contrast | NOT TESTED | No automated axe/contrast audit in the repo |
| Legacy `frontend/` tree | NOT SERVED | Kept for history; not part of the running app |

## Classification

| Feature | Status |
|---|---|
| Navigation integrity | PASS (48/48) |
| MAP workspace | PASS (16/16) |
| Frontend→backend call validity | PASS (0 broken) |
| JS syntax | PASS |
| Full control-level behaviour | PARTIALLY VERIFIED |
| Accessibility / responsive design | NOT TESTED |
