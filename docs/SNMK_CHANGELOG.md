# SNMK Changelog

## V4 MAP and UI honesty (2026-12-23)

- MAP primary navigation regrouped to Mobile Number (default), Email, My
  Location, Wi-Fi & ISP, Shared Location, Network Geolocation, File Forensics
  and More Tools. Telegram removed. See `docs/V4_MAP_FINAL_NAVIGATION.md`.
- `#/map` opens the V4 workspace; the original network workspace stays at
  `#/map_legacy`. Old `?mapTab=` deep links are mapped to the new panels.
- The large grey world outline was replaced with an explicit empty state, real
  tile-load detection and a "Map imagery unavailable" retry state.
- Marker plotting accepts `[lat, lng]` as well as Leaflet `LatLng` objects, so
  Wi-Fi/ISP, shared location and IP markers no longer throw.
- Static "Grade A", "100/100", "106/108", "17 agents online" and all-green
  deployment claims were removed. The risk rating now uses the global posture,
  and a zero-finding posture no longer claims a grade.
- `manifest.json` is no longer rewritten to `manifest.js?v=...on` by the asset
  versioning regex (11 broken references and 404s fixed).
- V4 MAP provider/network calls have bounded client timeouts and partial-result
  rendering.

All notable changes made during this engineering pass (2026-12-12).
Branches: `feat/honesty-and-inventory-pass`, `fix/pr16-flake8-lint`
(pushed to PR #16), `perf/measured-optimization`,
`feature/snmk-ui-api-plugin-upgrade`.

## UI / API honesty (feature/snmk-ui-api-plugin-upgrade)

- CVSS is never shown as `0.0` when missing and never invented from severity:
  one `formatCvssScore()` helper (`Not Scored` / real `0.0`), applied across the
  findings table, drawer, modal, SOC feeds and sample tables.
- Fabricated EPSS, CVSS vector and progress percentages removed.
- AI status banner now reads the fields the backend actually returns
  (`provider`, `mode`, `has_api_key`) and only claims a live model when the
  request path is genuinely LLM-assisted.
- Hardcoded provider (23) and agent (94) fallbacks removed from the UI.
- Posture score now shows its deduction breakdown.
- "Agents Ready" renamed to "Agents Registered" (the registry flag is not a
  readiness proof) with a provider note.
- New **About SNMK** page and `GET /api/about` (version, git commit/branch,
  Python, platform, database backend/path, server time).

## Performance

- **Startup ~84 % faster** (36.98 s → ~5.8 s): removed import-time external-binary
  health probes from plugin discovery; health is computed on demand.
- **`/api/posture` 73 % faster** (155.6 ms → 42.1 ms): scoring now reads a
  5-column SQL projection instead of hydrating every finding column.
- **Cold tool inventory 67 % faster** (~33 s → 10.9 s): version probes are
  pre-warmed in a bounded thread pool and memoized.
- **Report exports no longer block the event loop**: renderers run via
  `asyncio.to_thread`; unused persistent-store records are no longer loaded for
  formats that do not use them; the generator is constructed once.

## Correctness and honesty

- Tool health can no longer be `HEALTHY` from file presence alone; probes read
  stdout+stderr, strip ANSI, prefer a working executable, and downgrade to
  `UNVERIFIED` without evidence. The health check no longer invents a version.
- `execute_all_agents` replaces the hardcoded `execute_all_85_agents`
  (deprecated alias kept); agent counts come from the runtime registry in the
  scan summary and enterprise context API.
- `/api/posture` aggregates all persisted findings by default (an empty latest
  scan previously masked 98 CRITICAL findings as grade A); explicit `scope`
  field added; scan scoping preserved.
- One posture definition: `core/cyber_export.py` and `reports/generator.py`
  now delegate to `core.scoring.compute_posture`.
- Runtime version aligned to 2.4.0 (`core/version.py` was the stale outlier)
  with a drift-guard test.

## CI

- Fixed the flake8 failure on PR #16 (unused `import sys` in
  `benchmarks/native_port_scan_perf.py`).
- Made the lint gate fail identically on bash and pwsh (strict command last).
- Escaped backend data in three `innerHTML` sinks in `security_modules.js`.
- PR #16 CI verified fully green after the push (all 5 OS/Python jobs plus
  CodeQL, Docker, SonarQube, Snyk, Semgrep and ZAP).

## Tooling and documentation

- New `benchmarks/perf_baseline.py`: reproducible startup, API, report,
  memory and database-query measurements.
- New E2E tests: `tests/e2e_navigation_browser_test.py` (48/48 nav items in
  Chromium, 0 JS errors); `tests/test_honesty_regressions.py` (7 tests).
- New documents: this changelog plus the code analysis, performance baseline,
  optimization, database, UI, AI and report-accuracy reports, and the
  architecture/tool/integration/roadmap documents from the earlier pass.

## Not changed (documented instead)

- `/api/scans` still returns the full scan list.
- Two routers still share the `/api/forensics` prefix.
- The legacy `vulnerability_findings` table still coexists with `findings`.
- `web/server.py` remains monolithic.
