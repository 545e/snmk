# SNMK Enterprise Engineering Audit Report

**Date:** 2026-11-28  
**Scope:** Repository `C:\Users\krish\snmk` (remote `https://github.com/545e/snmk.git`)  
**Method:** Static inspection + fixture-driven execution + targeted/full pytest. No live scanning of unauthorized targets.

## 1. Repository facts (inspected, not assumed)

- FastAPI backend (`web/server.py`, `web/api/*`, `web/v1/router.py`), vanilla HTML/CSS/JS frontend (`web/static/`), no Vite/Webpack build step for the shipped UI.
- Core engines under `core/`, agents under `agents/`, plugins/tools under `plugins/`, `tools/`, native C++ scanner under `native/`.
- Persistence: SQLite (`swa_data.db`, `data/snmk_database.sqlite3`), optional MySQL outbox, Alembic migrations in `migrations/`.
- 7 GitHub Actions workflows in `.github/workflows/`; Docker/compose, AWS/Azure/GCP/self-hosted deployment manifests present.
- 100+ pytest modules; extensive existing documentation in `docs/` and `reports/`.

## 2. Architecture findings

| Area | Finding | Severity | Action |
|---|---|---|---|
| Port scan pipeline | Nmap executor disconnected from dashboard data path | Critical | Fixed — see network scanner report |
| API | Duplicate route definitions between `web/server.py` and `web/api/router`; new port routes unique, `/report` renamed `/port-report` to avoid shadowing | Medium | Documented; de-duplication deferred (behaviour preserved) |
| API | OpenAPI emits duplicate operation-id warnings (pre-existing) | Low | Logged, not suppressed |
| Persistence | Ports were stored only as JSON inside `scans.recon_json`; no port-specific evidence record | High | Added `nmap_ports` result type with full metadata |
| Frontend | Port rendering truncated and stringified dictionaries; no filtering/export | High | Replaced with full inventory + controls |
| Error handling | Nmap timeouts/cancel/exit codes not surfaced; XML errors silently empty | Medium | Engine returns explicit statuses |
| Configuration | Env-driven scanner options added (`SNMK_NMAP_*`), `.env` unchanged | Info | Documented |

## 3. Changes implemented

- Added `core/nmap_scan_engine.py` (structured scan + XML parsing + evidence + cancellation).
- Updated `core/scanner_integrations.py::run_nmap_safe` to delegate to engine.
- Updated `agents/orchestrator.py` with authoritative, authorized Nmap discovery phase.
- Added `GET /api/scans/{id}/ports`, `/services`, `/port-report`, `POST /api/scans/{id}/nmap-scan`; wired Nmap cancellation into `POST /api/scans/{id}/cancel`.
- Updated `web/static/app.js` and `web/static/snmk-enhance.css` with the dynamic port inventory.
- Added `tests/test_nmap_pipeline.py` (26 tests).
- Added the 11 required engineering reports.

## 4. Validation

- New regression suite: **26 passed** (`tests/test_nmap_pipeline.py`).
- Related existing suites: **42 passed** (scanner integrations, API/dashboard, scope policy, persistent store, native scanner).
- Python syntax: `py_compile` clean on all modified Python files. JavaScript syntax: `node --check web/static/app.js` clean.
- Full suite: **632 passed in 533.64 s** (1 pre-existing deprecation warning); see `SNMK_QA_TEST_REPORT.md`.

## 5. Deferred / not verified

- Live Nmap scan against the authorized VM (Nmap not installed, target unreachable).
- SonarQube server analysis (config exists; no live server confirmed in this session).
- Playwright browser interaction tests (not run in this environment).
- De-duplication of legacy routes (avoided to preserve existing functionality).

## 6. Safety and change management

- Git status inspected before edits; checkpoint bundle and working-tree diff stored in `C:\Users\krish\AppData\Local\Temp\opencode\snmk-checkpoint-20261128`.
- No `.env` file overwritten, no secrets printed, no production data deleted, no force-push, no authentication disabled.
- Concurrent commits by another process were observed; all changes were re-verified after each restart.
