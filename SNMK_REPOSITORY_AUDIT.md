# SNMK Repository Audit

**Date:** 2026-11-29  
**Repository:** `C:\Users\krish\snmk` (`https://github.com/545e/snmk.git`)  
**Branch / HEAD:** `main` at `f8ac806` (with uncommitted local improvements in `.github/workflows/`, `web/ai_agent_api.py`, `web/static/index.html`, `web/static/snmk-enhance.css`, `tests/test_ai_agent_api.py`, `package-lock.json`)  
**Method:** Direct source-code inspection, runtime FastAPI/SQLite probing, tool inventory checks, and full baseline test execution.

---

## 1. Architecture & Technologies

- **Backend:** Python 3.12.10, FastAPI (`>=0.110.0,<0.142.0`), Uvicorn, Pydantic v2, httpx, WebSockets, Jinja2, ReportLab, python-docx, Scapy, Prometheus client.
- **Entrypoints:** `run.py`, `swa_cli.py`, `web/server.py` (9,500 lines, 433 OpenAPI paths), modular routers in `web/api/` (`scans.py`, `agents.py`, `findings.py`, `subdomains.py`, `reports.py`, `system.py`, `router.py`), `web/v1/router.py`, `web/ai_agent_api.py`, `web/enterprise_api.py`, `web/kill_chain_router.py`, `web/network_router.py`, `web/forensics_router.py`.
- **Frontend:** Vanilla HTML/CSS/JS (`web/static/index.html`, `web/static/app.js` >13,600 lines, `web/static/snmk-enhance.css`). No Vite/Webpack build step; Playwright Chromium is available for browser testing.
- **Database:** SQLite (`swa_data.db`, `PRAGMA journal_mode = WAL`, 66 tables, 164 indexes, `441` scans, `721` findings, `integrity: ok`) managed by `core/database.py` (10,447 lines), with Alembic migrations in `migrations/` and optional MySQL outbox support.
- **AI & Multi-Agent System:**
  - `core/agent_registry.py`: **94** registered agents across **6 tiers** (`core_engines: 32`, `network_intelligence: 9`, `offensive_recon: 9`, `owasp_plugins: 10`, `specialist_workforce: 17`, `tool_adapters: 17`).
  - `core/crew_coordinator.py` & `core/crewai_adapter.py`: Dual-mode CrewAI coordinator (`crewai` when `crewai` package + `SWA_CREWAI_ENABLED` + key are present; `direct` deterministic handler fallback otherwise; `synthetic_planning` mode explicitly labeled without fabricating tool output).
  - `core/langchain_adapter.py` & `core/ai_models.py`: `SNMKChatModel` wrapping `SWALLMClient` (OpenAI, Anthropic, Gemini, OpenRouter, Ollama, Heuristic) with prompt-injection pattern filtering (`PROMPT_INJECTION_PATTERNS`), structured output schema, and explicit no-analysis fallback on missing credentials.
- **Scanners & Native:** `core/nmap_scan_engine.py`, `core/scanner_integrations.py`, `native/` (C++ fast scanner), `tools/bin/` (`bandit.exe`, `gitleaks.exe`, `nuclei.exe`, `semgrep.exe`, `snmk_fast_scan.exe`, `sqlmap.exe`, `trivy.exe`).
- **DevOps & CI/CD:** `Dockerfile` (non-root `swa` user, `HEALTHCHECK`), `docker-compose*.yml`, `sonar-project.properties`, 7 workflows in `.github/workflows/`.

---

## 2. Working vs. Broken / Technical Debt Findings

### Working (Verified)
- FastAPI app boots cleanly (`GET /health` -> `200 HEALTHY`, `GET /` -> `200`, `433` OpenAPI paths).
- SQLite WAL mode, integrity check (`ok`), and 66 tables / 164 indexes are healthy.
- 5-stage Nmap port detection pipeline (`core/nmap_scan_engine.py` -> XML parser -> `web/api/scans.py` -> `scan_results` DB -> `atNormalizePortRows` / `atMountPortInventory` in `web/static/app.js`) is implemented and verified with 26 unit/integration tests and 2 headless Chromium Playwright tests.
- All 94 agents in `core/agent_registry.py` execute and complete in `tests/test_all_85_agents.py`.
- All 640 non-excluded pytest tests pass in baseline (`640 passed in 605.64s`).
- `flake8` fatal checks (`E9,F63,F7,F82`) pass with `0` errors; `node --check web/static/app.js` passes cleanly.

### Broken / Architectural & Technical Debt
1. **17 Duplicate OpenAPI Operation ID Warnings:** `app.openapi()` emits 17 `UserWarning: Duplicate Operation ID` messages across `web/server.py`, `web/api/scans.py`, `web/api/subdomains.py`, `web/api/agents.py`, `web/api/findings.py`, and `web/api/reports.py`, plus 1 duplicate `(GET, /metrics)` route (`prometheus_metrics_endpoint` vs `prometheus_metrics` in `web/server.py`).
2. **Monolithic Core Files:** `core/database.py` (10,447 lines), `web/server.py` (9,500 lines), and `web/static/app.js` (>13,600 lines) create maintainability and test-isolation friction.
3. **Missing Live Host Binaries:** `nmap`, `trivy`, `gitleaks`, `pip-audit`, and `docker` are not on system `PATH` on this Windows host (`trivy.exe` and `gitleaks.exe` exist in `tools/bin/`, while `nmap` and `docker` are absent), blocking live VM scanning (`192.168.56.10`) and local Docker container verification.
4. **Test Suite Runtime:** Full pytest takes `605.64s` (~10 minutes), largely driven by tool integration / multi-agent timeout tests.
5. **Uncommitted Local Changes:** Working tree contains unpushed branding/SSRF/fleet-status improvements in `web/ai_agent_api.py`, `web/static/index.html`, `web/static/snmk-enhance.css`, `.github/workflows/`, `tests/test_ai_agent_api.py`, and `package-lock.json`.

---

## 3. Recommendations

1. Resolve the duplicate `(GET, /metrics)` route and the 17 duplicate OpenAPI operation IDs cleanly without breaking `/api/*` or `/api/v1/*` compatibility.
2. Add targeted regression tests for OpenAPI uniqueness and route health.
3. Keep `.env` untouched, preserve all user uncommitted changes, and keep `SNMK_*` documentation synchronized with actual runtime counts (`94` agents across `6` tiers).
4. For live `192.168.56.10` verification, install `nmap` on the host (or run inside a container with `nmap` installed and network access to the authorized lab VM).

---

## 4. Addendum — enterprise repair cycle (2026-11-29, HEAD `59048df` + local fixes)

Four independent read-only investigations (Nmap pipeline, backend/database/AppSec, frontend/agents/LLM, DevOps/CI/docs) were reconciled against source and executed tests. Changes made in this cycle:

| Area | Change | Evidence |
|---|---|---|
| Nmap pipeline | `/ports` now falls back to socket-derived ports when a stored Nmap run has no execution evidence; service detection uses protocol-qualified `-p U:` + `-sU`; frontend dedup keeps the strongest state; stale `--open` command examples removed. | `web/api/scans.py`, `core/nmap_scan_engine.py`, `web/static/app.js`, `core/scanner_integrations.py`; `tests/test_nmap_pipeline.py` (29 tests) |
| Auth/CORS | Placeholder API keys can no longer authenticate as admin; CORS wraps auth/rate-limit responses and OPTIONS preflights; limiter still precedes auth. | `core/app_security.py`, `web/server.py`; `tests/test_auth_hardening.py`, `tests/test_post_audit_hardening.py` |
| XSS | All API-derived `innerHTML` sinks in `map.js` escaped; evidence payload moved out of inline JS source. | `web/static/map.js`, `web/static/app.js`; `tests/test_ui_polish.py` |
| AI honesty | `SecurityAnalysisChain` now uses the real `SWALLMClient.reason()` path and no longer hardcodes HIGH/CWE/CVSS/CONFIRMED; LLM output is labelled unverified. | `core/langchain_adapter.py`; `tests/test_langchain_adapter.py` |
| DevOps | Workflow inputs passed via `env:` instead of shell interpolation (command-injection fix); Docker Compose auth deadlock removed for loopback default. | `.github/workflows/autonomous-audit.yml`, `docker-compose.yml` |
| Counts/docs | Stale 85-agent/5-tier strings corrected to the authoritative 94/6 registry. | `core/agent_registry.py`, `agents/orchestrator.py`, `web/server.py`, `web/v1/router.py`, `web/enterprise_api.py`, `core/intelligence_models.py`, `core/post_deployment_checklist.py` |

Final verification: **654 passed, 1 warning** (`pytest -q`, 9m 13s); `node --check` passes for `app.js` and `map.js`.

### Remaining critical issues — NOT fixed, so production readiness is NOT claimed

1. Live Nmap verification remains impossible on this host (`nmap` absent); all five stages are reconciled only with fixtures.
2. RBAC is defined but unused; `/v1` reports `rbac_active: true` incorrectly. Query-string credentials, no logout revocation, and client-controlled audit actors remain open.
3. 17 duplicate OpenAPI operation IDs and 24 shadowed duplicate routes remain.
4. Agent permission boundaries are declarative only; dispatch can report COMPLETED after a refusal, some agents are 0-ms no-ops, and automation cancel/approval/scheduling are not wired.
5. Default auth-off means every request is local admin; enable only with a rollout plan.
6. Several generated audit reports (especially in `reports/audit/` and `docs/reports/`) are stale and overstate security posture; they should be marked historical or rewritten.
