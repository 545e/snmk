# SNMK Production Readiness Report

**Date:** 2026-11-29  
**Repository:** `C:\Users\krish\snmk` (`https://github.com/545e/snmk.git`, branch `main`)  
**Overall Assessment:** **CONDITIONAL READY (Dev/Lab Verified — Host Binary & External Target Prerequisites Noted)**

---

## 1. Verification Evidence Summary

| Domain | Verification Result | Key Proof / Command |
|---|---|---|
| Core Test Baseline | **PASS** | `pytest -q --ignore=tests/e2e_map_browser_test.py` -> **640 passed in 605.64s** at `f8ac806` |
| Targeted Regression (Latest Edits) | **PASS** | `pytest tests/test_crewai_adapter.py tests/test_dsa_pass3.py tests/test_env_security_and_loader.py tests/test_ai_automation_and_operations.py tests/test_observability.py tests/test_enterprise_exceptions.py tests/test_auth_hardening.py tests/test_nmap_dashboard_browser.py tests/test_enterprise_improvements.py` -> **67 passed in 63.41s** |
| Database Persistence & Recovery | **PASS** | Real SQLite (`swa_data.db`, WAL mode, 66 tables, 164 indexes) + `schema_migrations`, `validate_backup`, `restore_database` tested |
| Time Management | **PASS** | `core/time_utils.py` (`UTC` storage + cross-platform `Asia/Kolkata` display verified cleanly on Windows without `tzdata`) |
| Nmap 5-Stage Pipeline | **PASS (Fixture)** | `tests/test_nmap_pipeline.py` (29 tests passed); real Chromium `tests/test_nmap_dashboard_browser.py` (2 passed) |
| API & OpenAPI Hygiene | **PASS** | `app.openapi()` -> **0 Duplicate Operation ID warnings**; **0 duplicate routes** |
| File Formats & Branding | **PASS** | All 7 export formats (`json`, `csv`, `xml`, `html`, `pdf`, `markdown`, `sarif`) return HTTP `200`; original SNMK Shield SVG served at `/favicon.ico`, `/static/favicon.ico`, `/static/favicon.svg` |
| Plugin Architecture (Phase AA) | **PASS** | `37` registered plugins (`10` OWASP + `27` manifest packages across categories A–G), DB schema `v2` (`8` plugin tables), `python -I` subprocess sandbox, encrypted config masking, `#viewPlugins` Playwright Chromium UI verified (`tests/test_plugin_system.py`, `bandit rc=0`) |
| CI/CD & CodeQL | **PASS** | Commit `0f6eb56`: all 5 workflows **`success`**, **0 open CodeQL alerts**; `.github/workflows/ci.yml` executes `tests/test_plugin_system.py` |

---

## 2. Production Risks & Prerequisites Before Live Rollout

1. **Host Scanner & Container Binaries:** `nmap` and `docker` are not installed on this Windows host; live Nmap scanning against `192.168.56.10` must be executed on a host or container with `nmap` installed and authorized lab reachability.
2. **Authentication Toggle:** Default local deployment sets `SWA_AUTH_ENABLED=false`; production deployments exposed beyond loopback must enable `SWA_AUTH_ENABLED=true`, rotate default `.env.example` tokens, and configure TLS termination.
3. **Database Scale & Pagination:** Single-node SQLite WAL handles local SOC workloads cleanly; unpaginated `GET /api/scans` returns `~730 KB` at `441+` scans and should use bounded pagination limits under multi-user growth (or switch to PostgreSQL/MySQL via `MYSQL_*`).
4. **External DNS / API Keys:** Subdomain probing of external targets (`test_03_subdomain_tool_api_schema`) cleanly refuses unresolvable targets (`403 DNS_RESOLUTION_FAILURE`) when offline; LLM inference requires configured provider API keys or local Ollama.
