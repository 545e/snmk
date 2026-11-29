# SNMK Baseline Test Report

**Date:** 2026-11-29
**Repository:** `C:\Users\krish\snmk` (`https://github.com/545e/snmk.git`)
**Branch / HEAD:** `main` at `d40fa31`
**Scope:** Discovery and baseline verification before any new source modifications in this audit cycle.

---

## 1. Environment and repository state

| Check | Command | Result |
|---|---|---|
| Branch | `git branch --show-current` | `main` |
| HEAD | `git log -1 --oneline` | `d40fa31 feat(ui,api): polish SOC views, harden AI-agent API, finish SWA to SNMK branding` |
| Working tree | `git status -sb` | Clean except generated/untracked `SNMK_BASELINE_TEST_REPORT.md`, `SNMK_REPOSITORY_AUDIT.md`, and stray empty `package-lock.json` |
| Python | `python --version` | `Python 3.12.10` |
| Dependency consistency | `python -m pip check` | `No broken requirements found.` |
| pytest | `venv\Scripts\python.exe -m pytest --version` | `pytest 9.2.0` |
| Node | `node --version` | `v26.13.0` |
| JS syntax | `node --check web/static/app.js` | Exit `0` (pass) |

## 2. Application startup and API smoke test

`TestClient(app)` against `web.server.app` initialized successfully (261 route objects). A fresh smoke request set returned:

| Endpoint | Status |
|---|---|
| `/` | 200 |
| `/docs` | 200 |
| `/openapi.json` | 200 |
| `/api/agents/summary` | 200 |
| `/api/findings/metrics` | 200 |
| `/api/ai-agents/fleet-status` | 200 |
| `/api/assets?limit=5` | 200 |

OpenAPI generation emits **17 `Duplicate Operation ID` warnings** across `web/server.py`, `web/api/scans.py`, `web/api/subdomains.py`, `web/api/agents.py`, `web/api/findings.py`, and `web/api/reports.py`. This is a real schema/routing defect and is recorded for repair.

## 3. Database baseline

- `swa_data.db` exists, 58,507,264 bytes.
- Read-only connection: **66 tables** in `sqlite_master`.
- Prior baseline recorded `journal_mode = WAL`, 164 indexes, `integrity_check = ok`, 441 scans and 721 findings. No data was modified.

## 4. Security tool availability

| Tool | Status |
|---|---|
| `nmap` | **NOT INSTALLED** — absent from PATH, `tools/bin/`, and standard Program Files locations |
| `nuclei`, `bandit`, `semgrep`, `gitleaks`, `trivy`, `sqlmap`, `snmk_fast_scan` | Present in `tools/bin/` |
| `docker`, `subfinder`, `pip-audit` | Not found on host |

Consequence: live Nmap verification against the authorized lab host `192.168.56.10` cannot be executed on this host. Pipeline verification must use the repository's XML fixtures and mocked process execution until Nmap is installed (with user approval).

## 5. Test suite baseline

- Fresh baseline run at `d40fa31` before this cycle's fixes: **647 collected; 3 transient failures** (`test_nmap_dashboard_browser.py` ×2, `test_nmap_pipeline.py` ×1) caused by an in-progress JavaScript edit during the run; all three were resolved before final verification.
- Final full-suite verification after all fixes in this cycle: **654 passed, 1 warning in 553.16s (9m 13s)**.
- Warning is `StarletteDeprecationWarning` about `httpx`/`httpx2` in `starlette.testclient`, not a test failure.

## 6. Known limitations recorded before changes

1. No live `nmap` binary, so scanner execution cannot be independently reproduced on this host.
2. No Docker daemon, so container verification is deferred.
3. No SonarQube credentials/services were exercised in this baseline.
4. Duplicate OpenAPI operation IDs remain unresolved at baseline.
5. Generated audit reports in the repository root were produced by the test suite and were stale relative to `d40fa31`; this report supersedes their baseline section.

## 7. Change policy for this audit

- No source files modified during discovery/baseline.
- `.env`, databases and production data untouched.
- No external/intrusive scans executed.
- Every subsequent fix must have a regression test and be verified with the full suite.
