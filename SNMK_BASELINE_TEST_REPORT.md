# SNMK Baseline Test Report

**Date:** 2026-11-29  
**Repository:** `C:\Users\krish\snmk`  
**Branch / Commit:** `main` (`f8ac806` + uncommitted local changes)  
**Environment:** Windows (`win32`), Python `3.12.10`, `pytest 9.2.0`, `anyio 4.15.1`, `cov 7.1.0`

---

## 1. Baseline Checks Executed (Before Any Code Modifications)

| Check | Command | Result | Notes |
|---|---|---|---|
| Python version | `python --version` | `Python 3.12.10` | PASS |
| Git branch & status | `git branch --show-current`, `git status` | `main`, `f8ac806` | 4 modified + 2 untracked files (preserved) |
| JS syntax | `node --check web/static/app.js` | Exit `0` | PASS |
| Python fatal lint | `flake8 . --count --select=E9,F63,F7,F82 --show-source --statistics --exclude=venv,.git,SWA` | `0` | PASS |
| SQLite health | `PRAGMA journal_mode` + table/index count | `wal`, 66 tables, 164 indexes | PASS |
| FastAPI startup | `TestClient(app)` -> `GET /health`, `GET /`, `app.openapi()` | `/health` 200 (`HEALTHY`), `/` 200 (`630220` B), `433` paths | 17 `Duplicate Operation ID` warnings |
| Agent registry | `agent_registry.get_summary()` | `94` agents across `6` tiers (`OPERATIONAL`) | PASS |
| Full pytest suite | `pytest -q --ignore=tests/e2e_map_browser_test.py` | **640 passed, 1 warning in 605.64s** | 1 `StarletteDeprecationWarning` (`httpx2`) |

---

## 2. Installed Security & Build Tools Baseline

| Tool | Status on Host | Location |
|---|---|---|
| `nmap` | NOT FOUND | Missing from PATH and `tools/bin/` |
| `nuclei` | Bundled | `tools/bin/nuclei.exe` |
| `bandit` | PATH + Bundled | `Scripts/bandit.exe`, `tools/bin/bandit.exe` |
| `semgrep` | PATH + Bundled | `Scripts/semgrep.exe`, `tools/bin/semgrep.exe` |
| `gitleaks` | Bundled | `tools/bin/gitleaks.exe` |
| `trivy` | Bundled | `tools/bin/trivy.exe` |
| `sqlmap` | Bundled | `tools/bin/sqlmap.exe` |
| `httpx` | PATH | `Scripts/httpx.exe` |
| `playwright` | PATH | `Scripts/playwright.exe` (Chromium tests passed) |
| `flake8` | PATH | `Scripts/flake8.exe` |
| `node` / `npm` | PATH | `C:\Program Files\nodejs\` |
| `docker` | NOT FOUND | Unavailable on host |
| `subfinder` | NOT FOUND | Unavailable on host |
| `pip-audit` | NOT FOUND | Unavailable on host |

---

## 3. Baseline Failures & Warnings Recorded

- **Test failures:** `0` (all 640 collected tests passed, including `tests/test_nmap_pipeline.py` [26], `tests/test_nmap_dashboard_browser.py` [2], and `tests/test_all_85_agents.py` [2]).
- **OpenAPI warnings:** `17` `UserWarning: Duplicate Operation ID` warnings in `app.openapi()`, and `1` duplicate route `('GET', '/metrics')` in `web/server.py`.
- **External environment limitations:** `nmap`, `docker`, `subfinder`, and `pip-audit` are not installed on the host PATH, so live Nmap scanning against `192.168.56.10` and local Docker container builds cannot run without installing them.
