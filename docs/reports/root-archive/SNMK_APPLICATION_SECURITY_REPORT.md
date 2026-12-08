# SNMK Application Security Report

**Date:** 2026-11-29  
**Scope:** OWASP Top 10 controls, SSRF, Path Traversal, Secret Protection, CSP, Auth & API Hardening  
**Verification Status:** VERIFIED (0 open GitHub CodeQL alerts on `0f6eb56`; `test_auth_hardening.py` 14 passed; `bandit` 0 medium/high findings on audited changes)

---

## 1. Security Controls Verified

| Area | Control / File | Verification |
|---|---|---|
| SSRF Protection | `core/scope_policy.py`, `web/ai_agent_api.py::_validate_agent_endpoint`, `agents/attack_surface_agent.py` | Blocks cloud metadata IMDS (`169.254.169.254`) even in lab mode; validates provider endpoints; DNS unresolvable target safely refused with HTTP `403` |
| Path Traversal | `core/nmap_scan_engine.py`, `core/digital_forensics.py`, `web/api/scans.py` | Strict `scan_id` regex validation + `os.path.normpath` prefix / `commonpath` verification |
| Secret Protection | `core/credentials.py`, `core/env_loader.py`, `.gitignore` | Fernet + PBKDF2HMAC per-secret salt; `.env` excluded in `.gitignore`; masked keys only returned in API |
| XSS / CSP Headers | `web/server.py`, `web/static/map.js`, `web/static/app.js` | CSP header active (`*.basemaps.cartocdn.com` added cleanly); DOM values escaped via `escH()`/`escapeHtml()`/`textContent` |
| Static Analysis | GitHub CodeQL + local `tools/bin/bandit.exe` | **0** open CodeQL alerts on `0f6eb56`; Bandit returned **0** medium/high findings on updated time/report/router modules |

---

## 2. Tests Executed

- `tests/test_auth_hardening.py`: **14 passed**.
- `tests/test_security_hardening.py`: **3 passed**.
- `tests/test_codeql_security_fixes.py` & `tests/test_lab_ssrf_propagation.py`: **13 passed** in baseline run.
