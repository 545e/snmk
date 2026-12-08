# SNMK Security & Reporting Modules

Reference for the modules implemented or hardened in the reporting/VAPT program.
Every entry lists the code, its API, configuration and the tests that verify it.

> Honest statuses are used throughout: a module that needs an unavailable
> dependency reports `BLOCKED` / `NOT CONFIGURED` rather than pretending to work.

## Metadata Intelligence

| | |
|---|---|
| Code | `core/metadata_engine.py`, `web/metadata_api.py` |
| UI | MAP → **Metadata** (`web/static/map.js`, sections: Viewer, GPS, Removal, Forensic, Evidence) |
| Engine | ExifTool 13.66 (primary), Pillow fallback |
| API | `/api/metadata/health`, `/upload`, `/import-url`, `/analyze/{id}`, `/{id}`, `/{id}/gps`, `/{id}/image`, `/{id}/remove`, `/{id}/verify-removal`, `/{id}/compare`, `/{id}/download`, `/{id}/export/{json,csv,html}`, `/{id}/save`, `DELETE /{id}` |
| Config | `METADATA_MAX_FILE_SIZE_MB` (50), `METADATA_TEMP_TTL_MINUTES` (15), `METADATA_PRIVACY_MODE` (local) |
| Tests | `tests/test_metadata_intelligence.py` |

- Content-based validation (magic bytes via Pillow), bounded chunked reads, random server names, isolated per-analysis directories that expire.
- Removing metadata never touches the original, and the result is re-extracted to verify it.
- Image GPS is kept in the analysis/GPS map layer only; it is never written to network-origin or device tables.

## Forensic Cases (Autopsy-compatible)

| | |
|---|---|
| Code | `core/forensic_cases.py`, `web/forensic_api.py` |
| API | `/api/forensics/health`, `/cases` (POST/GET), `/cases/{id}`, `/cases/{id}/import`, `/cases/{id}/recovered-files`, `/cases/{id}/audit`, `/cases/{id}/report`, `/recovered-files/{id}`, `/recovered-files/{id}/analyze` |
| Tests | `tests/test_forensic_cases.py` |

- Autopsy performs ingest; SNMK imports its results (manifest + files), **recomputes** SHA-256 (a supplied hash is only compared), validates images and analyzes them with ExifTool.
- Autopsy is **not installed** on this host: `detect_autopsy()` reports `AUTOPSY_NOT_INSTALLED` and the manual import workflow remains available.

## HTTP Transactions

| | |
|---|---|
| Code | `core/http_transactions.py`, `web/http_transactions_api.py` |
| API | `GET /api/http-transactions`, `GET /api/http-transactions/{id}` |
| Tests | `tests/test_http_transactions.py`, `tests/test_http_status_matrix.py` |

- Stores actual status codes; a request without a response is `NULL` plus a classified error (`CONNECTION_REFUSED`, `DNS_RESOLUTION_FAILURE`, …) - never `0` or an assumed `200`.
- Multiple observations per endpoint are preserved (e.g. `302` then `200`).
- Included in HTML/PDF/DOCX reports (`ReportGenerator._http_analysis_html`).

## Risk Heatmap

| | |
|---|---|
| Code | `core/risk_heatmap.py`, `web/risk_api.py` |
| API | `GET /api/reports/risk-heatmap`, `GET /api/reports/risk-summary` |
| Tests | `tests/test_risk_heatmap.py` |

- Likelihood × impact with documented rules; CVSS severity and business risk are separate.
- Findings without usable impact data are `Unclassified` and are not placed in a cell.

## Evidence Store

| | |
|---|---|
| Code | `core/evidence_store.py`, `web/evidence_api.py` |
| API | `GET /api/evidence`, `GET /api/evidence/{id}`, `GET /api/findings/{id}/evidence` |
| Tests | `tests/test_evidence_store.py` |

- Evidence is redacted before storage and carries the SHA-256 of the stored content (integrity, not truthfulness).
- Cookie/`Set-Cookie` values of any length are redacted.

## Assessment Comparison

| | |
|---|---|
| Code | `core/assessment_comparison.py`, `web/comparison_api.py` |
| API | `POST /api/assessments/compare`, `GET /api/assessments/{id}/comparisons` |
| Tests | `tests/test_assessment_comparison.py` |

- Identity = normalized vulnerability type + endpoint + CWE.
- An incomplete newer assessment reports disappeared findings as **UNCONFIRMED**, never resolved.

## WAF Security

| | |
|---|---|
| Code | `core/waf_security.py`, `web/waf_api.py` |
| API | `GET /api/waf/overview`, `POST /api/waf/modsecurity/analyze`, `POST /api/waf/change/validate` |
| Tests | `tests/test_waf_security.py` |

- Provider status is truthful (`NOT CONFIGURED` without credentials); static ModSecurity/CRS review; changes require approval, backup, diff and rollback plan.

## Infrastructure Security

| | |
|---|---|
| Code | `core/infrastructure_security.py`, `web/infrastructure_api.py` |
| API | `GET /api/infrastructure/inventory`, `/security`, `POST /api/infrastructure/snapshot` |
| Tests | `tests/test_infrastructure_security.py` |

- Host inventory (interfaces, listeners, firewall), risky-port findings, capacity checks and drift against the previous snapshot.

## Integration Health Center

| | |
|---|---|
| Code | `core/health_center.py`, `web/server.py` |
| API | `GET /api/integrations/health-center` |
| Tests | `tests/test_health_center.py` |

- Five conditions per component (`configured → reachable → authenticated → executable → valid_output`); unknown conditions are `NOT TESTED`.

## API Failure Replay

| | |
|---|---|
| Code | `core/failure_replay.py`, `web/api_monitoring.py` |
| API | `GET /api/api-monitoring/failures`, `GET /{id}`, `POST /{id}/replay` |
| Tests | `tests/test_failure_replay.py` |

- Sanitized capture, bounded persistence; replay is loopback-only and refuses state-changing methods by default.

## API Security Analyzer

| | |
|---|---|
| Code | `core/api_security_analyzer.py`, `web/api_security_api.py` |
| API | `GET /api/api-security/owasp-top10`, `POST /api/api-security/openapi/analyze` |
| Tests | `tests/test_api_security_analyzer.py` |

- Static OWASP API Top 10 review of OpenAPI documents plus crawler inventory correlation.

## AI Auto-Fix

| | |
|---|---|
| Code | `core/auto_fix_engine.py`, `web/autofix_api.py` |
| API | `POST/GET /api/auto-fix/proposals`, `GET /{id}`, `POST /{id}/approve`, `POST /{id}/rollback` |
| Tests | `tests/test_auto_fix_engine.py` |

- Isolated git branch, static check, test gate, automatic rollback on failure, human approval; nothing is merged or pushed.

## Web Crawler

| | |
|---|---|
| Code | `core/web_crawler.py`, `web/crawler_api.py` |
| API | `POST /api/crawler/start`, `GET /api/crawler/results/{id}`, `POST /api/crawler/{id}/cancel` |
| Tests | `tests/test_web_crawler.py` |

- Scope-checked, GET-only, robots-aware, bounded and cancellable; feeds HTTP transactions.

## Authentication: MFA, sessions and cookies

| | |
|---|---|
| Code | `core/mfa.py`, `core/app_security.py` |
| API | `/api/auth/login` (TOTP / recovery code), `/api/auth/mfa/status`, `/api/auth/mfa/setup`, `/api/v1/auth/logout` |
| Tests | `tests/test_mfa.py`, `tests/test_cookie_auth.py`, `tests/test_auth_hardening.py` |

- TOTP (RFC 6238) with one-time recovery codes; hashed operator passwords (`SNMK_OPERATOR_PASSWORD_HASH`); PBKDF2-hashed session tokens persisted to disk; httpOnly `SameSite=Strict` cookie with CSRF header requirement for state changes.
- Canonical `SNMK_*` environment names take precedence over legacy `SWA_*` names.

## Reporting Engine

| | |
|---|---|
| Code | `reports/generator.py` |
| Formats | HTML, PDF, DOCX, JSON, CSV, SARIF, XML, Markdown |
| Modes | `executive`, `technical`, `combined` |
| Tests | `tests/test_report_engine.py` |

- Stable `SNMK-VULN-000N` finding IDs, versioned JSON envelope, PDF table of contents with bookmarks, searchable escaped HTML, CSV triage columns, HTTP response analysis, SHA-256 headers on every export plus persisted export history.
