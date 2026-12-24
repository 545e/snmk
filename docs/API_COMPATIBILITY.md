# API Compatibility Contract

All FastAPI routers mounted in `web/server.py` must preserve their prefixes, HTTP methods, request validation, and error-handling contracts.

## Core Mounted Routers (`web/server.py`)

- `enterprise_router`, `ai_agent_router`, `crawler_router`, `http_transactions_router`
- `risk_router`, `evidence_router`, `comparison_router`, `metadata_router`, `forensic_router`, `autofix_router`
- `api_monitoring_router`, `waf_router`, `infrastructure_router`, `api_security_router`, `osint_router`
- `snort_router`, `password_audit_router`, `hydra_router`, `hardening_router`, `sca_router`
- `ip_intel_router`, `edge_agent_router`, `notifications_router`, `bettercap_router`, `verification_router`, `zap_router`
- `v1_router` (`/api/v1`), `kill_chain_router`, `network_router`, `phone_router`, `email_compat_router`, `location_router`
- `v4_map_router` (`/api/map/v4`), `v4_case_router` (`/api/cases`)
- `websec_router`, `compliance_router`, `forensics_router`, `email_security_router` (`/api/email-security`)

## Email Security API (`web/email_security_api.py`)

| Method | Path | Purpose | Security Requirement |
|---|---|---|---|
| `GET` | `/api/email-security/status` | Service & HIBP readiness | No secret leakage |
| `GET` | `/api/email-security/providers` | Provider availability | Truthful `READY` / config note |
| `POST` | `/api/email-security/validate` | Syntax validation | Static error message; no `str(exc)` |
| `POST` | `/api/email-security/suggest` | Domain typo suggestion | Deterministic offline check |
| `POST` | `/api/email-security/check-breaches` | HIBP breach lookup | Requires `consent` & `ownership_verified`; SSRF-safe URL |
| `POST` | `/api/email-security/analyze-headers` | Email header analysis | Input size & header bounds |
| `POST` | `/api/email-security/phishing-check` | Phishing indicator check | Safe HTML sanitization |
| `POST` | `/api/email-security/recommendations` | Remediation guidance | Non-destructive guidance |
| `GET/POST` | `/api/email-security/checklist` | Security checklist | Session-safe state |
| `POST` | `/api/email-security/report` | Report generation | Redacted email masking |
| `POST` | `/api/email-security/eml/analyze` | `.eml` forensic analysis | Read-only parsing |
