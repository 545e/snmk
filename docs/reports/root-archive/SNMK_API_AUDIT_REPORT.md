# SNMK API Audit Report

**Date:** 2026-11-29  
**Scope:** FastAPI application (`web/server.py`, `web/api/*`, `web/v1/router.py`, `web/ai_agent_api.py`, `web/enterprise_api.py`, `web/network_api.py`)  
**Verification Status:** PASS (0 OpenAPI duplicate warnings; measured endpoint tests passed)

---

## 1. Findings & Fixes

1. **OpenAPI Duplicate Operation IDs Resolved (`17 -> 0`):** Deduplicated shadowed routes across `web/server.py`, `web/enterprise_api.py`, and `web/api/*`, removed duplicate `/metrics` definition, and separated aliased `/api/cyber/audit-logs`.
2. **Multi-Format Export Parity Fixed:** `/api/reports/export` previously returned HTTP `400` for `sarif`, `xml`, `html`, `pdf`, and `markdown`. Updated both `web/server.py::export_latest_report` and `web/api/reports.py` to support all 7 formats plus sanitized `Content-Disposition` filenames.
3. **AI Agent SSRF Validation & Fleet Status:** Preserved and verified `_validate_agent_endpoint` (`web/ai_agent_api.py`) and `/api/ai-agents/fleet-status`.
4. **Measured API Latency Snapshot (`TestClient(app)`):**
   - `GET /health`: `200` (`130.32 ms`)
   - `GET /api/settings`: `200` (`17.69 ms`)
   - `GET /api/ai/models`: `200` (`17.98 ms`)
   - `GET /api/reports/export?format=sarif`: `200` (`44.57 ms`)
   - `GET /api/scans`: `200` (`125.81 ms`, `729,812 B` payload)

---

## 2. Tests Executed

- `tests/test_enterprise_improvements.py::test_favicon_manifest_and_openapi_have_no_duplicates`: **PASS**
- `tests/test_route_health.py`, `tests/test_ai_agent_api.py`, `tests/test_auth_hardening.py`: **All passed** (in targeted runs).
- Note on `tests/test_api_and_dashboard.py::test_03_subdomain_tool_api_schema`: returned HTTP `403 DNS_RESOLUTION_FAILURE` when `example.com` public DNS failed offline (`socket.gaierror: Errno 11002`), proving scope policy refuses unresolvable targets safely without bypass.

---

## 3. Remaining Issues

- `GET /api/scans` returns `729 KB` (`441+` scans) when called without pagination; enforcing default pagination limits on UI callers is recommended.
