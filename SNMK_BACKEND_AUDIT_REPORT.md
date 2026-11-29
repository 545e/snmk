# SNMK Backend Audit Report

**Date:** 2026-11-29  
**Scope:** `web/server.py`, `web/api/*`, `web/v1/router.py`, `web/ai_agent_api.py`, `web/enterprise_api.py`, `core/exceptions.py`, `core/observability.py`  
**Verification Status:** PASS (Fixture & TestClient verified; 0 OpenAPI Duplicate Operation ID warnings; 0 fatal `flake8` errors)

---

## 1. Findings & Root Causes

1. **Duplicate Routes & OpenAPI Operation ID Collisions (Critical/Medium):**
   - `web/server.py` mounted `web/api` sub-routers (`scans`, `subdomains`, `agents`, `findings`, `integrations`, `reports`) that overlapped 14 inline `@app.*` endpoints plus duplicate `GET /metrics` (`lines 624` and `4676`) and aliased `GET /api/cyber/audit/logs` / `/api/cyber/audit-logs`, producing **17 OpenAPI `Duplicate Operation ID` warnings** and **6 duplicate `/api/integrations/*` route registrations** under FastAPI's `_IncludedRouter` architecture.
2. **Modular Static Mounting:** Static assets were mounted only on `/` (`app.mount("/", StaticFiles(...))`), causing requests to `/static/favicon.svg` and `/static/manifest.json` referenced in `web/static/index.html` to return `404`.
3. **Observability & Error Handling:** `ObservabilityMiddleware`, `StandardErrorEnvelope`, correlation IDs (`X-Request-ID`), and rate-limiting middleware are registered in deterministic outer-to-inner Starlette order.

---

## 2. Changes Implemented

- Removed the dead duplicate `@app.get("/metrics")` handler at `web/server.py:4676` (`prometheus_metrics`).
- Marked legacy alias `/api/cyber/audit-logs` with `include_in_schema=False` and assigned explicit `operation_id="get_cyber_audit_logs_canonical"` to `/api/cyber/audit/logs`.
- Relocated modular router mounting in `web/server.py` cleanly below all inline `@app` decorators using FastAPI's `iter_route_contexts` + `_get_api_route_for_openapi` to skip already-registered `(method, path)` routes without mutating leaf routers.
- Mounted `/static` explicitly before `/` in `web/server.py`.

---

## 3. Tests Executed & Results

- `python -m pytest tests/test_enterprise_improvements.py tests/test_observability.py tests/test_enterprise_exceptions.py tests/test_route_health.py -v` -> **All passed** (including `dup_op_warnings == []`, zero duplicate `(method, path)` across `iter_route_contexts`, `GET /health` 200 in `130.32 ms`).
- `flake8 --select=E9,F63,F7,F82` on `web/server.py` and `web/api/*`: `0` errors.

---

## 4. Remaining Issues

- `web/server.py` (~9,500 lines) should gradually migrate inline handlers into `web/api/*` once client compatibility contracts for differing legacy vs modular status codes (`400` vs `404` on `/cancel`) are unified.
