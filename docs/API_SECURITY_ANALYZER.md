# API Security Analyzer

**Modules:** `core/api_security_analyzer.py` · `web/api_security_api.py`
**Tests:** `tests/test_api_security_analyzer.py` (7 passing)

## Purpose

Static, non-destructive review of API definitions mapped to the
**OWASP API Security Top 10 (2023)**. The analyzer never sends a request to
the API under review.

## Checks

| OWASP | Check |
|---|---|
| API1 | Object-level endpoints (`/users/{id}`) without authentication |
| API2 | Missing `securitySchemes`, operations without security requirements |
| API3 | Parameters without schemas; response schemas exposing password/token/secret fields |
| API5 | Admin/internal/config functions reachable without authorization |
| API6 | State-changing operations (POST/PUT/PATCH/DELETE) left unauthenticated |
| API8 | `http://` server URLs (no transport encryption) |
| API9 | Deprecated operations still documented; inventory correlation with crawler output |

## API

| Endpoint | Role | Purpose |
|---|---|---|
| `GET /api/api-security/owasp-top10` | admin/operator | The checklist used by the analyzer |
| `POST /api/api-security/openapi/analyze` | admin/operator | Analyze a spec; optionally correlate a crawler result |

Request body:

```json
{"spec": {"openapi": "3.0.3", "...": "..."}, "crawl_result": {"pages": []}}
```

## Evidence

A deliberately weak spec (no security schemes, `http://` server, unauthenticated
`/users/{user_id}` DELETE, unauthenticated `/admin/config`) yields API1, API2,
API3, API5, API6 and API8 findings; an authenticated HTTPS spec yields fewer
findings and no API2. Verified by the test suite.

## Limitations

- The analyzer does not execute API calls, so runtime authorization flaws
  (real BOLA/BFLA) still require authorized dynamic testing.
- Rate limiting and resource-consumption limits are not inferable from a spec.
