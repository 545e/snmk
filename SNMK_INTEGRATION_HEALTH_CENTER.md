# SNMK Integration Health Center

**Endpoint:** `GET /api/integrations/health-center` (admin/operator)
**Implementation:** `core/health_center.py` · **Tests:** `tests/test_health_center.py` (8 passing)

## Principle

A successful ping is not proof that a scanner works. Every component reports
five independent conditions:

`configured → reachable → authenticated → executable → valid_output`

Unknown conditions are `null` (NOT TESTED), never guessed.

## Truthful statuses

`HEALTHY` · `DEGRADED` · `FAILED` · `NOT CONFIGURED` · `NOT INSTALLED` ·
`AUTHENTICATION FAILED` · `BLOCKED` · `NOT TESTED`

## What is aggregated

| Source | Status derivation |
|---|---|
| Security tools (`ScannerIntegrations`) | installed → `HEALTHY`, otherwise `NOT INSTALLED`; `valid_output` stays untested |
| Configured integrations (`integration_registry`) | `CONNECTED` → `HEALTHY`, auth errors → `AUTHENTICATION FAILED`, failures → `FAILED`, untested → `NOT TESTED` |
| AI providers (`db.list_ai_agents`) | `CONNECTED` → `HEALTHY`, `INVALID_KEY` → `AUTHENTICATION FAILED`, disabled → `NOT TESTED` |
| SQLite database | `check_health()` status + integrity |
| AI agent workforce | registry summary (94 agents) |
| WAF provider | `NOT CONFIGURED` unless a WAF integration exists |

Failures while collecting a source are reported as a `FAILED` component with a
sanitized message; they are never hidden.

## Live evidence (2026-12-07)

```
status: 200
summary: {'total': 21, 'by_status': {'HEALTHY': 14, 'NOT INSTALLED': 5,
          'AUTHENTICATION FAILED': 1, 'NOT CONFIGURED': 1}}
```

## Limitations

- Tool `valid_output` is only proven by the tool health check, not by this inventory.
- The dashboard panel consuming this endpoint is the next UI increment; the API is complete.
- WAF/cloud provider checks remain `NOT CONFIGURED` until credentials are supplied.
