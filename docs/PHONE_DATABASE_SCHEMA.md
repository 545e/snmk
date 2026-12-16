# Mobile Intelligence - Database Schema

The module reuses the platform SQLite database (`SNMK_DB_PATH`, WAL mode) via
`core.database.db`. Tables are created idempotently with
`CREATE TABLE IF NOT EXISTS`; no existing table is migrated or replaced.
Migrations for the optional MySQL backend are not provided for these tables
yet.

## Tables

| Table | Purpose | Key columns |
|---|---|---|
| `phone_lookup_jobs` | Background job state | `job_id`, `lookup_id`, `status`, timestamps |
| `phone_lookup_results` | One row per completed lookup | `lookup_id`, `masked_number`, country/type/carriers, confidence, risk, AI labels, `authorization_ref`, `expires_at` |
| `phone_provider_results` | Per-provider outcome | `lookup_id`, `provider`, `status`, latency, HTTP status, normalized fields JSON, cost |
| `phone_provider_health` | Circuit-breaker state | `provider`, `status`, last success/failure, consecutive failures |
| `phone_api_usage` | Daily calls/cost per provider | `(provider, day)`, `calls`, `estimated_cost` |
| `phone_agent_tasks` | Structured agent executions | `task_id`, `lookup_id`, `agent_id`, status, input/output JSON, confidence, duration |
| `phone_agent_logs` | Agent log lines | `task_id`, level, message |
| `phone_risk_assessments` | Risk level + indicators | `lookup_id`, `level`, indicators JSON |
| `phone_geographic_metadata` | Numbering-plan geography | country, ISO, region, timezone, source, confidence, accuracy note |
| `phone_authorization_records` | Authorization references | `ref`, operator, scope |
| `phone_lookup_audit_logs` | Append-only audit trail | action, actor, detail |
| `phone_reports` | Generated report records | `report_id`, `lookup_id`, format |
| `location_consent_records` | Consent for location sharing | `consent_id`, subject, scope, granted/revoked |
| `location_sharing_sessions` | Temporary location readings | `session_id`, `consent_id`, coordinates, accuracy, expiry, active |

Indexes: provider results by lookup, results by creation time, audit and agent
tasks by lookup, sessions by consent.

## Data stored

Permitted: lookup id, **masked** phone number, country code/name, number type,
carrier metadata, numbering-plan region, timezone, provider names, validation
result, confidence, supported risk indicators, API execution status,
authorization reference and timestamps.

The raw phone number is **not stored by default**. If
`PHONE_LOOKUP_STORE_RAW_NUMBER=true`, the value is encrypted with the platform
credential vault before insertion (`raw_number_encrypted`).

## Retention and deletion

- `PHONE_DATA_RETENTION_DAYS` (default 30) sets `expires_at` on each result.
- `PhoneStore.purge_expired()` removes expired results, their dependent rows
  and expired location sessions.
- `DELETE /api/phone/results/{lookup_id}` deletes a result immediately and
  writes an audit record.
- Location sessions expire after `LOCATION_SESSION_TTL_MINUTES` and can be
  revoked at any time.

## Inspecting the schema

```powershell
.\venv\Scripts\python.exe -c "from core.database import db; c = next(iter([db.get_connection()])); conn = c.__enter__(); print([r[0] for r in conn.execute(\"SELECT name FROM sqlite_master WHERE name LIKE 'phone_%' OR name LIKE 'location_%'\")])"
```
