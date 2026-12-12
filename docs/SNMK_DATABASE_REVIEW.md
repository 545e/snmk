# SNMK Database Review

**Date:** 2026-12-12 · **Authoritative store:** SQLite in WAL mode (`swa_data.db`), 79 tables
**Optional mirror:** MySQL (`SWA_DB_BACKEND=mysql`) — not configured on this host

## 1. Configuration verified in code (`core/database.py`)

| Setting | Value | Assessment |
|---|---|---|
| Journal mode | `WAL` (persistent, checked once per connection) | Correct for concurrent readers + one writer |
| Busy handling | `timeout=30.0` on connect | Adequate |
| Foreign keys | `PRAGMA foreign_keys = ON` per connection | Correct |
| Connection reuse | Thread-local connection cached per thread | Avoids reconnect cost (documented ~68 % of the write path) |
| Transactions | `with conn:` per helper | Commits/rolls back per call |
| Integrity | `PRAGMA quick_check` only when `deep=True` | Health endpoints stay O(1) by default |

No destructive operations were performed. No schema was changed in this pass.

## 2. Index coverage

`findings` carries 11 indexes (`scan_id`, `severity`, `endpoint`,
`cvss_score+created_at`, `scan_id+cvss+created_at`, `lifecycle_status`,
`remediation_status`, `poc_verification_state`, `cwe_id`, `cve_id`,
`owasp_category`). `scans` has status, created_at and target_url indexes;
`assets` has subdomain, parent_domain and responsive composites; `agent_tasks`
has scan/role + started_at indexes.

Measured plans (EXPLAIN QUERY PLAN):

| Query | Plan | Verdict |
|---|---|---|
| findings by `scan_id` | index `idx_findings_scan_id` | Good |
| findings by `severity` | index `idx_findings_severity` | Good |
| findings all, ordered by created_at | full scan + temp b-tree (12 ms / 1,347 rows) | Acceptable; an index on `created_at` would remove the sort |
| scans ordered by created_at | index `idx_scans_created_at` | Good |
| assets ordered by last_seen | full scan + temp b-tree (2.6 ms) | Acceptable |

No N+1 pattern was found in the posture path after the projection change
(`list_findings_for_scoring` issues exactly one query).

## 3. Query-level improvements made

1. **Posture scoring projection** (`core/database.py::list_findings_for_scoring`):
   selects only `title, endpoint, parameter, severity, verified` instead of
   `SELECT *` and Pydantic hydration. 65–73 ms → 3.6–5.3 ms.
2. **Report export**: the CSV/JSON fallback now loads persistent-store records
   only when that branch is reached (previously every format did).

## 4. Data integrity

- `swa_data.db`: WAL, `integrity` reported `ok` by `/health` at the time of review.
- Evidence databases (`snmk_evidence.db`) untouched.
- No row was deleted or rewritten during this pass.

## 5. Open items

| Item | Reason | Recommended action |
|---|---|---|
| Legacy `vulnerability_findings` table (0 rows) | Written by `persistent_store.record_finding`, mirrored to MySQL, asserted by tests | Dedicated reversible migration: back up, copy rows into `findings`, archive the old table, update the store and tests |
| `idx_findings_created_at` | The unordered full scan sorts 1.3k rows in 12 ms | Add only if the table grows; measure first |
| MySQL mirror | No server available here | Verify in a staging environment |
| `synchronous=NORMAL` | Would speed writes but weakens durability guarantees | Make it an explicit, documented setting rather than a silent default |

## Classification

| Area | Status |
|---|---|
| SQLite configuration | PASS |
| Index coverage for common queries | PASS |
| Posture query | PASS |
| Report export queries | PASS |
| MySQL mirror | NOT TESTED |
| Legacy table consolidation | BLOCKED on a dedicated migration |
