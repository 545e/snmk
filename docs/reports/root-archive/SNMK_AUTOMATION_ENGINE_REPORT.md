# SNMK Automation Engine Report

**Date:** 2026-11-28

## 1. Inspected components

- `core/automation_engine.py` — workflow/tool automation definitions (including an existing nmap step explicitly recorded as SIMULATED when the binary is absent).
- `core/queue_manager.py` — background scan tasks, progress, cancellation.
- `core/tool_registry.py`, `core/tool_handler_resolver.py`, `core/dev_tool_registry.py` — tool registration and handler binding.
- `core/persistent_store.py` — durable `scan_results`, `tool_executions`, outbox.

## 2. Changes relevant to automation

- Nmap is now an executable, evidence-backed scan step rather than a health-check-only operation:
  - `POST /api/scans/{id}/nmap-scan` runs a bounded, authorized scan.
  - Orchestrator invokes Nmap discovery automatically (configurable via `SNMK_NMAP_ENABLED`, `SNMK_NMAP_PORT_SPEC`, `SNMK_NMAP_PROTOCOL`, `SNMK_NMAP_TIMEOUT`, `SNMK_NMAP_SERVICE_DETECTION`).
  - Results are persisted as `nmap_ports` with the correct scan id and are available to historical scans.
- Cancellation is unified: `POST /api/scans/{id}/cancel` now signals the Nmap subprocess through `cancel_nmap_scan()`.
- Failure semantics: timeout/cancel/nonzero exit/partial XML → `complete=False`, `partial=True`, explicit errors. No simulated success.

## 3. Job state handling

| State | Behaviour |
|---|---|
| Pending / Queued / Running | Existing queue manager unchanged |
| Completed | Only when Nmap XML has `runstats/finished` with success exit and no service-phase failures |
| Failed | Nonzero exit, parse failure, missing binary → recorded with reason; socket fallback retained |
| Cancelled | Event-based process termination; status set to CANCELLED |
| Timed out | Process terminated; `timed_out=True`, never marked completed |

## 4. Duplicate/overlap controls

- `record_result` uses UPSERT on `(scan_id, result_type)` — repeated runs overwrite a single authoritative `nmap_ports` record rather than accumulating duplicates.
- Port deduplication uses `(protocol, port)` keys with strongest-state retention.
- Bounded retries (≤3) with capped backoff prevent retry storms.

## 5. Not implemented / deferred

- Cron-style daily/weekly/monthly execution and event triggers were not added: the existing scheduler was preserved rather than replaced, and no new intrusive automation was enabled without approval.
- Playwright/browser automation was not executed in this environment.
