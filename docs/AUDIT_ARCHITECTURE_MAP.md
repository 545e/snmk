# SNMK Architecture Map (Audit Baseline)

Date: 2026-12-11 | Branch: audit/2026-12-11-vapt-verification | Base commit: 103ac23

Evidence tags: [SOURCE INSPECTION] = read from code, [LIVE AUTHORIZED] = observed on the
owner's running installation (E:\SNMK database/logs, read-only), [EXECUTED TEST] = verified by
running tests.

## 1. End-to-end execution path

```
Browser SPA (web/static/index.html, app.js, api-client.js)
  -> FastAPI routes (web/server.py, web/api/*.py, web/v1/*.py)
     -> auth / RBAC (core/app_security.py: require_role, authenticate_request)
        -> scope validation (core/scope_policy.py: validate_target)
           -> scan job creation, db.save_scan(job)          [web/server.py ~1755]
              -> SWAOrchestrator(job).execute()              [agents/orchestrator.py]
                 -> ReconAgent (Amass subdomain engine, native port probe)
                 -> Nmap discovery (_run_authoritative_port_discovery -> core/nmap_scan_engine.py)
                 -> AttackSurfaceAgent -> FuzzerAgent -> VulnHunterAgent
                 -> ExploitValidatorAgent -> RemediationAgent
                 -> report generation (reports/generator.py, nessus_report_engine.py)
                    -> SQLite persistence (core/database.py, core/persistent_store.py,
                       evidence in snmk_evidence.db)
                       -> REST response / WebSocket events (core/queue_manager.py)
                          -> Dashboard (web/static/*.js)
                             -> Exports: PDF / HTML / JSON / CSV / Markdown / SARIF
```
[SOURCE INSPECTION]

## 2. Stage ownership

| Stage | Owner |
|---|---|
| UI shell / views | web/static/index.html, app.js, map.js, plugins.js |
| API client | web/static/api-client.js (timeout, retries, correlation IDs) |
| Main API | web/server.py (~9k lines) + routers in web/api/, web/v1/ |
| Auth / RBAC | core/app_security.py |
| Scope policy | core/scope_policy.py |
| Orchestration | agents/orchestrator.py |
| Agents | agents/*.py (registry: core/agent_registry.py - 94 agents at runtime) |
| Scanner adapters | core/scanner_integrations.py, core/nmap_scan_engine.py |
| JS secret scanning | core/js_intelligence.py (GhostJS) + core/secret_validation.py |
| Finding model | core/models.py (VulnerabilityFinding) |
| Persistence | core/database.py (save_scan, update_scan_status, add_finding, update_finding_enrichment), core/persistent_store.py |
| Progress/events | core/queue_manager.py (emit_progress / emit_finding / broadcast_event) |
| Reports | reports/generator.py, reports/nessus_report_engine.py |
| Verification | core/finding_verification.py (new in this branch) |

[SOURCE INSPECTION]

## 3. Observed data-integrity risks

1. Coarse progress updates: the orchestrator emits 15/18/35/55/... percentages; a long step keeps the
   previous number on screen. [LIVE AUTHORIZED] - observed in the owner's running assessment.
2. Cold-cache tool inventory blocked the recon phase start (~77 s in a live scan). Fixed in
   `perf(orchestrator)` (103ac23). [LIVE AUTHORIZED]
3. Enrichment loss: `update_finding_enrichment` documents that validated CVSS/PoC/remediation were
   previously discarded before persistence. The fix exists, but the flow is a known regression area.
   [SOURCE INSPECTION]
4. Verification status is a free-text field (`verification_status`, `poc_verification_state`) with no
   enforced state machine - now addressed by `core/finding_verification.py` (SNMK-001).
5. Scanner availability is probed per binary (subprocess); cached with a TTL in
   `ScannerIntegrations._inventory_cache`. [SOURCE INSPECTION]

## 4. Stores

| Store | Role |
|---|---|
| `swa_data.db` (SQLite, WAL) | scans, logs, findings, assets, agents, reports |
| `snmk_evidence.db` | evidence records |
| `data/` | exports and generated artifacts |

[SOURCE INSPECTION] / [LIVE AUTHORIZED] (tables listed from the running installation, read-only)

## 5. Open questions for the next batch

- Confirm every agent persists through one normalized path (no direct db writes bypassing verification).
- Reconcile raw Nmap observations vs persisted vs API vs dashboard (P1).
- Check export formats against one canonical record set (P2).
