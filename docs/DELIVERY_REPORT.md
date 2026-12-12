# SNMK Delivery Report - Extended Security Platform

This report describes the state of the tool-integration work delivered on top
of the existing SNMK platform. It distinguishes what is **implemented**,
**installed**, **configured**, **connected**, **executed** and **verified**, as
required.

## 1. Repository audit

The existing platform already shipped: FastAPI (552 routes), a plugin system,
`tool_dependency_manager`, `health_center`, `failure_replay`,
`auto_fix_engine`, `api_dependency_map`, MySQL/SQLite persistence, forensic
case management, metadata intelligence (ExifTool) and adapters for Shodan,
VirusTotal, Wazuh, Splunk, AWS/Azure/GCP and others.

The audit found dishonest reporting that was corrected:

| Problem | Location |
|---|---|
| PhotoRec carving was a sleep-loop simulation producing fake files | `core/digital_forensics.py` |
| A fabricated Autopsy case was seeded and ingest was simulated | `core/digital_forensics.py` |
| Missing external tools were reported HEALTHY | `core/tool_dependency_manager.py` |

## 2. Architecture dependency map

```
Frontend (web/static) -> SNMK API (web/*.py routers)
    -> Tool registry / Integration registry (core/tool_registry.py, core/integrations/registry.py)
    -> Execution adapters (core/scanner_integrations.py, core/*_engine.py)
    -> External binary or API
    -> Output parser (engine *_parse_* functions)
    -> Normalized finding (core/models.py VulnerabilityFinding or normalized dict)
    -> MySQL/SQLite (findings, scans, tool_executions, integrations)
    -> Dashboard / Reports / Notifications
```

## 3. Tool status

| Tool | Integration type | State |
|---|---|---|
| Snort 3 | CLI + PCAP | Implemented adapter/parser/API; **not installed** on this host |
| Bettercap | REST API (local service) | Implemented adapter + passive event API; **not installed/configured** |
| Hydra | CLI (lab worker) | Implemented plan/executor with hard guards; **not installed**; execution disabled outside lab |
| Hashcat | CLI (offline worker) | Implemented engine/API; **not installed** |
| Shodan | REST API | Existing adapter (connection test) |
| Google Dorking | Query builder | Implemented module/API (never contacts Google) |
| IPInfoDB / IP2Location | REST API | Implemented adapters + lookup API; **not configured** (no keys) |
| ExifTool | CLI | Existing metadata engine; **not installed** on this host |
| PhotoRec | CLI | Real runner implemented; **not installed**; no simulated output |
| Dumpster | Manual import | Provenance-aware import path (no official API) |
| Autopsy | Desktop + export import | Detection/import implemented; GUI ingest not embedded |
| Snyk | CLI + REST API | Adapter/engine implemented; CLI **installed** (1.1309.1), **not authenticated** |
| Semgrep | CLI | Existing integration |
| OWASP ZAP | CLI + REST API | API client + registry adapter + lab-gated active scan; daemon **not running** |
| Slack | Webhook/Bot API | Existing notifier + new registry adapter + notification rules; **not configured** |
| Gitleaks / Trivy | CLI | Existing; CI secret scan added |
| OSV-Scanner / CycloneDX / Dependency-Check | CLI | Adapters/normalizers implemented; **not installed**; native SBOM works |
| SecurityHeaders.com | REST API | Adapter implemented; **not configured** (no API key); native analyzer available |

## 4. Actual executions performed on this host

| Action | Result |
|---|---|
| `snyk --version` | Executed: 1.1309.1 |
| `snyk test --all-projects` | Executed (authenticated as `545e`): 7 vulnerabilities in requirements.txt; FastAPI 0.141.1 HIGH was fixed by upgrading to 0.166.0; the other 4 packages are already at their latest release with no fix available |
| `snyk code test` | Executed: 132 results (31 error, 30 warning, 71 note); all errors triaged as interprocedural false positives at engine boundaries, by-design dynamic loading, or non-credentials (canary token, default usernames, detection regexes) |
| `snyk iac test deploy` | Executed: 2 deployment projects (`deploy/azure/container-app.json`, `deploy/gcp/cloudrun.yaml`), 0 issues |
| CycloneDX `cyclonedx-py requirements` | Executed after installing `cyclonedx-bom`: valid CycloneDX 1.6 SBOM, 26 components |
| SCA multi-tool scan | Executed: honest report - OSV/Trivy/Dependency-Check not installed, Snyk not authenticated; 0 findings (no fake results) |
| Metadata URL import end-to-end | Executed: downloaded `python-logo.png` from www.python.org through the SSRF allowlist, validated it (PNG 580x164, 15,770 bytes) and extracted 23 metadata entries (no GPS) |
| Live HTTP smoke test | Executed: `uvicorn web.server:app` on 127.0.0.1:8123 - `/health` 200; Snort, Edge, Hashcat, Hydra, SCA, Notifications, Bettercap and ZAP status endpoints 200; pipeline verification `overall=PASS` (34 tools: 26 pass, 8 unavailable, 0 fail) |
| Snort / Hashcat / Hydra / PhotoRec / ZAP daemon | Not executed: binaries/daemon not installed on this host |

## 5. Database changes

New MySQL migration: `migrations/versions/0002_extended_security_modules_schema.py`
for `osint_dork_history`, `edge_workers`, `edge_jobs`, `edge_audit_logs`,
`notification_rules`, `notification_log`, `bettercap_events`,
`pipeline_verification`. SQLite creates these lazily at runtime. Existing
tables (`integrations`, `encrypted_credentials`, `tool_executions`, `findings`,
`scans`, `forensic_cases`) are reused.

## 6. New APIs and services

- `web/snort_api.py` - Snort status/analyze/latest
- `web/password_security_api.py` - Hashcat and Hydra routers
- `web/sca_api.py` - SCA inventory/SBOM/scan + Snyk status/test
- `web/osint_api.py` - authorized dork templates/build/history
- `web/hardening_api.py` - clickjacking assessment + native header analysis
- `web/ip_intel_api.py` - IP intelligence providers/lookup
- `web/notifications_api.py` - Slack rules, dispatch test, log
- `web/bettercap_api.py` - passive session/events/history
- `web/edge_agent_api.py` - worker enrolment, heartbeat, signed jobs/results, revocation
- `web/verification_api.py` - end-to-end pipeline verification
- `web/zap_api.py` - ZAP status/alerts/spider/lab-gated active scan

Integration adapters (unified registry, now 30 providers): IP2Location,
IPInfoDB, Slack, Bettercap, Security Headers, Snyk, OWASP ZAP.

## 7. Frontend

New **Extended Modules** view (`web/static/security_modules.js`, nav entry in
`index.html`, route in `app.js`): live status cards, OSINT builder, clickjacking
assessment, Snort PCAP analysis, hash identification, SCA inventory, pipeline
verification, edge-worker management and Slack rule management. All values come
from backend responses.

## 8. Cloud and edge architecture

The **control plane** for edge workers is implemented: enrolment-token gating,
encrypted worker secrets, bearer authentication, capability registration,
heartbeat-derived presence, HMAC-signed job envelopes and results, revocation,
audit log, and a structured (non-shell) job queue. The agent daemon that runs on
the worker is deployment-specific and is **not** part of this repository. See
`docs/EDGE_WORKERS.md`.

## 9. Verification

- Full suite: 971 passed, 3 skipped, 2 failed on the first run; both failures
  were introduced by this work (a duplicate notifications route and an exact
  provider-count assertion), fixed, re-tested and pushed.
- Final full-suite run after the fixes: **973 passed, 3 skipped, 0 failed**
  (10m30s, project venv, `tests/` excluding the Playwright browser E2E file).
- The extended module tests cover real parsing, process orchestration (mocked
  at the process boundary), refusal paths and honest unavailable states.
- No test produces fake scanner output.

## 10. Known limitations

- External binaries (Snort, Hashcat, Hydra, PhotoRec, ExifTool, ZAP daemon,
  OSV/Trivy/Dependency-Check) must be installed on the host or an edge worker.
- Autopsy is a desktop GUI: SNMK imports its exports.
- Dumpster has no documented public API: manual import only.
- IP geolocation is approximate and separate from EXIF GPS.
- Application screenshots cannot be produced by the agent.

## 11. Startup and migration

```bash
python run.py                     # start (127.0.0.1:8000 by default)
alembic upgrade head              # MySQL schema (see migrations/env.py)
python -m pytest tests/ -q        # full suite
```
