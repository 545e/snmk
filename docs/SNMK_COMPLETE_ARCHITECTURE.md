# SNMK Complete Architecture

**Scope:** this document describes the architecture actually present in the
`E:\SNMK` working tree (`main`), measured on 2026-12-12. Every number below was
produced by introspecting the running code, not copied from earlier reports.

**Measurement method**

| Metric | Value | How it was measured |
|---|---|---|
| FastAPI route objects | 253 | `len(web.server.app.routes)` |
| Backend route + method pairs | 554 | `core.api_dependency_map.analyze()` |
| Frontend API call sites | 287 | `core.api_dependency_map.analyze()` (static scan of `web/static/*.js`) |
| Broken frontend calls | 0 | same |
| SQLite tables (live `swa_data.db`) | 79 | `sqlite_master` query |
| Registered agents | 94 | `agent_registry.get_summary()` |
| Agent tiers | 6 | same |
| In-process tool adapters | 34 | `len(tool_registry.list_all())` |
| External/native tool manifest entries | 16 | `_build_default_manifest()` |
| OWASP/security plugins | 10 | plugin manager |
| Python source files (excl. venv) | 515 | filesystem walk |
| Python LOC (excl. venv) | ~199,500 | line count |
| JavaScript files | 33 | filesystem walk |
| JavaScript LOC | ~67,600 | line count |

---

## 1. Layered architecture

```
Browser SPA (web/static)
        │  apiFetch()  (web/static/api-client.js)
        ▼
FastAPI application (web/server.py + mounted routers)
        │
        ├─ Authentication / RBAC / rate limit   core/app_security.py
        ├─ Scope governance / SSRF guard        core/scope_policy.py
        ├─ Job orchestration                    agents/orchestrator.py, core/automation_engine.py
        ├─ Agent runtime registry              core/agent_registry.py
        ├─ Tool adapters                       core/scanner_integrations.py, core/cyber_tools.py, core/tool_registry.py
        ├─ Validation / lifecycle              core/database.py (verification_status), core/correlation_engine.py
        ├─ Persistence (SQLite WAL)             core/database.py, core/persistent_store.py
        ├─ Evidence store                      snmk_evidence.db, core/digital_forensics.py
        └─ Reports                             core/cyber_export.py, reports/, core/post_deployment_checklist.py
```

The request path is unchanged from the project's documented design: the SPA
talks to one FastAPI process, which owns authorization, scope checks, job
dispatch, tool execution and persistence.

## 2. Backend entry points

| File | Responsibility |
|---|---|
| `web/server.py` | Main ASGI app: middleware, auth, CORS, rate limiting, routers, scan/tool/export endpoints |
| `web/api/*.py` | Modular routers (`agents`, `findings`, `scans`, `subdomains`, `reports`, `integrations`, `system`, `plugins`) |
| `web/v1/router.py` | Versioned `/api/v1/*` envelope API |
| `web/ai_agent_api.py` | AI agent CRUD, provider catalog, Copilot helpers |
| `web/enterprise_api.py` | Workforce, approvals, knowledge graph, remediation, enterprise reports |
| `web/network_api.py` | Network MAP API (interfaces, capture, flows, devices, discovery, DNS, routes, speed test, reports) |
| `web/forensics_api.py`, `web/forensic_api.py` | Forensics and case-management API |
| `web/kill_chain_router.py` | Kill-chain / correlation API |
| `web/metadata_api.py`, `web/crawler_api.py`, `web/autofix_api.py`, `web/risk_api.py`, `web/comparison_api.py`, `web/evidence_api.py`, `web/api_monitoring.py` | Specialist APIs |

## 3. Core engines (`core/`)

| Module | Responsibility |
|---|---|
| `database.py` | Schema, reversible migrations, WAL connections, transactions, finding lifecycle and verification status |
| `persistent_store.py` | Scan result / port inventory persistence |
| `agent_registry.py` | Runtime agent registry (94 agents, 6 tiers), dispatch, execution history |
| `scanner_integrations.py` | External tool discovery, version probes, safe command templates, health checks |
| `tool_registry.py` | 34 in-process security tool adapters |
| `tool_dependency_manager.py` | 16-entry install manifest, health engine, secure installer |
| `cyber_tools.py` | Executable tool implementations (headers, TLS, ports, JWT, WAF, …) |
| `scope_policy.py` | Target authorization and SSRF guard |
| `app_security.py` | Auth, sessions, RBAC dependency, rate limiter, secret redaction |
| `nmap_scan_engine.py`, `universal_scanner.py` | Network scanning engines |
| `network/packet_engine.py` | Packet capture and dissection |
| `digital_forensics.py`, `forensics_engine.py`, `forensic_cases.py` | Evidence handling, hashing, case management |
| `cyber_export.py` | SARIF/HTML/PDF/JSON/CSV/Markdown export |
| `correlation_engine.py`, `kill_chain/` | Finding correlation and attack-path analysis |
| `llm_client.py`, `langchain_adapter.py`, `crewai_adapter.py`, `crew_coordinator.py` | AI provider access and orchestration |
| `automation_engine.py` | Workflows, approval gates, scheduler |

## 4. Frontend (`web/static/`)

Single-page vanilla JavaScript application. `index.html` holds every view
container; `app.js` is the main controller and router; `map.js` implements the
Network MAP view; `digital_forensics.js` the forensics view; `api-client.js` is
the centralized API client used by all call sites (0 raw `fetch()` calls to
`/api/*` outside the client). CSS is split between `styles.css` (design tokens,
layout) and `snmk-enhance.css` (additive polish).

## 5. Data and persistence

- **Authoritative backend:** SQLite in WAL mode (`swa_data.db`).
- **Evidence:** `snmk_evidence.db` plus the forensic evidence vault, with
  SHA-256 manifests.
- **Migrations:** `migrations/` + `alembic.ini`; schema upgrades in
  `core/database.py` are additive (`ALTER TABLE ... ADD COLUMN`) and guarded by
  column-existence checks.
- **Optional MySQL mirror:** `SWA_DB_BACKEND=mysql` (not configured in this
  environment).

## 6. Configuration and secrets

- `.env` (live, never committed) with `.env.example` as the template.
- `.swa_master.key` is the credential-vault master key, stored outside the
  database.
- Canonical `SNMK_*` variables override legacy `SWA_*` aliases.

## 7. Deployment surfaces

`Dockerfile`, `docker-compose.yml`, `docker-compose.dev.yml`,
`docker-compose.monitoring.yml`, `deploy/`, `.github/workflows/` (CI, CodeQL,
SonarQube, Docker, release, autonomous audit), plus cross-platform launchers
(`run/stop/install` for Windows, Linux, macOS).

## 8. Verification status of this architecture

Verified in this environment: imports, route table, 79 live tables, agent and
tool registries, dependency map, and the full test suite (see
`docs/SNMK_INTEGRATION_STATUS.md`). Not verified here: Docker, Linux/macOS
runtime, MySQL mirror, live AI provider calls (no credentials), and external
tool execution beyond the binaries present on this host.
