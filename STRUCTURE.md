# SNMK — Structure Map

**Canonical installation path:** `E:\SNMK`  
**Repository:** `https://github.com/545e/snmk.git` · branch `main`

This document explains where things live. The repository is organized by **Python package**, not by folder names like `Client/`, `Server/` or `Database/`. Do not physically move these folders — imports, FastAPI routes, tests and CI all depend on their current paths.

---

## 1. The three layers

| Layer | What it is | Where it lives |
|---|---|---|
| **Client** | The browser UI the operator sees | `web/static/` |
| **Server** | FastAPI backend, scanners, agents, automation, tooling | `web/` (excluding `static/`), `core/`, `agents/`, `services/`, `plugins/`, `reports/`, `tools/`, `native/` |
| **Database** | SQLite state, evidence, schemas, exports | `swa_data.db`, `snmk_evidence.db`, `core/database.py`, `core/persistent_store.py`, `migrations/`, `data/`, `archive/` |

---

## 2. CLIENT — `web/static/`

| File / folder | Role |
|---|---|
| `index.html` | Single-page app shell. Holds every view container (`#viewDashboard`, `#viewVulnerabilities`, `#viewAssets`, `#viewAgents`, …) and the sidebar/topbar. |
| `app.js` | Main SPA controller: router (`navToView`), findings table, asset inventory, agent workforce, scan launch, Copilot. |
| `map.js` | MAP / network-intelligence view: Leaflet map, packet analysis, flows, devices, route trace. |
| `api-client.js` | Shared `apiFetch()` wrapper: base URL, auth token, timeout, retries, correlation IDs. |
| `digital_forensics.js` | Forensics view controller. |
| `styles.css` | Base dark/light design tokens, layout, KPI cards, tables, findings UI. |
| `snmk-enhance.css` | Additive polish layer (glassmorphism, animations, responsive tables). |
| `js/modules/` | ES6 helper modules (currently not loaded by `index.html`; classic scripts are authoritative). |
| `favicon.svg` | Canonical SNMK shield icon. |

`docs/design/ui-concepts.html` is a design concept, **not** part of the running app.

---

## 3. SERVER — backend and engines

### Entry points and API
- `web/server.py` — the FastAPI application (~9k lines): middleware, auth, CORS, rate limiting, routers, scan endpoints, export endpoints.
- `web/api/` — modular routers: `agents.py`, `findings.py`, `scans.py`, `subdomains.py`, `reports.py`, `integrations.py`, `system.py`.
- `web/v1/` — versioned `/api/v1/*` envelope API.
- `web/ai_agent_api.py` — AI agent CRUD, provider catalog, Copilot helpers, fleet status.
- `web/enterprise_api.py` — workforce, approvals, knowledge graph, remediation, enterprise reports.
- `web/kill_chain_router.py`, `web/network_router.py`, `web/forensics_router.py`, `web/forensics_api.py` — specialist APIs.

### Engines and subsystems (`core/`)
- `core/agent_registry.py` — authoritative 94-agent registry, dispatch, execution history.
- `core/nmap_scan_engine.py` — Nmap command construction (`-p-` full TCP by default), XML parsing, service detection, cancellation.
- `core/scanner_integrations.py` — tool inventory and safe command templates.
- `core/automation_engine.py` — workflows, executions, approval gates, cancellation, opt-in scheduler.
- `core/llm_client.py`, `core/langchain_adapter.py`, `core/crew_coordinator.py` — LLM / LangChain / CrewAI integration.
- `core/app_security.py` — auth, sessions, RBAC dependency, rate limiter, secret redaction.
- `core/scope_policy.py` — target authorization / SSRF guard.
- `core/integrations/` — provider adapters and endpoint policy.
- `core/database.py`, `core/persistent_store.py` — persistence layer (see Database below).

### Agents, tools, deployment
- `agents/` — specialist agent implementations (recon, fuzzer, orchestrator, amass engine, …).
- `services/`, `plugins/`, `native/`, `tools/` — service wrappers, OWASP plugins, C++ fast scanner, bundled binaries.
- `reports/` — report generators (`nessus_report_engine.py`, `generator.py`, enterprise reports).
- `run.py`, `swa_cli.py` — server launcher and CLI entry point.
- `config/`, `deploy/`, `migrations/`, `Dockerfile`, `docker-compose*.yml`, `alembic.ini` — configuration and deployment.
- `.github/workflows/` — CI, CodeQL, SonarQube, Docker, release, autonomous audit.
- `tests/`, `benchmarks/`, `docs/` — verification and documentation.
- `requirements*.txt`, `setup.py`, `pytest.ini`, `sonar-project.properties` — dependency and tool configuration.

---

## 4. DATABASE — state and evidence

| Item | Role |
|---|---|
| `swa_data.db` (+ `-wal`, `-shm`) | Main SQLite database: scans, findings, assets, agents, sessions, workflows. **Do not delete.** |
| `snmk_evidence.db` | Evidence store. |
| `core/database.py` | Schema, migrations, WAL connections, transactions, queries. |
| `core/persistent_store.py` | Scan result / port inventory persistence. |
| `migrations/`, `alembic.ini` | Schema migrations. |
| `data/` | Exports, model checkpoints, generated artifacts. |
| `archive/` | Archived `.env`, databases, keyfile and git bundles from the old `C:` installations. Gitignored, never commit. |

### Secrets (not client, not database — keep protected)
- `.env` — live configuration; never commit, never print.
- `.swa_master.key` — master key for the credential vault; deleting it invalidates stored secrets.
- `.env.example` — safe template with canonical `SNMK_*` names and legacy `SWA_*` aliases.

---

## 5. Housekeeping

- `venv/` — Python 3.12 virtualenv, recreated at `E:\SNMK` after the move.
- `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`, `*.egg-info/` — generated caches.
- `coverage.xml` — generated coverage artifact (ignored, not committed).
- `docs/reports/root-archive/` — historical audit reports moved out of the repository root. They are snapshots, not current truth.
- `docs/design/` — UI design concepts (not part of the running app).
- `docs/ARCHITECTURE_FRONTEND_BACKEND.md` and `docs/SECURITY_MODULES.md` — the frontend/backend map and the security/reporting module reference.
- `data/exports/samples/` — sample scanner output JSON.
- `tools/make_ceo_report.py` — generates the CEO PDF into `docs/reports/root-archive/`.
- The only report kept at the root is `SNMK_API_DEPENDENCY_MAP.md`, which is regenerated from code.

---

## 6. Startup reference

```powershell
cd E:\SNMK
.\venv\Scripts\python.exe -m pytest -q          # full test suite
.\venv\Scripts\python.exe run.py                # start server (default 127.0.0.1:8000)
.\venv\Scripts\python.exe swa_cli.py --help     # CLI
```

Browser UI: `http://127.0.0.1:8000/` (or the forwarded port shown in your browser, e.g. `18001`).

Auth rollout: set `SNMK_AUTH_ENABLED=true` and a real `SNMK_API_KEY` in `.env` before exposing the service beyond loopback. Canonical `SNMK_*` variables override legacy `SWA_*` names.

---

## 7. Data Structures & Algorithms (DSA)

DSA work is kept next to the subsystem it optimizes; do not create a parallel `dsa/` runtime package.

| DSA concern | Canonical location | Verification |
|---|---|---|
| Required-literal gates and signature matching | `core/pattern_gating.py`, `core/signature_matching.py` | `tests/test_dsa_signatures.py` |
| RAG retrieval and tokenization | `core/rag_engine.py` | `benchmarks/dsa_bench.py` |
| Graph traversal and adjacency indexes | `core/knowledge_graph.py` | `benchmarks/dsa_bench.py` |
| Deterministic probe ranking and bounded backend queries | `plugins/`, `core/kill_chain/`, `web/` | `tests/test_dsa_pass3.py` |
| Reproducible performance measurements | `benchmarks/dsa_*.py` | `python benchmarks/dsa_transformation_bench.py` |
| Audit evidence and measured results | `docs/DSA_*.md`, `reports/DSA_*.md` | Review the corresponding report before changing an algorithm |

Run the focused checks from `E:\\SNMK`:

```powershell
.\\venv\\Scripts\\python.exe -m pytest -q tests/test_dsa_signatures.py tests/test_dsa_pass3.py
.\\venv\\Scripts\\python.exe benchmarks/dsa_transformation_bench.py
```

The DSA quality bar is: deterministic output, bounded memory/time, no unsafe recursion on attacker-controlled input, regression coverage, and measured before/after results. Generated databases, caches, and WAL files stay local and are never committed.

---

## 8. Rule of thumb

- Changing what the operator **sees** → `web/static/`.
- Changing what the platform **does** → `web/`, `core/`, `agents/`, `services/`, `plugins/`.
- Changing what is **stored** → `core/database.py`, `core/persistent_store.py`, `migrations/`, `data/`.
- Never move a top-level folder just to make the tree look cleaner — use this map instead.
