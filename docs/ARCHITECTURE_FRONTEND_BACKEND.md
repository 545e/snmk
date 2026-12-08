# SNMK Architecture: Frontend vs Backend

The repository is a **single Python application** that serves a vanilla-JS SPA.
It is organized by package, and this document is the frontend/backend map.

## Frontend (browser)

`web/static/` is the whole client:

| File | Role |
|---|---|
| `index.html` | SPA shell: every view container, sidebar, top bar |
| `app.js` | Router, findings, assets, agents, settings, reports |
| `map.js` | MAP module (network, metadata, forensics) |
| `api-client.js` | `apiFetch` wrapper: base URL, auth, timeout, retries |
| `digital_forensics.js`, `plugins.js` | Feature controllers |
| `styles.css`, `snmk-enhance.css`, `map.css` | Design system |
| `favicon.svg`, `manifest.json` | Static assets |

No bundler is used: classic scripts are served directly by FastAPI.

## Backend (server)

| Area | Location |
|---|---|
| FastAPI app, middleware, routes | `web/server.py` |
| Feature routers | `web/*.py` (`metadata_api`, `forensic_api`, `waf_api`, `network_api`, `risk_api`, `evidence_api`, …) |
| Versioned API | `web/v1/` |
| Engines and services | `core/` (scanner, agents, metadata, forensics, health, security) |
| Specialist agents | `agents/` |
| Microservices | `services/` |
| Plugins | `plugins/` |
| Report generators | `reports/` |
| Launcher / CLI | `run.py`, `swa_cli.py` |

## Database

SQLite (`swa_data.db`, WAL) via `core/database.py`, with `core/persistent_store.py`.
Migrations live in `migrations/` (Alembic).

## Why the tree is not physically split into `frontend/` and `backend/`

Moving `core/`, `web/`, `agents/`, … into new folders would break:

- `from core...`, `from web...`, `from agents...` imports in 130+ files;
- `setup.py` packages and the console scripts;
- GitHub Actions, Docker builds and every documented command.

So the split is expressed as **documentation plus an Explorer view**:
Windows junctions `frontend/` (→ `web/static`) and `backend/` (→ core, web,
agents, services, plugins, reports, migrations, config, deploy) are git-ignored
and contain no real files.

## Recommendation for a future clean-room rewrite

Only a new project should adopt a physical split:

```
app/
  backend/      # FastAPI + engines + tests
  frontend/     # static SPA or a bundled client
  shared/       # schemas and contracts
  deploy/       # docker, CI, IaC
  docs/
```

For the current repository, keep the package layout and use this map.
