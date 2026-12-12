# SNMK Code Analysis Report

**Date:** 2026-12-12 · **Branch:** `perf/measured-optimization` (from `feat/honesty-and-inventory-pass`)
**Scope:** Static and dynamic review of the runtime code paths in `E:\SNMK`.

## 1. Repository state at review start

| Item | Value |
|---|---|
| Branch | `feat/honesty-and-inventory-pass` (clean) → new `perf/measured-optimization` |
| Remote | `origin https://github.com/545e/snmk.git` |
| Python | 3.12 (venv at `E:\SNMK\venv`) |
| FastAPI route objects | 253 (554 method/path pairs) |
| SQLite tables | 79 (`swa_data.db`, WAL) |
| Agents | 94 across 6 tiers (registry-driven) |
| Tests | 908 passing before this pass |

## 2. Runtime entry points

| Entry point | Used | Notes |
|---|---|---|
| `run.py` | Yes | Launcher: single-instance guard, port selection, opens browser |
| `web/server.py` (`app`) | Yes | ASGI application, ~279 KB, mounts all routers |
| `swa_cli.py` | Yes | CLI console mode |
| `start_server.pyw` / `.vbs` | Yes | Windowless Windows launchers |
| `run.bat` / `run.ps1` / `run.sh` / `run_macos.sh` | Yes | Platform wrappers around `run.py` |
| `web/api/*`, `web/v1/*`, `web/*_api.py` | Yes | Mounted routers |
| `frontend/` | No | Legacy static copy; the served UI is `web/static/` |

## 3. Findings

### F1 — Import-time binary probing (High impact, fixed)
`plugins/plugin_manager.py` ran `health_check()` for every discovered builtin plugin while the module was imported. `plugins/adapters/security_tools.py` implements that check by calling `ScannerIntegrations.get_tool_inventory()`, which spawns a process for every external scanner. Result: **~33 s added to every process start** (measured). Health is also available on demand at `GET /api/plugins/{id}/health`, so the eager probe was pure waste.

### F2 — Blocking report generation on the event loop (High impact, fixed)
`web/api/reports.py::export_latest_report` is `async` but called CPU-bound renderers (`generate_html`, `generate_pdf`, `generate_sarif`, …) directly. A large export stalled every other request. It also loaded `persistent_store.get_findings()` and `get_subdomains()` for *every* format, even formats that never use them, and constructed `ReportGenerator` twice.

### F3 — Duplicate posture formulas (Medium impact, fixed)
Three independent implementations of the severity→score mapping existed: `core/scoring.py` (canonical, 30/18/8/3/1), `core/cyber_export.py` (25/15/5/2) and `reports/generator.py` (30/18/8/3/1). The export path could therefore disagree with the dashboard for the same findings. All now delegate to `core.scoring.compute_posture`.

### F4 — Posture endpoint hydrated the whole findings table (Medium impact, fixed)
`GET /api/posture` called `db.list_findings()`, which builds a full Pydantic model for every row including evidence blobs, although scoring only reads five columns. Replaced with a narrow projection (`db.list_findings_for_scoring`).

### F5 — Sequential version probes (Medium impact, fixed)
`ScannerIntegrations._detect_tool_inventory` probed ~10 binaries one after another. Probes are now pre-warmed in a bounded thread pool (6 workers) and memoized per `(binary, args)`, with the cache cleared by `invalidate_inventory_cache()`.

### F6 — Full scan listing without a limit (Low impact, open)
`GET /api/scans` hydrates all 758 stored scans (about 100 ms). The UI does not paginate scans. Adding a bounded default limit would change API semantics, so it is documented rather than changed.

### F7 — Two routers share `/api/forensics` (Low impact, open)
`web/forensic_api.py` (Autopsy-style cases) and `web/forensics_api.py` (PhotoRec/ExifTool/custody) are both mounted under the same prefix. Their paths do not currently collide, but the split is confusing. Renaming would break existing callers.

### F8 — Legacy `vulnerability_findings` table (Low impact, open)
`core/persistent_store.py` still writes findings to a table that is separate from the canonical `findings`. It holds 0 rows in this deployment but is mirrored to MySQL and asserted by tests, so consolidating it needs a dedicated reversible migration.

### F9 — Monolithic `web/server.py` (Maintainability, open)
~279 KB in one module. Modular routers already exist for many domains; further splitting is incremental work with regression risk.

## 4. Not observed

No unbounded background tasks, no duplicate scheduler instances, no circular imports in the startup path (verified by importing `web.server` in a fresh interpreter), and no shell=True subprocess usage in the reviewed code paths. The 1,138 imported modules resolve cleanly.

## 5. Classification

| Area | Status |
|---|---|
| Startup path | PASS (after F1) |
| Async correctness in report routes | PASS (after F2) |
| Scoring consistency | PASS (after F3) |
| Database projections | PASS (after F4) |
| Tool probing | PASS (after F5) |
| Router layout / legacy table | PARTIALLY VERIFIED (documented, unchanged) |
| Full frontend performance audit | NOT TESTED (needs browser profiling beyond the E2E navigation test) |
