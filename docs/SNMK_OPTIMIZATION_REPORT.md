# SNMK Optimization Report

**Date:** 2026-12-12 · **Branch:** `perf/measured-optimization`
Only changes with measured or structurally verifiable evidence are listed.
No improvement is claimed without a measurement or a test.

## Before / after comparison

| Metric | Before | After | Improvement | Verification |
|---|---|---|---|---|
| Startup (cold import of `web.server`) | 36,982 ms median | ~5,800 ms | **−84 %** | `benchmarks/perf_baseline.py`, 3 runs before / 3 after |
| `/api/posture` response | 155.62 ms | 42.10 ms | **−73 %** | same harness, 5 runs each |
| Cold tool inventory (`/api/tools/status` first call) | ~33 s | 10.93 s | **−67 %** | direct `get_tool_inventory()` timing |
| Report posture accuracy | export used 25/15/5/2 weights | canonical 30/18/8/3/1 | correctness fix | `core/scoring.compute_posture` unit path |
| Event-loop blocking during export | blocking | offloaded via `asyncio.to_thread` | structural | code review + endpoint tests |
| Database query count for posture | full-table hydration | 5-column projection | ~15× less query work (65→4 ms) | direct timing |
| Test suite | 908 passed | see `docs/SNMK_TEST_RESULTS.md` | no regressions | `pytest -q` |

## 1. Import-time binary probing

- **File / function:** `plugins/plugin_manager.py::SecurityPluginManager.discover_plugins`
- **Problem:** every process start spent ~33 s probing external binaries.
- **Root cause:** `inst.health_check()` was called during discovery; the check runs `ScannerIntegrations.get_tool_inventory()`, which spawns a process per scanner.
- **Solution:** set `health_status = "UNKNOWN"` at discovery. Health is still computed on demand by `check_health()` (`GET /api/plugins/{id}/health`) and persisted there.
- **Test evidence:** full suite; plugin tests (`tests/test_plugin_system.py`) pass.
- **Measured improvement:** startup 36.98 s → ~5.8 s.
- **Remaining limitation:** the first explicit health check still pays the inventory cost (see item 4).

## 2. Blocking report rendering in an async route

- **File / function:** `web/api/reports.py::export_latest_report`
- **Problem:** CPU-bound rendering ran on the event loop; unused records were loaded for every format; the generator was constructed twice.
- **Root cause:** `async def` route calling synchronous renderers directly.
- **Solution:** `await asyncio.to_thread(...)` for every renderer; moved `persistent_store` loads into the only branches that use them; single generator instance.
- **Test evidence:** report API tests in the full suite; `tests/test_report_engine.py`.
- **Measured improvement:** raw render times are unchanged (same algorithms), but the loop is no longer blocked for the duration of a 5,000-finding export (343 ms JSON / 340 ms SARIF measured), and exports of formats like SARIF no longer query subdomains at all.
- **Remaining limitation:** generation itself is still single-threaded per request.

## 3. Duplicate posture formulas

- **Files / functions:** `core/cyber_export.py::_gather_export_data`, `reports/generator.py::_compute_posture`
- **Problem:** three different severity→score implementations could disagree.
- **Root cause:** copy-pasted scoring logic.
- **Solution:** both delegate to `core.scoring.compute_posture`.
- **Test evidence:** `tests/test_honesty_regressions.py`, `tests/test_report_engine.py`.
- **Measured improvement:** correctness, not speed; the export grade now equals the dashboard grade for identical findings.

## 4. Posture query hydration

- **Files:** `web/enterprise_api.py::get_security_posture`, `core/database.py::list_findings_for_scoring`, `core/scoring.py`
- **Problem:** 155 ms per call, ~70 ms of it building Pydantic models for every column of every finding.
- **Root cause:** `db.list_findings()` hydrates evidence blobs that scoring never reads.
- **Solution:** a 5-column SQL projection returning dicts; the scorer now reads fields from objects *or* mappings and treats SQLite `0` as unverified.
- **Test evidence:** `tests/test_honesty_regressions.py::test_posture_defaults_to_all_persisted_findings`.
- **Measured improvement:** DB portion 65–73 ms → 3.6–5.3 ms; endpoint 155.6 → 42.1 ms.
- **Remaining limitation:** deduplication (~10 ms) now dominates and is O(n).

## 5. Sequential version probes

- **File / class:** `core/scanner_integrations.py::ScannerIntegrations`
- **Problem:** ~10 process spawns executed one after another.
- **Root cause:** inline `_get_version()` calls inside a long detection function.
- **Solution:** bounded `ThreadPoolExecutor` pre-warm (6 workers) with a memoized `(binary, args)` cache, cleared by `invalidate_inventory_cache()`.
- **Test evidence:** `tests/test_honesty_regressions.py::test_version_probe_is_cached`, `tests/test_scanner_integrations.py`.
- **Measured improvement:** 33 s → 10.93 s cold.
- **Remaining limitation:** the remaining cost is real process startup for each installed tool; a disk-persisted inventory with a short TTL would cut it further but risks stale state.

## Classification

| Feature | Status |
|---|---|
| Startup optimization | PASS |
| Posture query | PASS |
| Report route async/lazy loading | PASS |
| Scoring consistency | PASS |
| Version-probe parallelization | PASS |
| Scan list paging | NOT TESTED (unchanged by design) |
| Persisted inventory cache | NOT IMPLEMENTED |
