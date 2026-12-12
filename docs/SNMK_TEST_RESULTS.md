# SNMK Test Results

**Date:** 2026-12-12 · **Command:** `.\venv\Scripts\python.exe -m pytest -q`
**Environment:** Windows 11, Python 3.12 (venv), SQLite WAL

## 1. Summary

| Run | Result |
|---|---|
| Baseline before this work | **902 passed**, 0 failed, 766.98 s |
| After honesty/version fixes | **908 passed**, 0 failed, 805.17 s |
| Targeted suites after performance changes | 43 passed (`test_honesty_regressions`, `test_scanner_integrations`, `test_expanded_cyber_coverage`, `test_plugin_system`), 28.36 s |
| Targeted suites after posture projection | 16 passed (`test_honesty_regressions`, `test_enterprise_platform`), 23.54 s |
| **Final full suite after all changes** | **909 passed**, 0 failed, 5 warnings, 721.24 s |
| UI/API honesty pass (About page + CVSS/progress/AI-status fixes) | **910 passed**, 0 failed, 5 warnings, 812.07 s |

No test was skipped or deselected to obtain a green result. The suite grew from
902 to 909 because this pass added 7 regression tests in
`tests/test_honesty_regressions.py`.

## 2. Real-browser tests (outside pytest)

| Test | Result |
|---|---|
| `tests/e2e_map_browser_test.py` | **16/16 checks passed**, exit 0, 13 screenshots |
| `tests/e2e_navigation_browser_test.py` | **48/48 navigation items passed**, 0 uncaught JS errors, exit 0 |

Both run against a real uvicorn server in headless Chromium via Playwright.

## 3. Performance harness

`benchmarks/perf_baseline.py` ran successfully and produced the measurements in
`docs/SNMK_PERFORMANCE_BASELINE.md` (startup, 8 API endpoints, 5 report formats
at 5 dataset sizes, HTML memory, 6 database queries with query plans).

## 4. Test categories covered by the suite

Unit, API/integration (FastAPI TestClient), authentication/RBAC, scope
governance, database/persistence, evidence integrity, vulnerability validation,
MAP intelligence, forensics and cases, agent registry execution, AI provider
contracts with mocks, report engines, native scanner, PCAP service, crypto
service, observability, and frontend static/navigation acceptance.

## 5. Failed tests

None in any completed run. One harness query in the performance script was
written against a non-existent column (`agent_tasks.created_at`); that was a
benchmark bug, corrected in the documentation, not an application failure.

## 6. Not covered

- Live AI provider calls (no credentials).
- External scanner execution beyond installed binaries.
- Docker/Linux/macOS runtime on this host (CI covers them).
- MySQL mirror.
- Load/stress testing under concurrent users.
- Full click-through of every UI control.
