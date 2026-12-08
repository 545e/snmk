# SNMK QA & Test Execution Report

**Date:** 2026-11-28  
**Environment:** Windows 11, Python 3.12.10, pytest 9.2.0, Node available for JS harness checks.

## 1. Executed test runs

| Run | Command | Result |
|---|---|---|
| Scanner/pipeline regression | `python -m pytest tests/test_nmap_pipeline.py -q` | **26 passed in 22.68 s** |
| Related existing suites | `python -m pytest tests/test_scanner_integrations.py tests/test_api_and_dashboard.py tests/test_scope_policy.py tests/test_persistent_store.py tests/test_native_scanner.py -q` | **42 passed in 45.37 s** (1 pre-existing Starlette/httpx deprecation warning) |
| Full suite | `python -m pytest -q` | **632 passed in 533.64 s (0:08:53)**, 1 pre-existing deprecation warning — log: `reports/pytest_full_suite_20261128.log` |
| Syntax | `python -m py_compile` on all modified Python files; `node --check web/static/app.js` | PASS |
| Browser verification | `python -m pytest tests/test_nmap_dashboard_browser.py -q` (headless Chromium, real shipped JS) | **2 passed in 2.80 s** |
| Pipeline fixture | 5-stage reconciliation (`6 = 6 = 6 = 6 = 6` unique records from 7 raw observations) | PASS |

No test result in this report is claimed without execution.

## 2. Coverage of the required regression scenarios

| Requirement | Test |
|---|---|
| All open ports parsed | `test_fixture_open_ports_exactly_three`, `test_original_missing_port_bug_regression` |
| Closed not shown as open | `test_closed_and_filtered_are_never_reported_open` |
| Filtered classified correctly | same |
| Unknown service visible | `test_unknown_service_remains_visible` |
| Duplicates removed | `test_duplicate_records_removed` |
| TCP/UDP distinguishable | `test_udp_separated_and_open_filtered_not_confirmed` |
| API returns every record | `test_api_returns_every_valid_record` |
| DB stores every record | `test_database_stores_every_valid_record` |
| Frontend displays every record | `test_dashboard_renders_every_api_record` (actual shipped `app.js` function, via Node) |
| Failed scan not completed | `test_engine_reports_failure_without_fabricating_results` |
| Partial scan not completed | `test_engine_partial_scan_not_marked_complete`, `test_engine_service_failure_keeps_open_ports` |
| Timeouts | `test_engine_timeout_not_marked_complete` |
| XML errors reported | `test_malformed_and_empty_xml_reported` |
| Cancellation | `test_engine_cancellation` |
| Historical scans accessible | `test_historical_scan_records_remain_accessible` |

## 3. Browser / platform testing

- `node --check` verified the modified JavaScript syntax.
- The dashboard renderer was exercised by executing the real `atNormalizePortRows()` function from `web/static/app.js` against actual API JSON (26-test suite).
- Full Playwright/Selenium cross-browser runs were **not executed** in this environment.
- Cross-platform CI for Windows/Linux/macOS is recommended but was not run here.

## 4. Known limitations

- Live Nmap execution was not possible (binary absent); all scanner tests use a local fixture executable that writes synthetic Nmap XML.
- The authorized lab host `192.168.56.10` did not answer TCP connects at audit time.
- SonarQube server analysis and Sonar Quality Gate were not executed.
