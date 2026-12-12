# AUDIT_LEDGER - SNMK Engineering & VAPT Accuracy Audit

Started: 2026-12-11T10:54:58Z

## Baseline

| Field | Value |
|---|---|
| Repository | https://github.com/545e/snmk.git |
| Working checkout | local clone (temp workspace on this PC) |
| Branch | main |
| HEAD | 103ac232945f671143fd80f3bd59a616087884d7 |
| Working tree | clean at baseline |
| OS | Windows NT 10.0.26200 (Windows 11) |
| Python | 3.12.10 |
| Node.js / npm | v26.13.0 / 11.20.0 |
| Git | 2.56.0.windows.2 |
| Database | SQLite (WAL) - `swa_data.db`, `snmk_evidence.db` |
| Test config | `pytest.ini`, `conftest.py` |
| Baseline test run | started 2026-12-11, full `python -m pytest -q`, log: `baseline_pytest.log` |

### Pre-existing failures observed before any change (from earlier runs on untouched main)

- `tests/test_api_and_dashboard.py::TestApiAndDashboard::test_05_scan_status_and_cancellation`
- `tests/test_plugin_system.py::TestPluginSystem::test_10_chromium_renders_plugin_dashboard_and_escapes_html`
- Collection errors: `tests/test_nmap_dashboard_browser.py`, `tests/test_nmap_pipeline.py`, `tests/test_report_engine.py` (missing `defusedxml` in this environment)

These are **pre-existing** and must never be reported as regressions.

### Baseline full-suite result (2026-12-11, after installing the missing `defusedxml` requirement locally)

`python -m pytest -q` -> **1018 passed, 3 skipped, 0 failed** in 732.07 s [EXECUTED TEST]

The two failures listed above did not reproduce in the clean full run: they are
environment-dependent/flaky, not consistent defects. They remain recorded so that a
future recurrence is compared against this baseline.

### Tool availability (this environment)

| Tool | State |
|---|---|
| Snyk CLI | installed (1.1309.1), authenticated |
| GitHub CLI | installed, NOT authenticated |
| CodeQL CLI | not installed |
| Ghidra / Hopper / IDA | not installed |
| REA (npm package) | installed, registered for OpenCode |
| REA (source checkout) | built + linked |

### Known verified facts carried into this audit

- GitHub Code scanning (CodeQL): 0 open alerts (was 51).
- Snyk Code: 130 -> 121 findings across verified batches (latest local scan count).
- CI: Python 3.10 job was failing on untouched main (fastapi pin needs Python >= 3.11); fixed with environment markers, CI verified green.
- Orchestrator: cold-cache tool inventory (~77 s) no longer blocks the recon phase start.

## Ledger

| ID | Priority | Problem | Status | Evidence | Files |
|---|---|---|---|---|---|
| SNMK-001 | P0 | Central finding-verification states not yet audited end-to-end | FIXED | `core/finding_verification.py` + 16 passing tests (states, transitions, evidence requirements, scan-outcome mapping); registration of every agent through it still TODO | core/finding_verification.py, tests/test_finding_verification.py |
| SNMK-002 | P0 | VAPT detection accuracy per vulnerability class not yet benchmarked | IN PROGRESS | `benchmarks/vapt_benchmark.py` + fixtures for sqli, xss, ssrf, path_traversal, secrets and network - overall TP=6 FP=0 TN=12 FN=0, precision=1.0 recall=1.0 [EXECUTED TEST] [EXECUTED TEST]; command_injection, dependencies, idor and authentication remain NOT TESTED (need live apps/accounts or advisory data - see benchmarks/vapt_fixtures/README.md) | benchmarks/vapt_benchmark.py, benchmarks/vapt_fixtures/, tests/test_vapt_benchmark.py |
| SNMK-003 | P1 | Network port-state pipeline (raw -> export) not yet reconciled | TODO | baseline | TBD |
| SNMK-004 | P1 | Evidence integrity manifest not yet verified | FIXED (tool) | tools/evidence_manifest.py + 6 tests [EXECUTED TEST]; verified on live evidence of scan_5b14e06301: 2 files, 2 OK, 0 problems [LIVE AUTHORIZED]; automatic manifest written after every Nmap evidence capture (core/nmap_scan_engine._write_evidence_manifest, tested) | tools/evidence_manifest.py, tests/test_evidence_manifest.py |
| SNMK-005 | P2 | Snyk triage: ~121 remaining findings, many analyzer limitations/test fixtures | IN PROGRESS | local Snyk scans attached to session | various |
| SNMK-006 | P2 | AI guardrails / dedup / risk scoring audit | FIXED | AI output schema-validated (9 tests) [EXECUTED TEST]; finding fingerprint v2 includes parameter/method/asset (7 comparison tests) [EXECUTED TEST]; severity/confidence/validation are separate model fields [SOURCE INSPECTION] | core/ai_output_schema.py, core/llm_client.py, core/assessment_comparison.py, tests/test_ai_output_schema.py, tests/test_assessment_comparison.py |
| SNMK-007 | P0 | Validation summaries claimed confirmed/verified for heuristically classified findings (live scan_5b14e06301: 4 findings with verified=0, log said 'Found 4 verified vulnerabilities') | FIXED | [LIVE AUTHORIZED] DB read of the running installation + [EXECUTED TEST] tests/test_validation_summary.py | agents/exploit_validator_agent.py, agents/orchestrator.py, reports/generator.py |

Status values: TODO / IN PROGRESS / FIXED / VERIFIED / NOT TESTED / REJECTED

## Rules of this audit

- No claim without a tag: [EXECUTED TEST] [SOURCE INSPECTION] [FIXTURE] [LIVE AUTHORIZED] [NOT VERIFIED]
- Pre-existing failures are baseline, not regressions.
- No destructive changes, migrations or dependency upgrades without approval.
- Verified batches only: fix -> targeted tests -> commit -> push.
| SNMK-008 | P2 | Native (C++) acceleration | NOT TESTED | secret scan baseline 1.15 MB/s [EXECUTED TEST]; MinGW 16.2 + CMake installed, fast_scanner now builds statically and runs standalone in tools/bin (previously no binary existed) [EXECUTED TEST]; A/B port-scan benchmark: C++ 261 ms vs Python 221 ms = 0.85x, same open ports - NO speedup for this workload; a real win needs a DFA regex engine, not more sockets | benchmarks/secret_scan_perf.py, benchmarks/native_port_scan_perf.py, native/build.bat |


