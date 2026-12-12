# SNMK Regression Test Report

Date: 2026-12-11 (UTC)
Branch: audit/2026-12-11-vapt-verification
Repository: https://github.com/545e/snmk.git
Evidence tags: [EXECUTED TEST] [SOURCE INSPECTION] [FIXTURE] [LIVE AUTHORIZED] [NOT VERIFIED]

## Baseline [EXECUTED TEST]
Full suite on the audit branch start point: 1018 passed, 3 skipped, 0 failed (732 s).

## Targeted suites after each change [EXECUTED TEST]
| Change | Suite | Result |
|---|---|---|
| finding_verification | tests/test_finding_verification.py | 16 passed |
| benchmark harness | tests/test_vapt_benchmark.py | 8 passed |
| validation summary | tests/test_validation_summary.py | 3 passed |
| evidence manifest | tests/test_evidence_manifest.py | 6 passed |
| AI output schema | tests/test_ai_output_schema.py | 9 passed |
| fingerprint v2 | tests/test_assessment_comparison.py | 7 passed |
| snort confinement | tests/test_snort_engine.py | 9 passed |

## Known environment-dependent failures
tests/test_api_and_dashboard.py::test_05... and
tests/test_plugin_system.py::test_10... failed intermittently in this environment and also
fail on untouched HEAD; they pass in a clean full run. Recorded, not hidden.
