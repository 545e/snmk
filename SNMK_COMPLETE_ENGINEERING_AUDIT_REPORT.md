# SNMK Complete Engineering Audit Report

Date: 2026-12-11 (UTC)
Branch: audit/2026-12-11-vapt-verification
Repository: https://github.com/545e/snmk.git
Evidence tags: [EXECUTED TEST] [SOURCE INSPECTION] [FIXTURE] [LIVE AUTHORIZED] [NOT VERIFIED]

## Scope
Existing SNMK repository, audited in verified batches on a separate working copy.
The owner's live installation (E:\SNMK) was read only (database and logs) - never modified.

## Baseline [EXECUTED TEST]
`python -m pytest -q` -> 1018 passed, 3 skipped, 0 failed (732 s).
Two earlier environment-dependent failures did not reproduce; they are recorded in AUDIT_LEDGER.md.

## Architecture [SOURCE INSPECTION]
See docs/AUDIT_ARCHITECTURE_MAP.md: UI -> FastAPI -> auth/RBAC -> scope -> orchestrator ->
agents/scanners -> persistence -> events -> dashboard -> report export.

## Genuine defects found and fixed
1. Validation overclaim: heuristic classifications logged and reported as verified vulnerabilities
   (evidence: live DB of scan_5b14e06301 - 4 findings with verified=0). Fixed in exploit_validator_agent,
   orchestrator and report generator, with regression tests.
2. Unvalidated AI output: model JSON was trusted for CVSS/verified fields. Fixed with strict pydantic
   schemas and default-deny fallback.
3. Merged distinct findings: fingerprint ignored parameter, method and asset. Fixed (v2 identity).
4. Cold-cache tool inventory delayed the recon phase by ~77 s. Fixed (concurrent execution).
5. Python 3.10 CI job could not install dependencies (fastapi pin requires >= 3.11). Fixed with
   environment markers; CI verified green.

## Limitations
- No live authenticated testing of the running application was performed in this branch.
- No database migrations were made.
- Some reports/tests need external tools not installed here (recorded per test).
