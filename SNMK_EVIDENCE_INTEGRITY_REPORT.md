# SNMK Evidence Integrity Report

Date: 2026-12-11 (UTC)
Branch: audit/2026-12-11-vapt-verification
Repository: https://github.com/545e/snmk.git
Evidence tags: [EXECUTED TEST] [SOURCE INSPECTION] [FIXTURE] [LIVE AUTHORIZED] [NOT VERIFIED]

## New tool
tools/evidence_manifest.py - generates and verifies a SHA-256 manifest for an assessment
evidence directory (relative path, size, digest, UTC timestamp; symlinks skipped; manifest
excluded from itself; deterministic order). Verify distinguishes OK / CHANGED / MISSING / EXTRA
with exit code 1 on any mismatch. 6 tests [EXECUTED TEST].

## Real evidence verified [LIVE AUTHORIZED, read-only]
E:\SNMK\data\scan_evidence\scan_5b14e06301 -> 2 files (raw Nmap discovery + services XML),
2 OK, 0 problems. The manifest was written to a temp location, not into the evidence folder.

## Not done yet
Automatic manifest creation at the end of every assessment (pipeline integration) is still TODO
in the ledger.
