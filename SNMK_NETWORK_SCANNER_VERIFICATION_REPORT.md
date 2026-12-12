# SNMK Network Scanner Verification Report

Date: 2026-12-11 (UTC)
Branch: audit/2026-12-11-vapt-verification
Repository: https://github.com/545e/snmk.git
Evidence tags: [EXECUTED TEST] [SOURCE INSPECTION] [FIXTURE] [LIVE AUTHORIZED] [NOT VERIFIED]

## Port-state preservation [EXECUTED TEST]
Benchmark class 'network' parses real Nmap XML through core.nmap_scan_engine.parse_nmap_xml:
- OPEN|FILTERED stays OPEN|FILTERED (never collapsed to OPEN)
- OPEN / CLOSED / FILTERED preserved exactly
- Malformed XML -> inconclusive
Precision 1.0, recall 1.0 in the harness.

## Raw-to-persisted reconciliation [LIVE AUTHORIZED, read-only]
Assessment scan_5b14e06301:
- raw scan_results 'nmap_ports': 2 ports, both state=open
- Nmap command recorded in the evidence (C:\Program Files (x86)\Nmap\nmap.EXE ... -oX E:\SNMK\data\scan_evidence\...)
- evidence folder: discovery + services XML present, SHA-256 verified

## Limitations [NOT VERIFIED]
- The API and dashboard layers were not re-read for this assessment (no authenticated API access in this session).
- Only one assessment was reconciled; a broader sample is pending.
