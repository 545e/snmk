# SNMK Production Readiness Report

Date: 2026-12-11 (UTC)
Branch: audit/2026-12-11-vapt-verification
Repository: https://github.com/545e/snmk.git
Evidence tags: [EXECUTED TEST] [SOURCE INSPECTION] [FIXTURE] [LIVE AUTHORIZED] [NOT VERIFIED]

## Decision: CONDITIONAL GO

The changes on this branch are tested, additive and low-risk: a new verification module,
benchmark harness and fixtures, an evidence manifest tool, stricter AI output schemas, a
stronger finding fingerprint and honesty fixes in log/report wording. All targeted suites
pass and the full baseline is green [EXECUTED TEST].

It is NOT a full GO for the master audit because several required capabilities remain
unverified: live authenticated end-to-end testing, IDOR/authentication benchmarks, automatic
evidence-manifest integration, API/dashboard reconciliation for more than one assessment, and
the remaining Snyk triage. [NOT VERIFIED]

## A-P summary
- A Architecture: mapped (docs/AUDIT_ARCHITECTURE_MAP.md) [SOURCE INSPECTION]
- B Root causes: overclaiming summaries, unvalidated AI output, weak fingerprint, blocking inventory,
  3.10 dependency pin [EXECUTED TEST / SOURCE INSPECTION]
- C Files modified: core/finding_verification.py, core/ai_output_schema.py, core/llm_client.py,
  core/assessment_comparison.py, core/snort_engine.py, core/sca_engine.py, core/app_security.py,
  core/data_management.py, core/cyber_export.py, core/universal_scanner.py,
  core/tool_dependency_manager.py, core/network/pcap_forensics.py, agents/exploit_validator_agent.py,
  agents/orchestrator.py, reports/generator.py, web/sca_api.py, web/metadata_api.py,
  web/forensics_api.py, services/pcap_service/main.py, requirements.txt, setup.py,
  benchmarks/vapt_benchmark.py, tools/evidence_manifest.py, AUDIT_LEDGER.md, docs/AUDIT_ARCHITECTURE_MAP.md
- D Defects fixed: see report 1
- E Detection improvements: verification states, schema-validated AI, v2 fingerprint
- F FP benchmark: benchmark overall precision 1.0; Snyk 130 -> 121 verified
- G TP benchmark: 6 genuine cases detected (one per wired class)
- H FN results: 0 in the wired classes; 4 classes unexecuted (not claimed)
- I Evidence integrity: SHA-256 manifest verified on real evidence
- J Network verification: port states preserved; one assessment reconciled
- K Backend/frontend: backend suites pass; frontend not re-tested live [NOT VERIFIED]
- L Report exports: HTML generator escaping inspected; all formats not cross-checked yet [NOT VERIFIED]
- M Security/performance: Snyk-driven fixes; 77 s orchestrator delay removed
- N Unresolved: pipeline reconciliation breadth, evidence manifest integration, remaining triage
- O Tests not executed: IDOR/auth/command_injection/dependencies benchmarks; live UI tests
- P Decision: CONDITIONAL GO
