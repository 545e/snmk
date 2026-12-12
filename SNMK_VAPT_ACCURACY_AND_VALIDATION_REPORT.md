# SNMK VAPT Accuracy and Validation Report

Date: 2026-12-11 (UTC)
Branch: audit/2026-12-11-vapt-verification
Repository: https://github.com/545e/snmk.git
Evidence tags: [EXECUTED TEST] [SOURCE INSPECTION] [FIXTURE] [LIVE AUTHORIZED] [NOT VERIFIED]

## Verification engine (new)
core/finding_verification.py - seven canonical states (CONFIRMED, POTENTIAL, INCONCLUSIVE,
FALSE_POSITIVE, FIXED_VERIFIED, ACCEPTED_RISK, NOT_TESTED), explicit transitions, evidence
requirements, immutable history. Timeouts/missing scanners/failed auth can never become
FALSE_POSITIVE. 16 tests [EXECUTED TEST].

## Ground-truth benchmark
benchmarks/vapt_benchmark.py with labelled fixtures (vulnerable / secure / mitigated /
inconclusive) for six classes:

| Class | Detector | Precision | Recall |
|---|---|---|---|
| sqli | SQLiEngine.detect_db_engine | 1.0 | 1.0 |
| xss | InjectionSuite.audit_xss (local fixture server) | 1.0 | 1.0 |
| ssrf | scope_policy.validate_target (resolved IPs) | 1.0 | 1.0 |
| path_traversal | safe_resolve_path | 1.0 | 1.0 |
| secrets | JavaScriptSecretScanner | 1.0 | 1.0 |
| network | parse_nmap_xml (state preservation) | 1.0 | 1.0 |

Overall: TP=6 FP=0 TN=12 FN=0; 6 inconclusive cases counted separately [EXECUTED TEST].

## Not tested
command_injection, dependencies, idor, authentication - they need a live application with
multiple accounts, a non-existent detector, or external advisory data. Documented in
benchmarks/vapt_fixtures/README.md instead of being faked. [NOT VERIFIED]
