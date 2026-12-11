# SNMK False-Positive Analysis Report

Date: 2026-12-11 (UTC)
Branch: audit/2026-12-11-vapt-verification
Repository: https://github.com/545e/snmk.git
Evidence tags: [EXECUTED TEST] [SOURCE INSPECTION] [FIXTURE] [LIVE AUTHORIZED] [NOT VERIFIED]

## Static analysis triage (Snyk Code, authenticated CLI) [EXECUTED TEST]
130 findings at first full scan -> 121 after verified fixes (each step re-scanned locally).

## Documented false-positive groups
| Group | Count | Reason |
|---|---|---|
| Hardcoded secrets in tests/ | 29 | Fake fixtures used to test the scanners |
| Hardcoded password/credential in tests | 6 | Test data |
| Canary token (llm_security_testing) | 1 | Synthetic prompt-injection canary |
| JWT regex (owasp_plugins) | 1 | Regex pattern, not a key |
| Path notes in app_security | 3 | The sanitizer itself is flagged |
| Command injection on argv-only subprocess | ~14 | No shell; confined paths |
| XSS notes in tests | 2 | Test files |

## Fixes that reduced real findings
- SCA API boundary confinement (3 path errors closed)
- Static SQL text in exports (SQL injection closed)
- PCAP upload destination rebuilt under the job directory (1 path error closed)
- Metadata and forensics API guards (1 path error closed)
- Archive extraction sinks removed (2 Tar Slip closed), DOM XSS (1 closed)

## Limits
Snyk's taint model does not accept every valid guard; remaining findings are triaged, not
mass-suppressed. No scanner was disabled to improve precision.
