# SNMK Cybersecurity Tool Integration Report

**Date:** 2026-11-28

## 1. Tool availability (actually checked on this host)

| Tool | Version / status |
|---|---|
| Nmap | **NOT INSTALLED** (PATH and standard Windows paths checked) |
| gitleaks | `tools/bin/gitleaks.exe` v8.30.1 — executed successfully |
| bandit | `tools/bin/bandit.exe` 1.7.10 — version verified |
| semgrep | `tools/bin/semgrep.exe` 1.186.0 — version verified |
| trivy | `tools/bin/trivy.exe` 0.76.2 — version verified |
| nuclei | `tools/bin/nuclei.exe` v3.11.1 — version verified |
| Native scanner | `tools/bin/snmk_fast_scan.exe` present; suite skips gracefully when unavailable |
| sqlmap | `tools/bin/sqlmap.exe` present |

No new tool was installed. Nmap's absence is reported honestly by the engine with an installation guide.

## 2. Nmap integration (primary change)

- Discovery: `-Pn -n -sT -p- -T3 --reason -oX <evidence>` (opt-in `-sS`, separate `-sU` for UDP).
- Service detection: dynamically generated `-sV --version-light -p <discovered ports>` phase, batched ≤200 ports.
- Structured parsing: state, reason, reason_ttl, service, product, version, extrainfo, CPE, confidence, host metadata, extraports, runstats.
- Evidence: raw XML preserved under `data/scan_evidence/<scan_id>/`.
- Process safety: argv arrays, validated specs, bounded timeout/retries, explicit exit codes, stderr capture, termination on timeout/cancel.

## 3. Other engines (unchanged)

- ReconAgent / native C++ scanner remain as fast fallback; their short timeouts are no longer authoritative for the dashboard when Nmap is available.
- Nuclei/ZAP/SQLmap/Nikto/TShark integrations retained; no intrusive tool execution was performed in this audit.
- LLM providers were not called; no paid API usage occurred.

## 4. Verification

- Fixture subprocess through the real engine: discovery + service XML parsed, evidence files created, ports merged without loss (26 tests passed).
- Existing `test_scanner_integrations.py`: 9 passed.

## 5. Installation guidance (documentation only)

- Windows: `choco install nmap` or installer from nmap.org; optionally set `SNMK_NMAP_BINARY` to `C:\Program Files\Nmap\nmap.exe`.
- Debian/Ubuntu: `apt install nmap`; macOS: `brew install nmap`.
- Re-run `python -m pytest tests/test_nmap_pipeline.py -q` and the lab pipeline verification after installation.
