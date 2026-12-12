# SNMK Integration Status

**Date:** 2026-12-12 · **Branch:** `main` · **Host:** Windows 11, Python 3.12 (venv)

Status vocabulary follows the project rules: an integration is only
**Connected** when a live call succeeded in this environment. A binary on disk
is at most **Installed**; an adapter that exists in code but was never called
live is **Available (not verified)**. Nothing here is marked connected from
package or file presence alone.

## 1. External security tool binaries

Evidence: `ScannerIntegrations.get_tool_inventory()` executed on this host.
`HEALTHY` now requires a successful version probe (see section 7).

| Tool | State | Version evidence |
|---|---|---|
| Nmap | Installed / Healthy | `Nmap version 7.80` |
| Nuclei | Installed / Healthy | `Nuclei Engine Version: v3.11.1` |
| SQLmap | Installed / Healthy | `1.8.11#pip` |
| Semgrep | Installed / Healthy | `1.186.0` |
| Bandit | Installed / Healthy | `bandit 1.7.10` |
| Trivy | Installed / Healthy | `Version: 0.76.2` |
| Gitleaks | Installed / Healthy | `8.30.1` |
| REA | Installed / Healthy | `7.0.0` |
| Microsoft Defender | Installed / Healthy | `1.465.39.0` |
| SNMK C++ fast scanner | Installed / Healthy | `v2.3.0 (C++17 Native Acceleration)` |
| SWA native engines | Built-in / Healthy | `2.2.0-Enterprise` |
| OWASP ZAP | Not installed | — |
| Nikto | Not installed | — |
| TShark | Not installed | — |
| ClamAV | Not installed | — |
| Wazuh agent | Not installed | — |

No live scan was run against an external target in this session; scan
execution is covered by the automated suites (`tests/test_nmap_pipeline.py`,
`tests/test_universal_scanner.py`, …) which pass.

## 2. Integration providers (credentials-based)

23 adapters are implemented under `core/integrations/`:

- **Threat intelligence (8):** VirusTotal, AbuseIPDB, Shodan, Censys,
  AlienVault OTX, URLhaus, CISA KEV, FIRST EPSS.
- **Security platforms (7):** Wazuh, Splunk, Elastic Security, Microsoft
  Sentinel, CrowdStrike, DefectDojo, Tenable.
- **AI providers (5):** OpenAI, Anthropic, Gemini, OpenRouter, Ollama.
- **Cloud (3):** AWS, Azure, GCP.

All are **Available (not verified)**: no provider credentials are configured in
this environment, so no live authentication probe was performed. The adapters,
credential encryption and connection-test code paths are covered by
`tests/test_integrations_and_ai_models.py` (passing). Do not interpret this as a
confirmed live connection.

## 3. Network MAP

- Backend: `web/network_api.py` exposes interfaces, capture start/stop,
  packet list/detail, PCAP upload, flows, devices, discovery, DNS, route
  analysis, BGP, Wi-Fi, speed test, origin/threat investigation and reports.
- Frontend: `web/static/map.js`.
- Frontend → backend calls: 0 broken (regenerated dependency map).
- Tests: `tests/test_map_intelligence.py` (17 passed), and packet-engine
  coverage in the full suite.
- Live packet capture requires elevated privileges and a network interface;
  not exercised in this session → **Partial**.

## 4. Digital forensics

- Backend: `web/forensics_api.py`, `web/forensic_api.py`,
  `core/digital_forensics.py`, `core/forensics_engine.py`,
  `core/forensic_cases.py`, `web/evidence_api.py`.
- Evidence integrity: SHA-256 manifests with OK / CHANGED / MISSING / EXTRA
  verification.
- Tests: `tests/test_digital_forensics.py`, `tests/test_forensic_cases.py`
  (passing).
- Volatility 3, Autopsy, Sleuth Kit, YARA, ExifTool, binwalk, Plaso and similar
  external forensic binaries are **not installed** on this host → their
  execution is **Not verified**.

## 5. AI and agents

- Agent registry: 94 agents across 6 tiers, all registered and available
  (`GET /api/agents/summary`).
- AI providers: **Not configured** (no API keys). Agent execution that does
  not require an LLM works deterministically; LLM-backed reasoning is
  **Not verified**.
- No AI result is ever presented as a confirmed vulnerability without
  deterministic validation (enforced by the finding lifecycle).

## 6. Persistence, export, deploy

| Area | Status | Evidence |
|---|---|---|
| SQLite WAL database | Connected | 79 tables in `swa_data.db` |
| MySQL mirror | Not configured | `SWA_DB_BACKEND` unset |
| Cyber Export (SARIF/HTML/PDF/JSON/CSV/MD) | Available | `tests/test_report_engine.py` passing |
| Cyber Test | Available | `core/cyber_test.py`, covered by suite |
| Cyber Deploy checklist | Available | `tests/test_cyber_deploy.py` passing |
| Docker / Compose | Not verified | Docker not available on this host |
| Linux / macOS runtime | Not verified | Windows host only |
| CI workflows | Not run here | GitHub Actions execute on push |

## 7. Defects found and fixed in this pass

1. **Tool health reported `HEALTHY` from file presence alone**
   (`core/scanner_integrations.py`). `tools/bin/sqlmap.exe` and
   `tools/bin/semgrep.exe` were broken 106 KB shims that exit 1 with no output,
   yet were shown as healthy. Fixed: `_find_binary` now probes candidates and
   prefers a working executable; `_get_version` reads stderr and strips ANSI;
   the inventory downgrades `HEALTHY` to `UNVERIFIED` when no version evidence
   exists; the health check no longer fabricates a `2.3.0` version for external
   tools.
2. **Hardcoded agent count** (`core/agent_registry.py`,
   `web/server.py`, `agents/orchestrator.py`). `execute_all_85_agents` is now
   `execute_all_agents` (old name kept as a deprecated alias), and the
   scan summary derives tool/agent counts from the actual run.
3. **SOC posture masked historical findings** (`web/enterprise_api.py`).
   `GET /api/posture` without a `scan_id` scored only the latest scan, so an
   empty recent scan displayed grade A while 98 CRITICAL findings were stored.
   It now aggregates every persisted finding by default (scope
   `all_persisted_findings`) and stays scan-scoped when a `scan_id` is given.
   The same endpoint reported a hardcoded `active_agents_count=85`; it now reads
   the runtime registry.
4. **Health check could report HEALTHY with no output**
   (`core/scanner_integrations.py`). `run_tool_health_check` used the literal
   `"Active"` as the version when a tool produced no output. It now reads
   stdout+stderr, strips ANSI, and returns `UNVERIFIED` when there is no
   evidence.
