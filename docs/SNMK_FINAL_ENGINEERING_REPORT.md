# SNMK Final Engineering Report

**Date:** 2026-12-12 · **Repository:** `E:\SNMK` · **Branch:** `main`
**Environment:** Windows 11, Python 3.12 venv, Node available for JS syntax checks

This report covers the work performed in this pass. It deliberately separates
what was **verified**, what was **fixed**, and what was **not done**. Earlier
reports in `docs/reports/` are historical snapshots and are not treated as
current truth.

---

## A. Original architecture assessment

The repository is a mature FastAPI + vanilla-JS application, not a stub:

- 253 FastAPI route objects (554 method/path pairs), 0 broken frontend calls.
- 79 SQLite tables in WAL mode (`swa_data.db`).
- 94 agents in 6 tiers, registry-driven.
- 34 in-process tool adapters, 16 external-binary integrations, 23 provider
  adapters, 10 plugins.
- ~199,500 Python LOC (515 files) and ~67,600 JS LOC (33 files), excluding the
  virtualenv.
- Architecture, layering and module map: `docs/SNMK_COMPLETE_ARCHITECTURE.md`.

The platform already implements the Network MAP, digital forensics, finding
lifecycle/verification states, agent registry, AI provider adapters, encrypted
credential storage, DSA-based dependency ordering and attack-path structures.

## B. Existing tool inventory

Full evidence-based inventory: `docs/SNMK_TOOL_INVENTORY.md`.

- Installed and version-verified on this host: Nmap, Nuclei, SQLmap, Semgrep,
  Bandit, Trivy, Gitleaks, REA, Microsoft Defender, the native C++ scanner and
  the built-in native engines.
- Not installed: OWASP ZAP, Nikto, TShark, ClamAV, Wazuh agent.
- 23 credential-based provider adapters are available but unverified because
  no credentials exist in this environment.
- Not integrated at all (despite being named in the platform brief): Masscan,
  OpenVAS/Greenbone, Grype, Checkov, Zeek, YARA, Volatility 3, Sleuth Kit,
  Plaso, Bulk Extractor, Binwalk, Foremost, TestDisk, MISP, OpenCTI, and others.

## C. Existing feature verification

| Feature | Evidence |
|---|---|
| Full test suite | 902 passed, 0 failed (baseline, before changes) |
| Network MAP | Live API returned real host data: hostname, Wi-Fi interface, local IPv4, gateway, DNS servers, 8 interfaces, Npcap driver detected, 2 discovered devices with vendor and open port 8000 |
| Agent registry | `GET /api/agents/summary` → 94 agents, 6 tiers |
| Tool status | `GET /api/tools/status` → honest per-tool state |
| Health/readiness | `/health` 200 with WAL database healthy; `/ready` 200 |
| System status | 8 healthy components, 2 not configured |
| Database | 79 tables, WAL, integrity ok |
| Frontend | `node --check` passes on all 4 main JS files |

## D. Defects discovered

1. **Tool health was inferred from file presence.** `tools/bin/sqlmap.exe` and
   `tools/bin/semgrep.exe` were broken 106 KB shims (exit 1, no output) yet the
   inventory displayed them as `HEALTHY`. Nuclei's version was never detected
   because the probe used `-version` and read only stdout.
2. **`run_tool_health_check` fabricated a version.** When a tool produced no
   output it reported `HEALTHY` with version `"Active"`.
3. **Hardcoded agent count (85).** Present in the registry method name, the
   scan summary, the orchestrator call site and the enterprise context API,
   while the registry reports 94.
4. **SOC posture masked historical findings.** `GET /api/posture` without a
   `scan_id` scored only the latest scan; the latest scan had 0 findings, so
   the dashboard showed grade A (100/100) while the database held 98 CRITICAL,
   91 HIGH, 152 MEDIUM, 589 LOW and 367 INFO findings.

## E. Defects fixed

| # | Fix | Files |
|---|---|---|
| 1 | `_find_binary` probes candidates and prefers a working executable; `_get_version` reads stdout+stderr, strips ANSI, 5 s timeout; inventory downgrades `HEALTHY`→`UNVERIFIED` without version evidence; nuclei uses `--version` | `core/scanner_integrations.py` |
| 2 | Health check returns `UNVERIFIED` (no fabricated version) when there is no output; reads stderr and return code | `core/scanner_integrations.py` |
| 3 | `execute_all_agents` is the canonical API (registry-driven); `execute_all_85_agents` kept as a deprecated alias; callers and scan summary updated; `active_agents_count` read from the registry | `core/agent_registry.py`, `agents/orchestrator.py`, `web/server.py`, `web/enterprise_api.py` |
| 4 | `/api/posture` aggregates all persisted findings by default, returns an explicit `scope`, and stays scan-scoped when `scan_id` is supplied | `web/enterprise_api.py` |
| 5 | Runtime version aligned with setup.py/package metadata/README (`core/version.py` was the stale 2.3.0 outlier), with a drift-guard test | `core/version.py`, `tests/test_honesty_regressions.py` |

Regression tests: `tests/test_honesty_regressions.py` (5 tests).

## F. New features implemented

None were added in this pass. The work focused on correcting dishonest states
and verifying existing functionality; adding new scanners or modules without
real operational need would contradict the project's own rules.

## G. Network intelligence implementation

Already present: `web/network_api.py` (interfaces, capture, packets, PCAP
upload, flows, devices, discovery, DNS, route analysis, BGP, Wi-Fi, speed test,
origin/threat investigation, reports), `core/network/packet_engine.py`,
`web/static/map.js`. Verified live against the running server; 17 map tests
pass.

**Real-browser verification:** `tests/e2e_map_browser_test.py` was executed with
Playwright + Chromium against a local server. All 16 checks passed
(`page_load`, `map_nav_button`, `view_map_active`, `12_cards_data`,
`wireshark_packet_analyzer`, `traffic_flows`, `network_origin`,
`geolocation_coordinates`, `device_discovery`, `network_topology`,
`dns_intelligence`, `wifi_intelligence`, `performance_speed`,
`ai_investigation`, `reports_export`, `back_to_dashboard`), exit code 0, with
13 screenshots captured. DNS returned 30 records, Wi-Fi reported the host SSID,
and the report export produced a 20 KB JSON preview. The log contains one
benign asyncio proactor `ConnectionResetError` during server shutdown, after the
tests completed.

Live packet capture was not exercised (requires privileges).

## H. Digital forensics implementation

Already present: `core/digital_forensics.py`, `core/forensics_engine.py`,
`core/forensic_cases.py`, `web/forensics_api.py`, `web/forensic_api.py`,
`web/evidence_api.py`, with SHA-256 evidence manifests and case management.
Tests `test_digital_forensics.py` and `test_forensic_cases.py` pass. External
forensic binaries (Volatility, Sleuth Kit, YARA, binwalk, …) are not installed.

## I. AI and agent improvements

- The agent count is now registry-driven everywhere (fix 3).
- AI providers are **not configured** in this environment; no live LLM call was
  made and none is claimed. All 5 AI adapters remain unverified.

## J. DSA implementation

Verified in real workflows, not a demo page:

- Dependency-graph cycle detection via 3-colour DFS and Kahn topological sort
  (`core/tool_dependency_manager.py`), used for install ordering.
- BFS crawl queue with `collections.deque` (`core/web_crawler.py`).
- Packet flow aggregation and attack-path/kill-chain graph structures
  (`core/network/packet_engine.py`, `core/kill_chain/`).

## K. Vulnerability validation improvements

The finding lifecycle already supports explicit verification states
(`NEEDS_VALIDATION`, `CONFIRMED`, `FALSE_POSITIVE`, `LIKELY_FALSE_POSITIVE`, …),
deduplication with confidence keys (`core/scoring.py`) and analyst review
(`review_false_positive`). No LLM can set a finding's verified status; the
`VERIFIED` values written by the scan pipeline come from deterministic checks
(e.g. an actual DNS lookup showing a missing DMARC record).

## L. API security improvements

No security regression was introduced. Auth remains default-on for remote
exposure with loopback development mode; the scope/SSRF guard is unchanged.
The API dependency map was regenerated (0 broken calls). See
`docs/SNMK_INTEGRATION_STATUS.md`.

## M. UI/UX improvements

No redesign was performed. The posture fix changes the data the dashboard
shows (grade now reflects persisted findings); the frontend already consumes
`score`/`grade`/`grade_color` and needed no change. JS syntax verified for all
four main bundles.

A new real-browser navigation E2E (`tests/e2e_navigation_browser_test.py`) clicks
every visible sidebar item and asserts that exactly one `.swa-view` becomes
active, that it matches `VIEW_CONTAINER_MAP`, and that no uncaught JS exception
occurs: 48 items checked, 0 failures, 0 JS errors, back-to-dashboard passed.

## N. Performance comparison

No performance claim is made. The only added cost is bounded: version probes
now have a 5 s timeout and the inventory is memoized for 60 s.

## O. Test execution results

| Run | Command | Result |
|---|---|---|
| Baseline (before changes) | `pytest -q` | **902 passed**, 0 failed, 5 warnings, 766.98 s |
| Targeted after fixes | `pytest tests/test_honesty_regressions.py tests/test_scanner_integrations.py tests/test_all_85_agents.py tests/test_auth_consistency_and_responsiveness.py tests/test_enterprise_platform.py tests/test_platform_engineering.py` | **49 passed** |
| MAP real-browser E2E | `python tests/e2e_map_browser_test.py` (Playwright + Chromium) | **16/16 checks passed**, exit 0 |
| Navigation real-browser E2E | `python tests/e2e_navigation_browser_test.py` (Playwright + Chromium) | **48/48 nav items passed**, 0 JS errors, exit 0 |
| Final full suite (after all changes) | `pytest -q` | **908 passed**, 0 failed, 5 warnings, 805.17 s |

## P. Failed and skipped tests

None in the baseline run. No test was skipped to obtain a green result.

## Q. Integration status

See `docs/SNMK_INTEGRATION_STATUS.md`. Connected in this environment: SQLite
WAL, the local API, the Network MAP host data, and 11 installed tools (with
version evidence). Not verified: credential-based providers, live AI, Docker,
Linux/macOS, MySQL.

## R. Deployment verification

The server was started with uvicorn on `127.0.0.1:8123` and 9 endpoints
returned 200 with real payloads (`/health`, `/ready`, `/api/system/status`,
`/api/agents/summary`, `/api/network/overview`, `/api/network/interfaces`,
`/api/network/flows`, `/api/network/devices`, `/api/tools/status`,
`/api/posture`). Docker and cross-platform deployment were not re-verified.

## S. Remaining limitations

- No AI provider credentials → live AI orchestration unverified.
- External scanners ZAP, Nikto, TShark, ClamAV, Wazuh not installed.
- Forensic binary toolchains not installed.
- Docker/Linux/macOS runtime not verified on this Windows host.
- Legacy `vulnerability_findings` table still coexists with `findings`.
- Pre-existing ruff findings in `web/server.py` remain.

## T. Recommended next steps

1. Consolidate the legacy findings table with a reversible migration + backup.
2. Add Playwright end-to-end coverage for the SPA.
3. Configure one AI provider and one threat-intel provider in a staging
   environment to verify those adapters live.
4. Install the missing scanners on the hosts that need them and re-run
   `GET /api/tools/status`.
5. Run the suite in Docker/Linux/macOS CI.

---

**Verification line:** Full suite after all changes: **908 passed, 0 failed** (805.17 s) on Windows 11, Python 3.12. Baseline was 902 passed; the 6 additional tests are the new honesty/version regressions. Real-browser E2E in Chromium: MAP 16/16 checks, navigation 48/48 items with 0 uncaught JS errors. No test was skipped or disabled to obtain this result.
