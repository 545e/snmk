# SNMK Implementation Roadmap

**Date:** 2026-12-12 · **Baseline:** `main` with full suite green (902 passed,
0 failed, 766 s). This roadmap is derived from verified gaps, not from a wish
list: each item cites the evidence that motivates it.

Priority: **P0** correctness/security/honesty, **P1** operational reliability,
**P2** coverage and UX, **P3** ecosystem breadth.

## Done in this pass

| # | Item | Pri | Evidence |
|---|---|---|---|
| 1 | Tool health can no longer be `HEALTHY` from file presence alone; version probes read stderr, strip ANSI and prefer working executables | P0 | `core/scanner_integrations.py`; nuclei/sqlmap/semgrep now resolve to working binaries with real versions |
| 2 | Removed the hardcoded 85-agent count from the registry API, callers and scan summary; registry is the single source of truth | P0 | `core/agent_registry.py`, `agents/orchestrator.py`, `web/server.py` |
| 3 | Regenerated the API dependency map from the live route table | P1 | `SNMK_API_DEPENDENCY_MAP.md` (554 route/method pairs, 0 broken calls) |
| 4 | Full architecture, tool inventory and integration status measured and documented | P1 | `docs/SNMK_COMPLETE_ARCHITECTURE.md`, `docs/SNMK_TOOL_INVENTORY.md`, `docs/SNMK_INTEGRATION_STATUS.md` |
| 4a | SOC posture no longer masked by an empty latest scan; agent count read from the registry | P0 | `web/enterprise_api.py`; `tests/test_honesty_regressions.py` |
| 4b | Health check can no longer report `HEALTHY` with no version output | P0 | `core/scanner_integrations.py`; `tests/test_honesty_regressions.py` |

## P0 — must do before wider exposure

| # | Item | Why | Status |
|---|---|---|---|
| 5 | Enable auth for any non-loopback deployment (`SNMK_AUTH_ENABLED=true`, real API key) | Defaults are loopback-only | Operability setting; documented |
| 6 | Consolidate the legacy `vulnerability_findings` table into `findings` with a reversible migration | Two tables for one concept invites divergence | Open — requires a data migration with backup |
| 7 | Exercise the credential vault rotation path against a real provider | Rotation code exists but no live provider is configured | Blocked: needs credentials |

## P1 — reliability

| # | Item | Why | Status |
|---|---|---|---|
| 8 | Run the suite under Docker / Linux / macOS in CI | Only Windows was verified here | Blocked: no Docker on host; CI covers it on push |
| 9 | Add a Playwright E2E run for the SPA | Current coverage is HTTP + JS unit level | Partial: MAP E2E 16/16 and navigation E2E 48/48 pass in Chromium; workflow-level interactions (forms, scan launch) are not yet covered |
| 10 | Clean the remaining pre-existing ruff findings in `web/server.py` | Maintainability; no new ones were introduced | Open (large, cosmetic) |
## P2 — coverage

| # | Item | Why | Status |
|---|---|---|---|
| 11 | Install the missing external scanners (ZAP, Nikto, TShark, ClamAV, Wazuh) on hosts that need them | They are honestly reported as not installed | Environment, not code |
| 12 | Live AI provider smoke test | All 5 AI adapters are unverified without keys | Blocked: needs credentials |
| 13 | MySQL mirror verification | Optional backend is unverified | Blocked: no MySQL server |

## P3 — ecosystem breadth

Additional scanners named in the platform brief (Masscan, Subfinder, Amass,
DNSx, HTTPx, WhatWeb, theHarvester, OpenVAS, Grype, Checkov, Zeek, Suricata,
YARA, Volatility 3, ExifTool, binwalk, Plaso, …) are only worth adding with a
real operational need, an adapter, parser, tests and an honest installation
check. The current inventory (see `docs/SNMK_TOOL_INVENTORY.md`) shows which are
already integrated; adding the rest is incremental work, not a rewrite.

## Ground rules for every item

1. Never mark an integration connected from package/binary presence.
2. Never let an LLM set a finding's verified status, severity or CVSS.
3. Every schema change is additive and reversible, with a backup first.
4. Every new adapter ships with tests and an honest `NOT INSTALLED` path.
5. The runtime registry remains the only source of the agent count.
