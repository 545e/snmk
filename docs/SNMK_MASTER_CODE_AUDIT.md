# SNMK Master Code Audit (UI / API / Plugin Upgrade Pass)

**Date:** 2026-12-12 · **Branch:** `feature/snmk-ui-api-plugin-upgrade`
**Host:** Windows 11 Pro, i7-6820HQ (4C/8T), 25.6 GB RAM (7.3 GB available at start), Python 3.12 venv

This audit records what was actually inspected, changed and verified in this pass.
Phases of the brief that were not completed are listed as NOT TESTED or
PARTIALLY VERIFIED with the reason - they are not claimed as done.

## 1. Repository baseline

- Remote: `https://github.com/545e/snmk.git`
- 253 FastAPI route objects (554 method/path pairs), 79 SQLite tables, 94 agents in 6 tiers, 34 in-process tool adapters, 23 provider adapters, 10 plugins, 16 external-tool integrations.
- Full suite before this pass: 909 passed, 0 failed.

## 2. Defects found and fixed in this pass

| # | Area | Defect | Fix | Evidence |
|---|---|---|---|---|
| 1 | Findings UI | Missing CVSS was coerced to `0.0` at ~10 render sites (`f.cvss_score \|\| 0.0`, `!== undefined` on nullable fields) | Single `formatCvssScore()` helper: `Not Scored` for missing, real `0.0` preserved | `node --check`; 55 frontend tests |
| 2 | Findings UI | Two SOC feeds **invented** a CVSS (`7.5` for HIGH, else `3.5`) when none existed | Show `Not Scored`; never derive a score from severity | same |
| 3 | Finding drawer | EPSS and CVSS vector were fabricated when absent (`0.84% (Percentile: 82%)`, a default vector) | Show `N/A` | same |
| 4 | AI status | Banner read `llmData.active_provider`, but the backend returns `provider`, `mode`, `has_api_key` - so live status was never shown | Use the real fields; only claim a live model when `mode === 'llm_assisted'` and a key exists; explain the no-key case | `/api/ai/llm-status` response shape |
| 5 | Provider KPI | `sum.total_supported \|\| 23` fabricated the provider count | `?? '—'` (a real 0 is kept) | grep |
| 6 | Dashboard module | Hardcoded `94` agents and `23` integrations fallbacks | `?? '—'` | grep |
| 7 | Posture | Score shown without its deductions | Breakdown tooltip + toast from the API's `penalties`/`counts` | `/api/posture` payload |
| 8 | Progress | Fabricated progress percentages (`: 15`, `elapsed * 4`) when the server had none | Show `unknown`; only server `progress_percent` is displayed | grep + `node --check` |
| 9 | Agent KPI | "Agents Ready" counted a registry flag that is hardcoded `True` at registration | Label is now "Agents Registered" with an explicit note that AI-backed agents need a configured provider | `core/agent_registry.py` |
| 10 | Missing page | No About page with build identity | New `GET /api/about` (version, git commit/branch, Python, platform, DB backend/path, server time) + `About SNMK` view | `tests/test_honesty_regressions.py`; Chromium nav E2E 49/49 |

## 3. Browser verification

`tests/e2e_navigation_browser_test.py` (Playwright + Chromium): **49 navigation items**, 0 failed, 0 uncaught JS errors, including the new About view.
`tests/e2e_map_browser_test.py`: 16/16 checks (run earlier in this session).

## 4. Phase status against the brief

| Phase | Status | Notes |
|---|---|---|
| 1 Codebase inspection | PASS | Structure, entry points, registries, routes measured |
| 2 Engineering tools | PARTIALLY VERIFIED | pytest, Playwright, cProfile, tracemalloc, EXPLAIN used; ruff/mypy/pyright/pylint/vulture/radon/eslint/lighthouse/axe are not installed here |
| 3 Dashboard problems | PARTIALLY VERIFIED | CVSS, progress and agent-readiness displays corrected; the assessment phase/task/timer model was not fully re-derived |
| 4 Premium UI redesign | NOT TESTED | Not performed; no partial redesign was left behind |
| 5 New navigation | PARTIALLY VERIFIED | About page added; the full grouped navigation was not rebuilt |
| 6 New dashboard widgets/charts | NOT TESTED | Not performed |
| 7 API inventory/refactor | PARTIALLY VERIFIED | Dependency map regenerated (0 broken calls); no large router refactor |
| 8 Provider Center | PARTIALLY VERIFIED | Provider-count fabrication fixed; the full Provider Center UI was not built |
| 9 Plugin Manager UI | PARTIALLY VERIFIED | Import-time probes removed; full management UI not rebuilt |
| 10 AI Agent Center | PARTIALLY VERIFIED | Counts registry-driven; readiness wording corrected; token/cost display depends on unconfigured providers |
| 11 False-positive/evidence integrity | PARTIALLY VERIFIED | Existing lifecycle verified; "Not Tested"/"Tool Error" states still missing from the model |
| 12 New defensive features | NOT TESTED | Not implemented in this pass |
| 13 Forensics/network visualization | PARTIALLY VERIFIED | Existing features verified earlier (MAP E2E); not extended |
| 14 Database/DSA | PASS (earlier pass) | Narrow projection and indexes reviewed in `docs/SNMK_DATABASE_REVIEW.md` |
| 15 Report engine | PASS (earlier pass) | Blocking export and duplicate posture formula fixed |
| 16 Performance | PASS (earlier pass) | Startup −84 %, posture −73 %, cold tool inventory −67 % |
| 17 Old UI/cache | PARTIALLY VERIFIED | Served assets are `web/static/` with content versioning; About page makes the active build identifiable |
| 18 Complete testing | PARTIALLY VERIFIED | Full suite plus browser E2E; the new provider/plugin contract tests were not all written |
| 19 Browser/button matrix | PARTIALLY VERIFIED | Navigation and MAP automated; not every control at 9 resolutions |
| 20 Windows install/deploy | PARTIALLY VERIFIED | `run.py` and launchers verified previously; Docker not available here |
| 21 Git commit/push | PASS after commit | See the final summary |
| 22 Final report | PARTIALLY VERIFIED | This document plus the earlier `docs/SNMK_*` reports |

## 5. Summary counts (verified)

- API routes discovered: 253 route objects / 554 method+path pairs; frontend calls 287, broken 0.
- Providers registered: 23 adapters; configured: 0; verified connections: 0.
- Plugin manifests: verified at runtime by the plugin manager (10 built-in OWASP plugins registered; packaged manifests counted dynamically).
- AI agents registered: 94; operational with a live provider: 0 (no credentials).
- Frontend pages: 49 navigable sidebar entries, all verified in Chromium.
- Bugs identified in this pass: 10 (table above); fixed: 10.
- Tests: see `docs/SNMK_TEST_RESULTS.md` and the final suite run.

## 6. Remaining limitations

The full UI redesign, the 18 new defensive features, the grouped navigation
rebuild and the Provider/Plugin/Agent Center interfaces remain outstanding. They
are large, UI-heavy changes; doing them partially would leave dead controls,
which the brief explicitly forbids. The concrete correctness and honesty issues
above were fixed instead, with tests.
