# SNMK Performance Baseline

**Date:** 2026-12-12 · **Host:** Windows 11, Dell Precision 7520-class CPU (i7-6820HQ, 4C/8T), Python 3.12 venv
**Harness:** `benchmarks/perf_baseline.py` (reproducible; every number comes from an actual run)
**Raw data:** `perf_before.json` / `perf_after_api.json` (temp artifacts from the runs; regenerate with the harness)

Nothing in this document is estimated. Medians and p95 are computed from
repeated runs after a warm-up (API) or without warm-up (report rendering).

## 1. Startup (cold import of `web.server`)

| Run | Median | p95 | Max |
|---|---|---|---|
| Baseline (before this pass) | **36,982 ms** | 40,162 ms | 40,162 ms |
| After removing import-time tool probes | **~5,800 ms** (5.48 / 5.77 / 6.22 s) | — | 6.22 s |

The baseline was dominated by `plugins.plugin_manager → security_tools.health_check → ScannerIntegrations.get_tool_inventory`, which spawned a process for every external scanner during import.

Remaining startup cost (after the fix) is mostly `scapy.all` (~3.8 s) pulled in by `core.network.pcap_forensics`, plus FastAPI and the application modules.

## 2. API latency (in-process TestClient, read-only endpoints)

| Endpoint | Before (median) | After (median) | Change |
|---|---|---|---|
| `/health` | 24.68 ms | 20.48 ms | noise |
| `/api/posture` | **155.62 ms** | **42.10 ms** | **−73 %** |
| `/api/agents/summary` | 18.45 ms | 17.80 ms | noise |
| `/api/findings?paged=true&limit=50` | 33.55 ms | 29.92 ms | noise |
| `/api/scans` | 97.49 ms | 102.16 ms | noise (open, see analysis F6) |
| `/api/assets` | 28.07 ms | 29.47 ms | noise |
| `/api/tools/status` (warm) | 23.40 ms | 19.85 ms | noise |
| `/api/network/overview` | 120.49 ms | 112.23 ms | noise |

Cold `/api/tools/status` (first call in a process) is bound by inventory
detection: **~33 s → 10.93 s** measured directly against `get_tool_inventory()`.

## 3. Report generation (synthetic findings, no DB)

Median milliseconds per format, `ReportGenerator` from `reports/generator.py`.

| Findings | JSON | CSV | SARIF | Markdown | XML |
|---|---|---|---|---|---|
| 0 | 1.35 | 0.04 | 0.13 | 1.69 | 1.22 |
| 1 | 1.22 | 0.14 | 0.27 | 1.78 | 1.19 |
| 100 | 6.81 | 3.37 | 4.06 | 1.48 | 3.55 |
| 1,000 | 86.63 | 42.83 | 68.10 | 6.70 | 34.37 |
| 5,000 | 343.62 | 151.57 | 340.37 | 36.17 | 142.21 |

HTML at 1,000 findings: **276 ms**, 1.66 MB output, **9.64 MB** peak traced memory.
Growth is linear in findings for every format; no super-linear behaviour was observed.

## 4. Database query timings and plans

Read-only connection to `swa_data.db` (1,347 findings at measurement time).

| Query | Median | Plan |
|---|---|---|
| findings by scan (50) | 0.05 ms | `SEARCH findings USING INDEX idx_findings_scan_id` + temp b-tree for ORDER BY |
| findings by severity (50) | 0.54 ms | `SEARCH findings USING INDEX idx_findings_severity` |
| findings all (100) | 12.09 ms | `SCAN findings` + temp b-tree for ORDER BY |
| scans recent (20) | 0.27 ms | `SCAN scans USING INDEX idx_scans_created_at` |
| assets recent (50) | 2.56 ms | `SCAN assets` + temp b-tree for ORDER BY |

The `agent_tasks` benchmark query initially used a `created_at` column that does
not exist (the table uses `started_at`); that was a harness mistake, not an
application defect, and no result is claimed for it.

## 5. Test baseline

Full suite before this pass: **908 passed, 0 failed** (805 s).

## 6. How to reproduce

```powershell
Set-Location E:\SNMK
.\venv\Scripts\python.exe benchmarks\perf_baseline.py --json perf.json
```

Report rendering sizes can be adjusted in `bench_reports(sizes=..., formats=...)`.
