# SNMK Recovery Baseline

Measured: 2026-12-21, branch `recovery/enterprise-hardening-20261221`
Base commit: `65923ee`

## Environment

- Windows, Python 3.12.10 (venv at `E:\SNMK\venv`)
- Node v26.13.0
- Server running on `127.0.0.1:8000` (python.exe behind a hidden console)

## Test baseline (before changes)

| Suite | Result | Duration |
|-------|--------|----------|
| pytest (1343 tests) | 1343 passed | 874.51s (14m34s) |
| node --test (8 CJS files) | 45 passed | ~0.5s |

## Startup / performance baseline (before changes)

| Measurement | Value | Target |
|-------------|-------|--------|
| `import web.server` | 12.19s | cold startup < 5s where practical |
| Health endpoint (running server) | 200 OK | - |
| API routes registered | 254 | - |

The import cost is the first startup bottleneck to address: most of the 12.19s is
spent importing core/web modules eagerly. Profiling with `-X importtime` is the
next measurement step.

## Startup optimization (applied)

Lazy-loading was added for the three largest eager imports:

| Change | File |
|--------|------|
| Scapy imported on first PCAP analysis, not at module import | `services/pcap_service/engine.py` |
| `SWAOrchestrator` imported at job launch | `web/server.py` |
| Plugin manager imported on first use (proxy + package `__getattr__`) | `web/api/plugins.py`, `plugins/__init__.py` |

| Measurement | Before | After |
|-------------|--------|-------|
| `import web.server` | 12.19s | **4.25s** |
| Full test suite | 1343 passed | 1343 passed |


## Backup

- Source backup: `E:\SNMK_BACKUPS\20261221-160605` (5,938 files, 1.125 GB,
  0 copy failures; venv and caches excluded)
- Manifest: `E:\SNMK_BACKUPS\20261221-160605_MANIFEST.txt`
- Tracked blob hashes: `E:\SNMK_BACKUPS\20261221-160605_GIT_INDEX.txt`
- `swa_data.db` was locked by the running server, so it was verified with
  `pragma integrity_check` (ok) and a consistent online copy was written to
  `swa_data.online.db` (integrity ok, 110 tables).
