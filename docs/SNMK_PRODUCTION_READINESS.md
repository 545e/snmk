# SNMK Production Readiness

**Date:** 2026-12-12 · **Verdict:** Conditionally ready for controlled, loopback deployment.
Not yet verified for multi-tenant or internet-exposed operation.

## 1. Readiness matrix

| Area | Status | Evidence |
|---|---|---|
| Starts and serves | PASS | Live uvicorn: `/health`, `/ready`, `/api/system/status` and 7 more endpoints returned 200 with real payloads |
| Test suite | PASS | See `docs/SNMK_TEST_RESULTS.md` (908+ passing, 0 failing) |
| Frontend navigation | PASS | 48/48 sidebar items in Chromium, 0 JS errors |
| MAP workspace | PASS | 16/16 browser checks |
| API/frontend contract | PASS | 287 calls, 0 broken |
| Database integrity | PASS | SQLite WAL, integrity ok, 79 tables |
| Report generation | PASS | JSON/CSV/SARIF/Markdown/XML at 0–5,000 findings; HTML 1,000 findings in 276 ms / 9.6 MB peak |
| Startup time | PASS | ~5.8 s cold import |
| Authentication | PARTIALLY VERIFIED | Auth is disabled by default on loopback; suites cover auth/RBAC, but no external deployment was tested |
| Secrets handling | PASS (code) | Encrypted at rest, masked in responses; no secret was read or printed |
| SSRF / scope guard | PASS (tests) | Scope policy and SSRF regression suites pass; no live external scanning was performed |
| Docker deployment | NOT TESTED | Docker unavailable on this host; CI builds the image successfully |
| Linux / macOS runtime | NOT TESTED | Windows host only; CI runs the suite on ubuntu/macOS |
| MySQL mirror | NOT TESTED | No server configured |
| AI providers | BLOCKED | No credentials |
| External scanners | PARTIALLY VERIFIED | 11 installed and version-verified; ZAP, Nikto, TShark, ClamAV, Wazuh absent |

## 2. Blocking issues before wider exposure

1. **Enable authentication.** With no `SNMK_AUTH_ENABLED`, every request is a
   local admin. Set `SNMK_AUTH_ENABLED=true` and a strong `SNMK_API_KEY` before
   binding to anything but loopback.
2. **Validate the deployment platform.** Docker/Linux/macOS runs exist only in
   CI; this host verified Windows only.
3. **Configure a real TLS termination** if the UI will be reached over a network.

## 3. Non-blocking known issues

- `/api/scans` returns every scan (~100 ms with 758 rows).
- Cold `/api/tools/status` takes ~11 s on first call.
- Two routers share `/api/forensics`.
- Legacy `vulnerability_findings` table remains.
- 1,300+ findings are un-triaged.
- Pre-existing ruff findings in `web/server.py` (ruff is not installed here).

## 4. What is *not* claimed

- No claim of enterprise-grade multi-tenant isolation.
- No claim that every UI control was exercised.
- No claim of live AI or threat-intelligence connectivity.
- No claim of production performance under concurrent load (single-host measurements only).

## Classification

| Dimension | Status |
|---|---|
| Functional correctness (local) | PASS |
| Performance (local, measured) | PASS |
| Security posture (defaults) | PASS for loopback; PARTIALLY VERIFIED for exposure |
| Cross-platform | PARTIALLY VERIFIED (CI only) |
| Scalability / load | NOT TESTED |
