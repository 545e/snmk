# SNMK DSA and Performance Report

**Date:** 2026-11-29  
**Scope:** Data structures, algorithmic complexity, and measured API / parser throughput  
**Verification Status:** VERIFIED (`test_dsa_pass3.py` 15 passed; real TestClient timings measured)

---

## 1. Algorithmic Complexity Review

| Operation | Implementation / File | Time Complexity | Space Complexity | Notes |
|---|---|---|---|---|
| Port XML Parsing & Dedup | `core/nmap_scan_engine.py::parse_nmap_xml` | $O(P + H)$ | $O(P)$ | Hash-map keyed by `(port, protocol)` keeps highest state priority without sorting overhead |
| FastAPI Route Deduplication | `web/server.py` (`iter_route_contexts`) | $O(R)$ | $O(R)$ | One-time startup `set` membership lookup eliminates duplicate OpenAPI collisions across 246+ routes |
| Evidence Subdirectory Lookup | `core/database.py` (`idx_scan_results`, SQLite WAL indexes) | $O(\log N)$ | $O(1)$ per query | Indexed lookup over 164 SQLite indexes |
| Finding Deduplication & Severity Sort | `reports/generator.py`, `core/findings_service.py` | $O(F \log F)$ | $O(F)$ | Bounded in-memory list |

---

## 2. Measured Latencies (`TestClient(app)` on `2026-11-29`)

| Endpoint / Check | Status | Size (Bytes) | Measured Latency |
|---|---|---|---|
| `GET /health` | `200` | `261` | `130.32 ms` |
| `GET /favicon.ico` | `200` | `322` | `18.88 ms` |
| `GET /static/manifest.json` | `200` | `589` | `25.24 ms` |
| `GET /api/settings` | `200` | `116` | `17.69 ms` |
| `GET /api/ai/models` | `200` | `2,709` | `17.98 ms` |
| `GET /api/reports/export?format=sarif` | `200` | `413` | `44.57 ms` |
| `GET /api/reports/export?format=xml` | `200` | `415` | `21.64 ms` |
| `GET /api/scans` | `200` | `729,812` | `125.81 ms` |

---

## 3. Tests Executed

- `tests/test_dsa_pass3.py`: **15 passed**.
- Note: Full `pytest` suite (`640` tests) ran in `605.64s` at baseline; `GET /api/scans` transfers `729 KB` when unpaginated and would benefit from default limit caps in UI table views.
