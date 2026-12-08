# SNMK Network Scanner Audit Report

**Date:** 2026-11-28  
**Scope:** Authorized lab target `192.168.56.10` (fixture-based reproduction)  
**Classification:** Internal engineering audit — no credentials included

---

## 1. Executive summary

The dashboard displayed only TCP 80 while TCP 21 and 22 were expected. The defect was **not** a single missing filter: it was a **broken end-to-end pipeline** in which the Nmap executor was not the source of the dashboard's port data.

| ID | Finding | Severity | Status |
|---|---|---|---|
| NS-01 | Dashboard read `recon.open_ports` produced only by a short-timeout socket scanner; Nmap results were never connected to it | Critical | Fixed |
| NS-02 | Nmap executor defaulted to `-F` (≈100 ports) and used `--open`, suppressing closed/filtered evidence | Critical | Fixed |
| NS-03 | Nmap result key (`ports`) did not match dashboard/recon key (`open_ports`) | High | Fixed |
| NS-04 | REST tool endpoint for `nmap` returned a **health check**, not a scan execution | High | Fixed (new scan endpoint) |
| NS-05 | Frontend truncated to `ports.slice(0,20)` and rendered dicts as `[object Object]` | High | Fixed |
| NS-06 | No XML parsing of CPE, reason, confidence, host metadata, extraports; no dedup; malformed XML silently empty | Medium | Fixed |
| NS-07 | On timeout the child process was not explicitly terminated; no cancellation API | Medium | Fixed |
| NS-08 | Port spec accepted only strings; a list raised `AttributeError` and lost all ports | Medium | Fixed |
| NS-09 | `nmap` is not installed on this host; live target `192.168.56.10` was unreachable during the audit | Informational | Documented blocker |

## 2. Reproduction (Inspect → Reproduce → Diagnose)

- Host-only adapter `192.168.56.1` exists (VirtualBox). Direct TCP probes to `192.168.56.10` on 21/22/80/443/8080 returned WSAETIMEDOUT (10035) after 1.5 s — the lab VM was not listening/available at audit time.
- Nmap binary not found on PATH or in `C:\Program Files\Nmap` / `C:\Program Files (x86)\Nmap`.
- Therefore reproduction used **synthetic Nmap XML fixtures** executed through the real engine (a fixture-named fake executable, never a fabricated live result).

Original code path (verified by reading, not assumed):

```
ReconAgent.scan_ports()  -> native C++ (350ms) or asyncio sockets (1.2s) -> recon.open_ports
        |                                             ^
        |                                             | dashboard reads ONLY this
        v
ScannerIntegrations.run_nmap_safe() -> {"ports": [...]} (never merged into recon_data)
web/server.py tool endpoint for nmap -> get_tool_inventory() health check only
web/static/app.js atRenderRecon() -> ports.slice(0,20) -> String(p) => "[object Object]"
```

The Nmap executor additionally used `-F --open`, so even when invoked via `/api/v1/security-tools/run` it could not report closed/filtered states or ports outside the fast set.

## 3. Root cause

**Primary:** There was no authoritative Nmap → XML → normalization → API → database → dashboard data path. The dashboard's port list came from a separate, timing-sensitive socket prober. Ports 21/22 are typical victims of short connect timeouts and firewall filtering, while 80 (HTTP) is usually the first to answer — producing exactly "80 only".

**Contributing:** mismatch of result keys, default fast scan, `--open`, health-check-only tool endpoint, 20-row frontend truncation, no structured XML parsing, no cancellation, no evidence retention.

## 4. Fix implemented

1. **New engine** `core/nmap_scan_engine.py`
   - Full TCP default: `-Pn -n -sT -p- -T3 --reason -oX <file>`; `-sS` opt-in; `-sU` for UDP.
   - `--open` removed: all actual states preserved.
   - Structured XML parser: hosts, addresses, states, reason/reason_ttl, service/product/version/extrainfo/CPE/confidence, extraports, runstats, multi-host, multi-protocol, duplicate handling, malformed/empty XML errors.
   - `confirmed_open` is true only for state `open`; `open|filtered` is never confirmed open.
   - Dynamic second phase `-sV` built from discovered ports (batched ≤200 ports); merge never removes a port; service failure marks the scan partial, not complete.
   - Safe argv arrays, validated port specs (string or list), bounded retries (≤3), bounded timeout, explicit exit codes, stderr capture, process termination on timeout/cancel, XML evidence persisted under `data/scan_evidence/<scan_id>/`, cancellation registry.
2. **`run_nmap_safe`** now delegates to the engine (full TCP default) and returns the same legacy `ports` key plus complete/partial/error/evidence fields.
3. **Orchestrator** runs authorized Nmap discovery after recon and persists results as `nmap_ports`; failures retain socket fallback and are logged as WARN.
4. **API** `GET /api/scans/{id}/ports`, `/services`, `/port-report`, `POST /api/scans/{id}/nmap-scan`; explicit pagination metadata, no default truncation, no state rewriting; cancel endpoint signals Nmap subprocess.
5. **Dashboard** full port inventory table (Port/Protocol/State/Service/Version/Evidence/Scan time) with search, protocol/state filters, sorting, explicit pagination and CSV export. No hardcoded port numbers and no 20-row cap.

## 5. Verification

- `tests/test_nmap_pipeline.py`: **26 passed** (see `SNMK_PORT_DETECTION_REGRESSION_REPORT.md`).
- Related existing suites: **42 passed** (`test_scanner_integrations`, `test_api_and_dashboard`, `test_scope_policy`, `test_persistent_store`, `test_native_scanner`).
- Full TCP command verified: `-p-`, `-Pn`, `-n`, `-sT`, no `--open`.
- Live scan not executed: Nmap absent and target unreachable. Fixture pipeline is fully verified; live verification remains a documented follow-up.

## 6. Complexity and resource notes

- XML parsing O(P + H) where P = port elements and H = hosts; dedup via hash map O(P).
- Service detection batches keep argv bounded and avoid OS argument-length failures.
- Full TCP on a single host is inherently O(65535) connect attempts; timing `-T3` and timeout are configurable (`SNMK_NMAP_TIMEOUT`, `SNMK_NMAP_PORT_SPEC`).

## 7. Residual risks / recommendations

- Install Nmap on the operator host (or set `SNMK_NMAP_BINARY`) and re-run the exact pipeline against the authorized lab VM when available.
- Default full-TCP discovery can be slow; tune `SNMK_NMAP_PORT_SPEC` for quick profiles and document the trade-off.
- Consider SYN scan (`-sS`) only from privileged, explicitly authorized contexts.
- Add a periodic CI job that runs the fixture engine tests on Linux/macOS in addition to Windows.
