# SNMK Complete Data Pipeline Verification Report

**Date:** 2026-11-28  
**Mode:** Fixture-driven end-to-end verification through the real code path (no live scan available; see Limitations)  
**Scan ID:** `scan_pipeline_001`  
**Target:** `192.168.56.10` (authorized lab fixture)

## 1. Stage-by-stage reconciliation

The fixture XML contains **7 raw port observations**; one is a duplicate of TCP 21, so the authoritative normalized inventory has **6 unique ports**.

| Stage | Component | Raw observations | Unique records | Open TCP | Notes |
|---|---|---:|---:|---:|---|
| 1 | Nmap scanner (fixture subprocess, `-p-`) | 7 | 6 | 3 | Discovery XML + dynamic `-sV` phase executed as real subprocesses |
| 2 | XML parser (`parse_nmap_xml`) | 7 | 6 | 3 | 1 duplicate removed; all states preserved; CPE/reason/confidence extracted |
| 3 | FastAPI backend (`GET /api/scans/{id}/ports`) | — | 6 | 3 | `total=6`, `returned=6`, `limit=None` (no silent truncation) |
| 4 | Database (`scan_results`, `result_type=nmap_ports`) | — | 6 | 3 | Stored against `scan_pipeline_001` via `record_result` UPSERT |
| 5 | Dashboard (shipped `app.js`) | — | 6 | 3 | Verified via Node harness **and** real headless Chromium (Playwright) |

**Relationship verified:** `6 = 6 = 6 = 6 = 6` unique records; open ports `{21, 22, 80}` identical at every stage.

## 2. Record detail (normalized inventory)

| Port | Protocol | State | Confirmed open | Service |
|---:|---|---|---|---|
| 21 | tcp | open | yes | ftp / vsftpd 3.0.5 |
| 22 | tcp | open | yes | ssh / OpenSSH 9.2 |
| 53 | udp | open\|filtered | **no** | domain |
| 80 | tcp | open | yes | http / Apache httpd 2.4.57 |
| 443 | tcp | closed | no | — |
| 8080 | tcp | filtered | no | unknown |
| 21 (duplicate observation) | tcp | open | — | removed by dedup |

- **Missing records:** 0
- **Duplicate records:** 1 detected and removed deterministically (strongest state/evidence retained)
- **Failed stages:** none in the fixture pipeline
- **Scan status:** `complete=True`, `partial=False`

## 3. Raw Nmap results (fixture XML, abridged)

```
nmap -Pn -n -sT -p- -T3 --reason -oX data/scan_evidence/<id>/discovery_tcp_<stamp>.xml 192.168.56.10
<port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/>
  <service name="ftp" product="vsftpd" version="3.0.5" conf="10"><cpe>cpe:/a:vsftpd:vsftpd:3.0.5</cpe></service>
<port protocol="tcp" portid="22"><state state="open".../><service name="ssh" product="OpenSSH" version="9.2"/>
<port protocol="tcp" portid="80"><state state="open".../><service name="http" product="Apache httpd" version="2.4.57"/>
<port protocol="tcp" portid="443"><state state="closed" reason="reset"/>
<port protocol="tcp" portid="8080"><state state="filtered" reason="no-response"/>
<port protocol="udp" portid="53"><state state="open|filtered" reason="udp-response"/>
<extraports state="closed" count="65529"/>
<runstats><finished ... exit="success"/></runstats>

nmap -Pn -n -sV --version-light -p 21,22,80 -T3 --reason -oX services_tcp_<stamp>.xml 192.168.56.10
```

## 4. Root cause and fix

**Root cause:** The five stages were never connected. The dashboard consumed `recon.open_ports` from a short-timeout socket scanner; Nmap returned a differently named key (`ports`) and was intercepted by a health-check-only endpoint; closed/filtered states were removed at scan time by `--open`; the UI truncated to 20 rows and stringified dictionaries.

**Fix:** Structured Nmap engine (full TCP, all states, evidence files, cancellation, retries), XML parser with dedup and full metadata, authoritative orchestration + persistence, new FastAPI port/services/report/scan endpoints, and a full dynamic dashboard inventory.

## 5. Regression tests

- `tests/test_nmap_pipeline.py` → **26 passed in 22.68 s**, including `test_pipeline_counts_reconcile_across_all_five_stages`, `test_dashboard_renders_every_api_record`, and `test_original_missing_port_bug_regression`.
- `tests/test_nmap_dashboard_browser.py` → **2 passed in 2.80 s** in real headless Chromium, verifying all 6 rows, correct state labels, search, protocol/state filters, explicit pagination and export control.
- Full suite: **632 passed in 533.64 s** at the time of this report (the browser test was added afterwards and passed separately).

## 6. Final verification status

| Pipeline | Status |
|---|---|
| Fixture pipeline (all five stages) | **VERIFIED — PASS** |
| Live pipeline (Nmap 7.80, loopback listeners on TCP 21/22/80/8080) | **VERIFIED — PASS** |
| Live pipeline against `192.168.56.10` | **NOT VERIFIED** (lab VM reachability not confirmed in this session) |

## 7. Live verification (2026-12-05, Nmap 7.80 installed on host)

Temporary loopback listeners were opened on TCP ports 21, 22, 80 and 8080, then the real pipeline was executed end to end:

| Stage | Result |
|---|---|
| 1. Nmap scan (via `nmap_scan_engine.run_scan`) | open: `[21, 22, 80, 8080]` |
| 2. XML parser (`parse_nmap_xml` on preserved evidence file) | open: `[21, 22, 80, 8080]`, 4 records, 0 errors |
| 3. FastAPI (`/api/scans/{id}/ports`) | open: `[21, 22, 80, 8080]`, total 4 |
| 4. SQLite (`ScanPersistence` + `scan_results`) | 4 records persisted |
| 5. Dashboard (`atNormalizePortRows` from `web/static/app.js`, executed in Node) | open: `[21, 22, 80, 8080]` |

**Counts:** `[4, 4, 4, 4]` · **Missing:** none · **Result: PASS.**

This directly exercises the original defect scenario (ports 21 and 22 alongside 80) with real Nmap output rather than fixtures. The earlier "only port 80" symptom came from a disconnected pipeline plus a 350 ms/1.2 s socket prober; it is no longer reproducible.

A side effect of installing Nmap was also fixed: the `quick` scan profile now uses `top100` (and `standard` uses `top1000`) instead of a full 1-65535 sweep, so routine assessments no longer stall on firewall-dropped ports; `SNMK_NMAP_PORT_SPEC=1-65535` still forces a full scan.
