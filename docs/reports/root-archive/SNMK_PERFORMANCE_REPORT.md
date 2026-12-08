# SNMK Performance Report

**Date:** 2026-11-28  
**Rule:** only measurements actually taken on this host are reported. No estimated or invented numbers.

## 1. Measured results

| Measurement | Command / method | Result |
|---|---|---|
| XML parser throughput | 2000 iterations of `parse_nmap_xml` on the fixture (7 raw port elements, 6 normalized ports, 1 duplicate) | **0.3332 s total → 0.1666 ms/op → ~6003 ops/s** |
| Regression suite duration | `python -m pytest tests/test_nmap_pipeline.py -q` | **26 tests in 22.68 s** (includes deliberate 1 s timeout test and subprocess launches) |
| Related suites duration | targeted pytest set (42 tests) | **45.37 s** |
| Fixture Nmap engine run | test `test_engine_full_pipeline_fixture` | Completed within the suite; two subprocess phases + evidence writes |

## 2. Complexity analysis (justification for design choices)

- XML parsing: O(P + H + C) for P ports, H hosts, C CPE elements; single hash-map dedup pass O(P). Measured ~0.17 ms per realistic lab-sized document — no optimization needed.
- Service detection batching: ≤200 ports per `nmap` invocation keeps argv within OS limits; batch count = ceil(open_ports / 200).
- Full TCP: inherently O(65535) connect attempts. `-T3` and `SNMK_NMAP_TIMEOUT` bound wall time; `SNMK_NMAP_PORT_SPEC` allows narrowing for quick profiles.
- API pagination: filtering/sorting O(N) over stored ports, explicit `offset`/`limit`; default returns all records to avoid silent truncation.

## 3. Before/after statement

No trustworthy *before* timing was captured for the original Nmap path because the binary is not installed on this host and the original executor could not complete a scan. Therefore no before/after comparison is claimed. The measured parser throughput above is the baseline for future work.

## 4. Recommendations

- Re-measure on a host with Nmap installed against the authorized lab VM using `SNMK_NMAP_TIMEOUT` and compare `-p-` vs `top1000` durations.
- Add `pytest-benchmark` to CI for `parse_nmap_xml` to guard against parser regressions.
- For large result sets, prefer API pagination (`limit`/`offset`) in the dashboard rather than requesting all historical scans at once.
