"""Measured performance baseline for SNMK.

Every number is produced on the current machine by running the code.
Nothing is estimated. Results are printed as JSON so a later run can be
diffed against this baseline.

Usage::

    .\\venv\\Scripts\\python.exe benchmarks/perf_baseline.py [--json out.json]
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import statistics
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _stats(samples: list[float]) -> dict:
    ordered = sorted(samples)
    p95_index = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return {
        "median_ms": round(statistics.median(ordered) * 1000, 2),
        "p95_ms": round(ordered[p95_index] * 1000, 2),
        "max_ms": round(ordered[-1] * 1000, 2),
        "runs": len(ordered),
    }


def timed(fn, repeat: int = 5, warmup: int = 1) -> dict:
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(repeat):
        gc.collect()
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    return _stats(samples)


# --------------------------------------------------------------------------
# 1. Cold import / startup
# --------------------------------------------------------------------------
def bench_import(repeat: int = 3) -> dict:
    code = (
        "import time; t=time.perf_counter(); import web.server; "
        "print(time.perf_counter()-t)"
    )
    samples = []
    for _ in range(repeat):
        try:
            proc = subprocess.run([sys.executable, "-c", code], cwd=str(REPO_ROOT),
                                  capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            return {"error": "import exceeded 180s"}
        if proc.returncode != 0:
            return {"error": proc.stderr.strip()[-500:]}
        samples.append(float(proc.stdout.strip().splitlines()[-1]))
    return _stats(samples)


# --------------------------------------------------------------------------
# 2. HTTP API latency (in-process TestClient, read-only endpoints)
# --------------------------------------------------------------------------
API_PATHS = [
    "/health",
    "/api/posture",
    "/api/agents/summary",
    "/api/findings?paged=true&limit=50",
    "/api/scans",
    "/api/assets",
    "/api/tools/status",
    "/api/network/overview",
]


def bench_api() -> dict:
    from fastapi.testclient import TestClient

    from web.server import app

    client = TestClient(app)
    results = {}
    for path in API_PATHS:
        response = client.get(path)
        if response.status_code != 200:
            results[path] = {"error": f"HTTP {response.status_code}"}
            continue
        results[path] = timed(lambda p=path: client.get(p), repeat=5)
    return results


# --------------------------------------------------------------------------
# 3. Report generation across dataset sizes
# --------------------------------------------------------------------------
def _make_findings(n: int):
    from core.models import Severity, VulnerabilityFinding

    severities = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    return [
        VulnerabilityFinding(
            scan_id="bench_scan",
            title=f"Benchmark Finding {i}",
            severity=severities[i % len(severities)],
            endpoint=f"http://localhost:8000/api/resource/{i}?id={i}",
            parameter=f"param{i}",
            description="Synthetic finding for performance measurement. " * 4,
            request_evidence="GET /api/resource HTTP/1.1\nHost: localhost\n",
            response_evidence=("HTTP/1.1 200 OK\n" + "x" * 300),
            remediation_advice="Validate input and encode output. " * 3,
            cwe_id="CWE-79",
            affected_asset=f"asset-{i % 20}",
        )
        for i in range(n)
    ]


def bench_reports(sizes=(0, 1, 100, 1000, 5000), formats=("json", "csv", "sarif", "markdown", "xml")) -> dict:
    from core.models import ScanConfig, ScanJob
    from reports.generator import ReportGenerator

    scan = ScanJob(target_url="http://localhost:8000", config=ScanConfig(target_url="http://localhost:8000"))
    results = {}
    for n in sizes:
        findings = _make_findings(n)
        gen = ReportGenerator(scan, findings)
        row = {}
        for fmt in formats:
            fn = getattr(gen, f"generate_{fmt}", None)
            if fn is None:
                continue
            repeat = 3 if n <= 1000 else 2
            row[fmt] = timed(fn, repeat=repeat, warmup=0)
        results[str(n)] = row
    return results


def bench_html_memory(n: int = 1000) -> dict:
    from core.models import ScanConfig, ScanJob
    from reports.generator import ReportGenerator

    scan = ScanJob(target_url="http://localhost:8000", config=ScanConfig(target_url="http://localhost:8000"))
    gen = ReportGenerator(scan, _make_findings(n))
    gc.collect()
    tracemalloc.start()
    start = time.perf_counter()
    html = gen.generate_html()
    elapsed = time.perf_counter() - start
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "findings": n,
        "html_bytes": len(html.encode("utf-8")),
        "elapsed_ms": round(elapsed * 1000, 2),
        "peak_memory_mb": round(peak / (1024 * 1024), 2),
    }


# --------------------------------------------------------------------------
# 4. Database query plans and timings
# --------------------------------------------------------------------------
DB_QUERIES = [
    ("findings_by_scan", "SELECT * FROM findings WHERE scan_id = ? ORDER BY created_at DESC LIMIT 50", ("bench_scan",)),
    ("findings_by_severity", "SELECT * FROM findings WHERE severity = ? LIMIT 50", ("HIGH",)),
    ("findings_all", "SELECT * FROM findings ORDER BY created_at DESC LIMIT 100", ()),
    ("scans_recent", "SELECT * FROM scans ORDER BY created_at DESC LIMIT 20", ()),
    ("assets_recent", "SELECT * FROM assets ORDER BY last_seen DESC LIMIT 50", ()),
    ("agent_tasks_recent", "SELECT * FROM agent_tasks ORDER BY created_at DESC LIMIT 50", ()),
]


def bench_db(db_path: str = "swa_data.db", repeat: int = 10) -> dict:
    import sqlite3
    from contextlib import closing

    path = REPO_ROOT / db_path
    if not path.is_file():
        return {"error": f"{path} not found"}
    results = {}
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as conn:
        for name, sql, params in DB_QUERIES:
            try:
                plan = [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params)]
                samples = []
                for _ in range(repeat):
                    start = time.perf_counter()
                    conn.execute(sql, params).fetchall()
                    samples.append(time.perf_counter() - start)
                results[name] = {**_stats(samples), "plan": plan}
            except sqlite3.Error as exc:
                results[name] = {"error": str(exc)}
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="SNMK measured performance baseline")
    parser.add_argument("--json", dest="json_out", default=None)
    parser.add_argument("--skip-reports", action="store_true")
    parser.add_argument("--skip-import", action="store_true")
    opts = parser.parse_args()

    out = {}
    if not opts.skip_import:
        print("Measuring cold import/startup...", file=sys.stderr)
        out["import_web_server"] = bench_import()
    print("Measuring API latency...", file=sys.stderr)
    out["api"] = bench_api()
    if not opts.skip_reports:
        print("Measuring report generation...", file=sys.stderr)
        out["reports"] = bench_reports()
        print("Measuring HTML memory...", file=sys.stderr)
        out["html_memory_1000"] = bench_html_memory()
    print("Measuring database queries...", file=sys.stderr)
    out["database"] = bench_db()

    text = json.dumps(out, indent=2)
    print(text)
    if opts.json_out:
        Path(opts.json_out).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
