"""C++ native port scanner vs Python asyncio sockets - measured comparison.

Requires `tools/bin/snmk_fast_scan.exe` (build it with native\\build.bat).
Both engines scan the same 25 high-value ports on 127.0.0.1 with the same
timeout, so the comparison is fair; the open-port sets must match or the
benchmark fails (speed never counts without parity).

Usage::

    python benchmarks/native_port_scan_perf.py [--runs 3]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BINARY = REPO_ROOT / "tools" / "bin" / "snmk_fast_scan.exe"

PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 1521, 3000, 3306,
         3389, 5000, 5432, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 27017]
TARGET = "127.0.0.1"
TIMEOUT_S = 0.2


def native_scan() -> tuple[float, list[int]]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(BINARY), "--target", TARGET, "--mode", "ports", "--threads", "64",
         "--timeout-ms", str(int(TIMEOUT_S * 1000)), "--json"],
        capture_output=True, text=True, timeout=60,
    )
    elapsed = time.perf_counter() - t0
    data = json.loads(proc.stdout or "{}")
    return elapsed, sorted(item["port"] for item in data.get("open_ports", []))


async def _probe(port: int, sem: asyncio.Semaphore) -> int | None:
    async with sem:
        try:
            _reader, writer = await asyncio.wait_for(asyncio.open_connection(TARGET, port), TIMEOUT_S)
            writer.close()
            return port
        except Exception:  # noqa: BLE001 - refused/timeout means not open
            return None


async def _python_scan() -> list[int]:
    sem = asyncio.Semaphore(64)
    results = await asyncio.gather(*(_probe(p, sem) for p in PORTS))
    return sorted(p for p in results if p)


def main(argv: list[str] | None = None) -> int:
    args = argparse.ArgumentParser(description="Native vs Python port-scan benchmark")
    parser = args
    parser.add_argument("--runs", type=int, default=3)
    opts = parser.parse_args(argv)

    if not BINARY.is_file():
        print(f"NOT COMPILED: {BINARY} is missing - run native\\build.bat first.")
        return 2

    best_native, ports_native = None, []
    for _ in range(opts.runs):
        elapsed, ports_native = native_scan()
        best_native = elapsed if best_native is None else min(best_native, elapsed)

    best_python, ports_python = None, []
    for _ in range(opts.runs):
        t0 = time.perf_counter()
        ports_python = asyncio.run(_python_scan())
        elapsed = time.perf_counter() - t0
        best_python = elapsed if best_python is None else min(best_python, elapsed)

    print(f"target: {TARGET}, {len(PORTS)} ports, timeout {TIMEOUT_S * 1000:.0f} ms, best of {opts.runs}")
    print(f"  C++ native engine : {best_native * 1000:7.1f} ms  open={ports_native}")
    print(f"  Python asyncio    : {best_python * 1000:7.1f} ms  open={ports_python}")
    print(f"  speed-up          : {best_python / best_native:7.2f}x")

    if ports_native != ports_python:
        print("FAIL: the engines disagree on the open ports - speed is meaningless without parity.")
        return 1
    print("Parity OK: both engines report the same open ports.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
