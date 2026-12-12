"""Throughput baseline for the JavaScript secret scanner.

Any future native (C++) acceleration of ``core.js_intelligence`` must beat
these numbers on the same corpus without changing detection results.

Usage::

    python benchmarks/secret_scan_perf.py [--size-kb 1024] [--runs 3]

The corpus is deterministic (fixed seed): pseudo-JS text with embedded
credential-shaped strings, generated at runtime and never stored.
"""

from __future__ import annotations

import argparse
import random
import string
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.js_intelligence import JavaScriptSecretScanner, ShannonEntropyFilter  # noqa: E402

_WORDS = ["function", "return", "const", "let", "await", "fetch", "user", "token", "value", "data"]
_SAMPLES = [
    'const awsId = "AKIAZ7XK2QW9LMN4PQR5";',
    'const gh = "ghp_' + "A1b2C3d4E5f6G7h8I9j0" * 2 + '";',
    'const stripe = "sk_live_a1B2c3D4e5F6";',
    'const url = "https://api.example.test/v1/users?page=2";',
]


def build_corpus(size_bytes: int, seed: int = 1337) -> str:
    rng = random.Random(seed)
    parts: list[str] = []
    total = 0
    while total < size_bytes:
        if rng.random() < 0.02:
            line = rng.choice(_SAMPLES)
        else:
            words = " ".join(rng.choice(_WORDS) for _ in range(rng.randint(3, 12)))
            ident = "".join(rng.choices(string.ascii_letters + string.digits, k=rng.randint(4, 12)))
            line = f"  {words} {ident} = \"{rng.random():.6f}\";"
        parts.append(line)
        total += len(line) + 1
    return "\n".join(parts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Secret scanner throughput baseline")
    parser.add_argument("--size-kb", type=int, default=1024)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args(argv)

    corpus = build_corpus(args.size_kb * 1024)
    size_mb = len(corpus) / (1024 * 1024)

    scanner = JavaScriptSecretScanner()
    scanner.scan(corpus[:2000])  # warm the compiled pattern table

    findings = None
    best = None
    for _ in range(max(1, args.runs)):
        t0 = time.perf_counter()
        findings = scanner.scan(corpus)
        elapsed = time.perf_counter() - t0
        best = elapsed if best is None else min(best, elapsed)

    t0 = time.perf_counter()
    for _ in range(10):
        ShannonEntropyFilter.shannon_entropy(corpus[:50000])
    entropy_ms = (time.perf_counter() - t0) / 10 * 1000

    print(f"corpus: {len(corpus)} chars ({size_mb:.2f} MB), deterministic seed 1337")
    print(f"runs: {args.runs} (best reported)")
    print(f"secret scan: {best * 1000:.1f} ms  ->  {size_mb / best:.2f} MB/s")
    print(f"entropy over 50k chars: {entropy_ms:.2f} ms")
    print(f"findings on corpus: {len(findings)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
