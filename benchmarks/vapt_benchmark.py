"""VAPT accuracy benchmark harness.

Ground truth lives in each fixture's ``label.json``; the scanner never reads
the labels - only this harness does, after the detector produced its verdict.

Layout::

    benchmarks/vapt_fixtures/<class>/<case>/label.json
    benchmarks/vapt_fixtures/<class>/<case>/<input files>

Each label declares:

    {"id", "class", "case": vulnerable|secure|mitigated|inconclusive,
     "expected": detected|not_detected|inconclusive, "ground_truth", ...}

Metrics treat "detected" as the positive verdict:

    TP = vulnerable case, detected          FP = secure/mitigated case, detected
    FN = vulnerable case, not detected       TN = secure/mitigated case, not detected

Inconclusive cases are excluded from the confusion matrix and reported
separately. Zero denominators yield ``None``, never a misleading percentage.

Usage::

    python benchmarks/vapt_benchmark.py [--class sqli] [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

CASES_ROOT = Path(__file__).resolve().parent / "vapt_fixtures"

Verdict = str  # "detected" | "not_detected" | "inconclusive"


# ---------------------------------------------------------------------------
# Detectors - one real SNMK component per class, no mocks.
# ---------------------------------------------------------------------------
def detect_sqli(case_dir: Path, label: dict) -> Verdict:
    """Error-based SQL injection signature detection."""
    from core.sqli_engine import SQLiEngine

    text = (case_dir / "response.txt").read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return "inconclusive"
    engine = SQLiEngine().detect_db_engine(text)
    return "detected" if engine else "not_detected"


def detect_path_traversal(case_dir: Path, label: dict) -> Verdict:
    """Directory-escape detection through the canonical path guard."""
    from core.app_security import safe_resolve_path

    raw = (case_dir / "request.txt").read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        return "inconclusive"
    base = os.path.abspath(label.get("base") or "sandbox")
    try:
        safe_resolve_path(base, raw)
    except Exception as exc:  # noqa: BLE001 - classify the refusal
        msg = str(exc).lower()
        if "traversal" in msg or "security violation" in msg:
            return "detected"
        return "inconclusive"
    return "not_detected"


def detect_secrets(case_dir: Path, label: dict) -> Verdict:
    """GhostJS secret scanner (150+ patterns + entropy suppression)."""
    from core.js_intelligence import JavaScriptSecretScanner

    text = (case_dir / "input.js").read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return "inconclusive"
    findings = JavaScriptSecretScanner().scan(text)
    return "detected" if findings else "not_detected"


def _make_xss_handler(mode: str):
    """Local HTTP fixture: reflects the 'q' parameter per mode."""
    import html as _html
    import urllib.parse as _up
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server API
            query = _up.parse_qs(_up.urlparse(self.path).query)
            value = (query.get("q") or [""])[0]
            if mode == "inconclusive":
                self.send_response(500)
                self.end_headers()
                return
            if mode == "secure":
                body, ctype = f"<html><body>Echo: {_html.escape(value)}</body></html>", "text/html"
            elif mode == "mitigated":
                body, ctype = f"Echo: {value}", "text/plain"
            else:
                body, ctype = f"<html><body>Echo: {value}</body></html>", "text/html"
            payload = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    return Handler


def detect_xss(case_dir: Path, label: dict) -> Verdict:
    """Reflected-XSS prober against a controlled local fixture server."""
    import asyncio
    import threading
    from http.server import ThreadingHTTPServer

    import httpx

    from core.injection_suite import InjectionSuite

    mode = label.get("case", "vulnerable")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_xss_handler(mode))
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{port}/search?q=test"

        async def probe():
            async with httpx.AsyncClient() as client:
                return await InjectionSuite(timeout_sec=3).audit_xss(client, "bench", url, "q")

        findings = asyncio.run(probe())
        if findings:
            return "detected"
        try:
            status = httpx.get(url, timeout=3).status_code
        except Exception:  # noqa: BLE001 - unreachable fixture is inconclusive
            return "inconclusive"
        return "inconclusive" if status >= 500 else "not_detected"
    finally:
        server.shutdown()
        server.server_close()


def detect_network(case_dir: Path, label: dict) -> Verdict:
    """Nmap XML port-state preservation.

    A vulnerable case carries an OPEN|FILTERED port: 'detected' means the
    parser preserved the ambiguity. For unambiguous cases 'detected' means a
    state was corrupted (a pipeline defect), so a clean parse is 'not_detected'.
    """
    from core.nmap_scan_engine import parse_nmap_xml

    xml = (case_dir / "ports.xml").read_text(encoding="utf-8", errors="replace")
    expected = label.get("expected_states") or {}
    if not expected:
        return "inconclusive"
    try:
        result = parse_nmap_xml(xml)
        ports = result.ports if hasattr(result, "ports") else result.get("ports", [])
        states = {str(p.get("port")): str(p.get("state", "")).lower() for p in ports}
    except Exception:  # noqa: BLE001 - malformed scanner output
        return "inconclusive"
    matched = all(states.get(port) == state for port, state in expected.items())
    ambiguous = "open|filtered" in expected.values()
    if ambiguous:
        return "detected" if matched else "not_detected"
    return "not_detected" if matched else "detected"


def detect_ssrf(case_dir: Path, label: dict) -> Verdict:
    """SSRF/scope guard: 'detected' means a dangerous destination was blocked."""
    from core.scope_policy import scope_policy

    url = (case_dir / "request.txt").read_text(encoding="utf-8", errors="replace").strip()
    try:
        result = scope_policy.validate_target(
            url,
            explicit_lab_authorization=bool(label.get("lab_authorized")),
            resolved_ips=label.get("resolved_ips"),
        )
    except Exception:  # noqa: BLE001 - guard crashed: no conclusion
        return "inconclusive"
    if result.is_allowed:
        return "not_detected"
    reason = str(result.reason).lower()
    return "detected" if "ssrf" in reason else "inconclusive"


DETECTORS: dict[str, Callable[[Path, dict], Verdict]] = {
    "sqli": detect_sqli,
    "path_traversal": detect_path_traversal,
    "secrets": detect_secrets,
    "xss": detect_xss,
    "network": detect_network,
    "ssrf": detect_ssrf,
}


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------
def load_cases(class_filter: str | None = None) -> list[tuple[Path, dict]]:
    cases = []
    if not CASES_ROOT.is_dir():
        return cases
    for label_path in sorted(CASES_ROOT.glob("*/*/label.json")):
        label = json.loads(label_path.read_text(encoding="utf-8"))
        if class_filter and label.get("class") != class_filter:
            continue
        cases.append((label_path.parent, label))
    return cases


def run(cases: list[tuple[Path, dict]]) -> list[dict]:
    results = []
    for case_dir, label in cases:
        cls = label.get("class", "")
        detector = DETECTORS.get(cls)
        if detector is None:
            verdict, error = "unwired", f"no detector registered for class {cls!r}"
        else:
            try:
                verdict, error = detector(case_dir, label), None
            except Exception as exc:  # noqa: BLE001 - record, never hide
                verdict, error = "inconclusive", f"{exc.__class__.__name__}: {exc}"
        results.append({
            "id": label.get("id"),
            "class": cls,
            "case": label.get("case"),
            "expected": label.get("expected"),
            "verdict": verdict,
            "match": verdict == label.get("expected"),
            "ground_truth": label.get("ground_truth"),
            "error": error,
        })
    return results


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def metrics(results: list[dict]) -> dict:
    """Confusion matrix and precision/recall/F1, overall and per class."""
    buckets: dict[str, dict] = {}

    def bucket(name: str) -> dict:
        return buckets.setdefault(name, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "inconclusive": 0, "unwired": 0})

    for r in results:
        b = bucket(r["class"])
        expected, verdict = r["expected"], r["verdict"]
        if verdict == "unwired":
            b["unwired"] += 1
        elif expected == "inconclusive" or verdict == "inconclusive":
            b["inconclusive"] += 1
        elif expected == "detected" and verdict == "detected":
            b["tp"] += 1
        elif expected == "detected" and verdict == "not_detected":
            b["fn"] += 1
        elif expected == "not_detected" and verdict == "detected":
            b["fp"] += 1
        else:
            b["tn"] += 1

    totals = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "inconclusive": 0, "unwired": 0}
    for b in buckets.values():
        for key in totals:
            totals[key] += b[key]

    def summarize(b: dict) -> dict:
        precision = _ratio(b["tp"], b["tp"] + b["fp"])
        recall = _ratio(b["tp"], b["tp"] + b["fn"])
        f1 = None
        if precision is not None and recall is not None and precision + recall:
            f1 = round(2 * precision * recall / (precision + recall), 4)
        return {**b, "precision": precision, "recall": recall, "f1": f1}

    return {cls: summarize(b) for cls, b in buckets.items()} | {"__overall__": summarize(totals)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the SNMK VAPT accuracy benchmark")
    parser.add_argument("--class", dest="class_filter", default=None, help="only one vulnerability class")
    parser.add_argument("--json", dest="json_out", default=None, help="write full results to this file")
    args = parser.parse_args(argv)

    cases = load_cases(args.class_filter)
    if not cases:
        print("No benchmark cases found.")
        return 2

    results = run(cases)
    summary = metrics(results)

    print(f"{'class':<16}{'case':<14}{'expected':<14}{'verdict':<14}match")
    for r in results:
        mark = "OK" if r["match"] else "MISMATCH"
        print(f"{r['class']:<16}{r['case']:<14}{str(r['expected']):<14}{r['verdict']:<14}{mark}"
              + (f"  ({r['error']})" if r.get("error") else ""))

    print("\nMetrics (detected = positive):")
    for cls, m in summary.items():
        print(f"  {cls:<14} TP={m['tp']} FP={m['fp']} TN={m['tn']} FN={m['fn']} "
              f"inconclusive={m['inconclusive']} unwired={m['unwired']} "
              f"precision={m['precision']} recall={m['recall']} f1={m['f1']}")

    if args.json_out:
        payload = {"dataset": "vapt_fixtures", "version": 1, "results": results, "metrics": summary}
        Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
