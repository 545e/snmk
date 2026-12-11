"""Tests for the VAPT benchmark harness (metrics math + real fixture run)."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

import vapt_benchmark as bench  # noqa: E402


def _result(cls, expected, verdict):
    return {"class": cls, "expected": expected, "verdict": verdict}


# --------------------------------------------------------------------------
# Metrics math
# --------------------------------------------------------------------------
class TestMetrics:
    def test_perfect_detection(self):
        m = bench.metrics([
            _result("sqli", "detected", "detected"),
            _result("sqli", "not_detected", "not_detected"),
        ])["sqli"]
        assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (1, 0, 1, 0)
        assert m["precision"] == 1.0
        assert m["recall"] == 1.0
        assert m["f1"] == 1.0

    def test_false_positive_and_false_negative(self):
        m = bench.metrics([
            _result("xss", "detected", "detected"),      # TP
            _result("xss", "detected", "not_detected"),  # FN
            _result("xss", "not_detected", "detected"),  # FP
            _result("xss", "not_detected", "not_detected"),  # TN
        ])["xss"]
        assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (1, 1, 1, 1)
        assert m["precision"] == 0.5
        assert m["recall"] == 0.5
        assert m["f1"] == 0.5

    def test_zero_denominators_are_none(self):
        m = bench.metrics([_result("ssrf", "not_detected", "not_detected")])["ssrf"]
        assert m["precision"] is None  # no positive verdicts
        assert m["recall"] is None     # no positive ground truth
        assert m["f1"] is None

    def test_inconclusive_is_excluded_and_counted(self):
        m = bench.metrics([
            _result("idor", "inconclusive", "not_detected"),
            _result("idor", "detected", "inconclusive"),
            _result("idor", "detected", "detected"),
        ])["idor"]
        assert m["inconclusive"] == 2
        assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (1, 0, 0, 0)

    def test_unwired_cases_are_counted_not_scored(self):
        m = bench.metrics([_result("network", "detected", "unwired")])["network"]
        assert m["unwired"] == 1
        assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (0, 0, 0, 0)

    def test_overall_aggregates_classes(self):
        summary = bench.metrics([
            _result("sqli", "detected", "detected"),
            _result("xss", "not_detected", "not_detected"),
        ])
        assert summary["__overall__"]["tp"] == 1
        assert summary["__overall__"]["tn"] == 1


# --------------------------------------------------------------------------
# Real fixtures end-to-end
# --------------------------------------------------------------------------
class TestFixtures:
    def test_every_fixture_matches_its_label(self):
        cases = bench.load_cases()
        assert cases, "no fixtures found"
        results = bench.run(cases)
        mismatches = [r for r in results if not r["match"]]
        assert not mismatches, mismatches

    def test_sqli_and_path_traversal_are_perfect(self):
        summary = bench.metrics(bench.run(bench.load_cases()))
        for cls in ("sqli", "path_traversal"):
            assert summary[cls]["precision"] == 1.0
            assert summary[cls]["recall"] == 1.0
            assert summary[cls]["inconclusive"] == 1
