"""Regression tests for the validation summary honesty rule.

Only findings whose analysis asserted verification may be reported as
confirmed. Heuristically classified findings are potential, not verified.
"""

from agents.exploit_validator_agent import summarize_validation
from core.models import Severity, VulnerabilityFinding


def _finding(verified: bool) -> VulnerabilityFinding:
    return VulnerabilityFinding(
        scan_id="scan_test",
        title="Example finding",
        severity=Severity.LOW,
        endpoint="https://app.example.test/",
        description="test fixture",
        verified=verified,
    )


def test_heuristic_findings_are_not_counted_as_confirmed():
    confirmed, potential = summarize_validation(
        [_finding(True), _finding(False), _finding(False), _finding(False)]
    )
    assert (confirmed, potential) == (1, 3)


def test_all_heuristic_is_zero_confirmed():
    assert summarize_validation([_finding(False), _finding(False)]) == (0, 2)


def test_empty_list():
    assert summarize_validation([]) == (0, 0)
