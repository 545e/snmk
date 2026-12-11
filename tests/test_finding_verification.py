"""Tests for the canonical finding-verification engine.

Covers the mandatory rules: verified transitions, evidence requirements,
scan-failure classification and history preservation.
"""

import pytest

from core.finding_verification import (
    FindingState,
    InvalidTransition,
    VerificationRecord,
    can_transition,
    classify_scan_outcome,
    transition,
)


def record(state=FindingState.POTENTIAL):
    return VerificationRecord(finding_id="F-001", state=state, reason="initial observation")


# --------------------------------------------------------------------------
# Mandatory transition rules
# --------------------------------------------------------------------------
class TestMandatoryTransitions:
    def test_potential_to_confirmed_after_verification(self):
        out = transition(record(), FindingState.CONFIRMED,
                         reason="reproduced on fixture", evidence_refs=["ev_123"])
        assert out.state is FindingState.CONFIRMED

    def test_potential_to_false_positive_after_documented_disproof(self):
        out = transition(record(), FindingState.FALSE_POSITIVE,
                         reason="parameterized query - input never reaches SQL text",
                         evidence_refs=["core/database.py:88"])
        assert out.state is FindingState.FALSE_POSITIVE

    def test_potential_to_inconclusive_after_insufficient_verification(self):
        out = transition(record(), FindingState.INCONCLUSIVE,
                         reason="endpoint unreachable during verification")
        assert out.state is FindingState.INCONCLUSIVE

    def test_confirmed_to_fixed_verified_only_after_retest(self):
        confirmed = transition(record(), FindingState.CONFIRMED,
                               reason="reproduced", evidence_refs=["ev_123"])
        fixed = transition(confirmed, FindingState.FIXED_VERIFIED,
                           reason="retest no longer reproduces", evidence_refs=["retest_456"])
        assert fixed.state is FindingState.FIXED_VERIFIED

    def test_source_edit_alone_cannot_mark_fixed(self):
        confirmed = transition(record(), FindingState.CONFIRMED,
                               reason="reproduced", evidence_refs=["ev_123"])
        with pytest.raises(InvalidTransition):
            # No retest evidence - only an intent to fix.
            transition(confirmed, FindingState.FIXED_VERIFIED, reason="code changed")

    def test_timeout_is_never_false_positive(self):
        for outcome in ("TIMEOUT", "NETWORK_ERROR", "AUTH_FAILED", "CRASHED", "SOMETHING_NEW"):
            assert classify_scan_outcome(outcome) is not FindingState.FALSE_POSITIVE

    def test_missing_binary_is_not_false_positive(self):
        assert classify_scan_outcome("SCANNER_MISSING") is FindingState.NOT_TESTED

    def test_not_tested_and_inconclusive_are_distinct(self):
        assert classify_scan_outcome("CANCELLED") is FindingState.NOT_TESTED
        assert classify_scan_outcome("TIMEOUT") is FindingState.INCONCLUSIVE
        assert FindingState.NOT_TESTED is not FindingState.INCONCLUSIVE

    def test_accepted_risk_keeps_finding_and_history(self):
        confirmed = transition(record(), FindingState.CONFIRMED,
                               reason="reproduced", evidence_refs=["ev_123"])
        accepted = transition(confirmed, FindingState.ACCEPTED_RISK,
                              reason="owner accepts documented risk", reviewer="owner@example")
        assert accepted.state is FindingState.ACCEPTED_RISK
        assert accepted.finding_id == "F-001"
        assert accepted.evidence_refs == ("ev_123",)  # evidence of the confirmed state survives
        assert len(accepted.history) == 2  # initial + confirmed
        assert accepted.history[-1].state is FindingState.CONFIRMED
        assert accepted.history[-1].history == ()  # no nested duplication


# --------------------------------------------------------------------------
# Validation rules
# --------------------------------------------------------------------------
class TestValidation:
    def test_disallowed_transition(self):
        assert not can_transition(FindingState.POTENTIAL, FindingState.FIXED_VERIFIED)
        with pytest.raises(InvalidTransition):
            transition(record(), FindingState.FIXED_VERIFIED,
                       reason="x", evidence_refs=["y"])

    def test_confirmed_requires_evidence(self):
        with pytest.raises(InvalidTransition):
            transition(record(), FindingState.CONFIRMED, reason="looks bad")

    def test_reason_is_required(self):
        with pytest.raises(InvalidTransition):
            transition(record(), FindingState.INCONCLUSIVE, reason="  ")

    def test_accepted_risk_requires_reviewer(self):
        confirmed = transition(record(), FindingState.CONFIRMED,
                               reason="reproduced", evidence_refs=["ev_123"])
        with pytest.raises(InvalidTransition):
            transition(confirmed, FindingState.ACCEPTED_RISK, reason="accept")

    def test_false_positive_requires_evidence(self):
        with pytest.raises(InvalidTransition):
            transition(record(), FindingState.FALSE_POSITIVE, reason="not real")

    def test_false_positive_can_only_reopen_as_potential(self):
        fp = transition(record(), FindingState.FALSE_POSITIVE,
                        reason="disproved", evidence_refs=["ev_1"])
        assert can_transition(fp.state, FindingState.POTENTIAL)
        assert not can_transition(fp.state, FindingState.CONFIRMED)

    def test_history_accumulates(self):
        r1 = transition(record(), FindingState.INCONCLUSIVE, reason="timeout")
        r2 = transition(r1, FindingState.CONFIRMED, reason="reproduced", evidence_refs=["ev"])
        assert [h.state for h in r2.history] == [FindingState.POTENTIAL, FindingState.INCONCLUSIVE]
        assert r2.to_dict()["state"] == "CONFIRMED"
