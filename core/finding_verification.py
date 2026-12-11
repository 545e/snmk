"""Canonical finding-verification states, transitions and audit records.

Every scanner, plugin and agent result should be classified here before it is
reported. The rules mirror the platform's honesty requirements:

* a scanner observation is not a vulnerability;
* a timeout, missing binary or failed authentication never becomes
  FALSE_POSITIVE;
* FIXED_VERIFIED requires retest evidence, not merely a code change;
* severity, confidence and validation state stay separate concepts.

The module is dependency-free and stores no raw secret or payload: records
carry references (evidence ids / URLs / file:line) and short reasons only.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Iterable

__all__ = [
    "FindingState",
    "InvalidTransition",
    "VerificationRecord",
    "SCAN_OUTCOME_STATES",
    "can_transition",
    "classify_scan_outcome",
    "transition",
]


class FindingState(str, Enum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    INCONCLUSIVE = "INCONCLUSIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    FIXED_VERIFIED = "FIXED_VERIFIED"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    NOT_TESTED = "NOT_TESTED"


class InvalidTransition(ValueError):
    """Raised when a state change is not allowed or lacks required evidence."""


# Allowed state changes. Anything not listed is refused.
_TRANSITIONS: dict[FindingState, frozenset[FindingState]] = {
    FindingState.NOT_TESTED: frozenset({
        FindingState.POTENTIAL,
        FindingState.INCONCLUSIVE,
        FindingState.FALSE_POSITIVE,
        FindingState.CONFIRMED,
    }),
    FindingState.POTENTIAL: frozenset({
        FindingState.CONFIRMED,
        FindingState.INCONCLUSIVE,
        FindingState.FALSE_POSITIVE,
    }),
    FindingState.INCONCLUSIVE: frozenset({
        FindingState.CONFIRMED,
        FindingState.FALSE_POSITIVE,
        FindingState.POTENTIAL,
        FindingState.NOT_TESTED,
    }),
    FindingState.CONFIRMED: frozenset({
        FindingState.FIXED_VERIFIED,
        FindingState.ACCEPTED_RISK,
    }),
    FindingState.FIXED_VERIFIED: frozenset({
        # A regression can reopen a fixed finding after retest.
        FindingState.CONFIRMED,
    }),
    FindingState.FALSE_POSITIVE: frozenset({
        # Only a new, documented observation may reopen it.
        FindingState.POTENTIAL,
    }),
    FindingState.ACCEPTED_RISK: frozenset({
        # Risk can be re-evaluated or remediated later.
        FindingState.CONFIRMED,
        FindingState.FIXED_VERIFIED,
    }),
}


def can_transition(current: FindingState, target: FindingState) -> bool:
    """True when ``current -> target`` is an allowed state change."""
    return target in _TRANSITIONS.get(current, frozenset())


# Evidence required before a state may be entered.
_REQUIRES_EVIDENCE = {
    FindingState.CONFIRMED,
    FindingState.FALSE_POSITIVE,
    FindingState.FIXED_VERIFIED,
}


@dataclass(frozen=True)
class VerificationRecord:
    """Immutable verification record for one finding.

    ``history`` keeps every previous record so a later state never erases the
    evidence that justified an earlier one (ACCEPTED_RISK and FIXED_VERIFIED
    included).
    """

    finding_id: str
    state: FindingState
    reason: str
    evidence_refs: tuple[str, ...] = ()
    reviewer: str | None = None
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    )
    history: tuple["VerificationRecord", ...] = ()

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "state": self.state.value,
            "reason": self.reason,
            "evidence_refs": list(self.evidence_refs),
            "reviewer": self.reviewer,
            "timestamp": self.timestamp,
            "history_length": len(self.history),
        }


def transition(
    record: VerificationRecord,
    target: FindingState,
    *,
    reason: str,
    evidence_refs: Iterable[str] = (),
    reviewer: str | None = None,
) -> VerificationRecord:
    """Return a new record in ``target`` state, validating the change.

    Rules:
    * only allowed transitions are accepted;
    * CONFIRMED, FALSE_POSITIVE and FIXED_VERIFIED need a reason and at least
      one evidence reference (a code edit alone is not retest evidence);
    * ACCEPTED_RISK needs a named reviewer.
    """
    if not can_transition(record.state, target):
        raise InvalidTransition(f"{record.state.value} -> {target.value} is not allowed")
    refs = tuple(r for r in evidence_refs if r)
    if not (reason or "").strip():
        raise InvalidTransition(f"{target.value} requires a documented reason")
    # Evidence accumulates: a later state (ACCEPTED_RISK, FIXED_VERIFIED)
    # must not erase the references that justified an earlier one.
    accumulated = tuple(dict.fromkeys((*record.evidence_refs, *refs)))
    if target in _REQUIRES_EVIDENCE and not refs:
        raise InvalidTransition(f"{target.value} requires at least one evidence reference")
    if target is FindingState.ACCEPTED_RISK and not (reviewer or "").strip():
        raise InvalidTransition("ACCEPTED_RISK requires a named reviewer")
    return VerificationRecord(
        finding_id=record.finding_id,
        state=target,
        reason=reason.strip(),
        evidence_refs=accumulated,
        reviewer=reviewer or record.reviewer,
        history=record.history + (replace(record, history=()),),
    )


# Scanner execution outcomes and the state they may produce.
# None of them can ever become FALSE_POSITIVE automatically.
SCAN_OUTCOME_STATES: dict[str, FindingState] = {
    "COMPLETED": FindingState.POTENTIAL,      # results still need verification
    "TIMEOUT": FindingState.INCONCLUSIVE,
    "CANCELLED": FindingState.NOT_TESTED,
    "SCANNER_MISSING": FindingState.NOT_TESTED,
    "TOOL_UNAVAILABLE": FindingState.NOT_TESTED,
    "AUTH_FAILED": FindingState.INCONCLUSIVE,
    "NETWORK_ERROR": FindingState.INCONCLUSIVE,
    "CRASHED": FindingState.INCONCLUSIVE,
}


def classify_scan_outcome(outcome: str) -> FindingState:
    """Map a scanner execution outcome to a finding state.

    Unknown outcomes are INCONCLUSIVE - never FALSE_POSITIVE - because an
    unclassified failure says nothing about the vulnerability claim.
    """
    return SCAN_OUTCOME_STATES.get((outcome or "").strip().upper(), FindingState.INCONCLUSIVE)
