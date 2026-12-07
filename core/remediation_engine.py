"""
SWA AI — Unified Remediation Lifecycle & Retest Verification Engine
Manages the complete lifecycle:
DISCOVERED → TRIAGED → ASSIGNED → IN PROGRESS → FIX SUBMITTED → RETEST → VERIFIED → CLOSED.
Handles Risk Acceptance with documented rationale, False Positive suppression,
and active retesting verification against targets.
"""

import datetime
from typing import Any

import httpx

from core.database import db
from core.intelligence_models import FindingLifecycleStatus, RemediationTicket
from core.models import VulnerabilityFinding
from core.queue_manager import queue_manager

from core import tls_policy
from core.error_sanitizer import safe_error


class RemediationEngine:
    """Orchestrates vulnerability lifecycle management, tickets, assignment, and automated retest."""

    @staticmethod
    def create_ticket_from_finding(finding: VulnerabilityFinding, target: str) -> RemediationTicket:
        """Initializes a remediation lifecycle ticket for a newly discovered vulnerability."""
        ticket = RemediationTicket(
            finding_id=finding.id,
            scan_id=finding.scan_id,
            target=target,
            title=finding.title,
            severity=finding.severity.value,
            lifecycle_status=FindingLifecycleStatus.DISCOVERED,
            owner="Unassigned",
            patch_code=finding.remediation_patch,
            mitigation_guidance=finding.remediation_advice,
            history=[{
                "from_status": "NONE",
                "to_status": FindingLifecycleStatus.DISCOVERED.value,
                "actor": "VulnHunterAgent",
                "reason": "Initial discovery from security assessment",
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
            }]
        )
        db.save_remediation_ticket(ticket.model_dump())
        return ticket

    @staticmethod
    async def transition_ticket(
        ticket_id: str,
        new_status: FindingLifecycleStatus,
        actor: str = "Security Analyst",
        reason: str = "",
        owner: str | None = None,
        suppression_reason: str | None = None
    ) -> RemediationTicket | None:
        """Transitions a finding ticket across the lifecycle state machine."""
        ticket_dict = db.get_remediation_ticket(ticket_id)
        if not ticket_dict:
            return None

        ticket = RemediationTicket(**ticket_dict)
        prev_status = ticket.lifecycle_status

        # Invariants: a resolved state needs real retest evidence, a closure
        # needs a resolved/accepted state, and suppressions need a rationale.
        if new_status != prev_status:
            if new_status in (
                FindingLifecycleStatus.VERIFIED,
                FindingLifecycleStatus.RESOLVED_VERIFIED,
            ) and (ticket.retest_status or "") != "VERIFIED_RESOLVED":
                raise ValueError(
                    "Cannot mark a finding resolved without a successful retest (retest_status=VERIFIED_RESOLVED)."
                )
            if new_status == FindingLifecycleStatus.CLOSED and prev_status not in (
                FindingLifecycleStatus.VERIFIED,
                FindingLifecycleStatus.RESOLVED_VERIFIED,
                FindingLifecycleStatus.ACCEPTED_RISK,
                FindingLifecycleStatus.FALSE_POSITIVE,
            ):
                raise ValueError(
                    f"Cannot close a ticket from {prev_status.value}; resolve or accept it first."
                )
            if new_status in (
                FindingLifecycleStatus.ACCEPTED_RISK,
                FindingLifecycleStatus.FALSE_POSITIVE,
                FindingLifecycleStatus.DUPLICATE,
            ) and not (suppression_reason or reason):
                raise ValueError(
                    f"{new_status.value} requires a documented reason or suppression_reason."
                )

        # Update fields
        ticket.lifecycle_status = new_status
        if owner:
            ticket.owner = owner
        if suppression_reason:
            ticket.suppression_reason = suppression_reason

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        ticket.history.append({
            "from_status": prev_status.value,
            "to_status": new_status.value,
            "actor": actor,
            "reason": reason or f"Transitioned from {prev_status.value} to {new_status.value}",
            "timestamp": now_iso
        })
        ticket.updated_at = now_iso

        db.save_remediation_ticket(ticket.model_dump())

        # Sync finding row
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            UPDATE findings
            SET lifecycle_status = ?, owner = ?, suppression_reason = ?
            WHERE id = ?
            """, (new_status.value, ticket.owner, suppression_reason, ticket.finding_id))
            conn.commit()

        db.record_audit_log(
            action=f"REMEDIATION_STATUS:{new_status.value}",
            actor=actor,
            details=f"Ticket: {ticket.id} | Finding: {ticket.finding_id} | Reason: {reason}"
        )

        await queue_manager.broadcast_event("REMEDIATION_UPDATED", ticket.model_dump())
        return ticket

    @staticmethod
    async def _probe_retest(method: str, test_url: str, finding_dict) -> tuple[str, str]:
        """Return (status, evidence) for one non-destructive retest probe."""
        try:
            async with httpx.AsyncClient(**tls_policy.client_kwargs(timeout=8.0)) as client:
                res = await client.request(method, test_url)
                if res.status_code in (404, 410):
                    return "VERIFIED_RESOLVED", f"Endpoint now returns HTTP {res.status_code} (Removed/Unreachable)."
                if res.status_code in (401, 403):
                    return "VERIFIED_RESOLVED", (
                        "Endpoint now strictly enforces authentication/authorization "
                        f"(HTTP {res.status_code})."
                    )
                if finding_dict.parameter and finding_dict.parameter in res.text:
                    return "FAILED_PERSISTS", (
                        f"Endpoint is reachable (HTTP {res.status_code}) and reflection "
                        "persists in response body."
                    )
                # A 200 without reflection does NOT prove the vulnerability is
                # gone (blind/boolean/time-based classes leave no reflection).
                return "INCONCLUSIVE", (
                    f"Endpoint responded with HTTP {res.status_code} and the test payload "
                    "is no longer reflected; manual verification is required."
                )
        except Exception as e:
            # An unreachable endpoint is not proof of remediation: the host
            # could be down, filtered or renamed.
            return "INCONCLUSIVE", safe_error(
                "Retest could not reach the endpoint; remediation is NOT verified.", e
            )

    @staticmethod
    async def run_retest(ticket_id: str, actor: str = "Retest Specialist Agent") -> dict[str, Any]:
        """
        Executes an automated retest probe against the vulnerable endpoint
        to verify if the vulnerability has been resolved or still persists.
        """
        ticket_dict = db.get_remediation_ticket(ticket_id)
        if not ticket_dict:
            return {"status": "ERROR", "message": "Ticket not found"}

        finding_dict = db.get_finding(ticket_dict.get("finding_id"))
        if not finding_dict:
            return {"status": "ERROR", "message": "Associated finding record not found"}

        endpoint = finding_dict.endpoint
        method = finding_dict.method or "GET"

        # Safe non-destructive probe to endpoint
        test_url = endpoint if "://" in endpoint else f"http://{endpoint}"
        status_result, retest_evidence = await RemediationEngine._probe_retest(method, test_url, finding_dict)

        ticket_dict["retest_status"] = status_result
        ticket_dict["retest_evidence"] = retest_evidence
        db.save_remediation_ticket(ticket_dict)

        if status_result == "VERIFIED_RESOLVED":
            target_status = FindingLifecycleStatus.VERIFIED
        elif status_result == "FAILED_PERSISTS":
            target_status = FindingLifecycleStatus.IN_PROGRESS
        else:
            # Inconclusive: record the evidence but do not change the verdict.
            target_status = None

        if target_status is not None:
            await RemediationEngine.transition_ticket(
                ticket_id=ticket_id,
                new_status=target_status,
                actor=actor,
                reason=f"Automated retest outcome: {status_result}. Evidence: {retest_evidence}"
            )

        return {
            "ticket_id": ticket_id,
            "status": status_result,
            "lifecycle_status": target_status.value if target_status else "UNCHANGED",
            "evidence": retest_evidence
        }


remediation_engine = RemediationEngine()
