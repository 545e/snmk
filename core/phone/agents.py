"""Specialized AI agents for the Mobile Intelligence Center.

Each agent is a permission-bounded step in the lookup workflow. The runner
records a structured task for every execution (agent id, task id, lookup id,
status, input/output JSON, confidence, timing, error) so results are
auditable and survive a frontend refresh. Agents never get shell, secret or
unrestricted network access: only the steps that need provider calls receive
the provider client, and only the privacy step may read consent records.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from core.phone.store import phone_store

logger = logging.getLogger("snmk.phone.agents")

# (agent_id, name, responsibility, permission boundary)
AGENT_MANIFESTS: tuple[tuple[str, str, str, str], ...] = (
    ("chief_mobile_intelligence", "Chief Mobile Intelligence Agent", "Coordinates the complete lookup workflow.", "orchestration"),
    ("authorization", "Authorization Agent", "Verifies lookup permission and records the authorization reference.", "consent_records"),
    ("number_validation", "Number Validation Agent", "Validates and normalizes the number locally.", "local_validation"),
    ("provider_selection", "API Provider Selection Agent", "Selects configured providers by capability, health and cost.", "provider_registry"),
    ("telecom_intelligence", "Telecom Intelligence Agent", "Analyses telecom metadata returned by providers.", "provider_results"),
    ("carrier_analysis", "Carrier Analysis Agent", "Separates original allocation from current carrier data.", "provider_results"),
    ("portability", "Number Portability Agent", "Evaluates supported portability metadata.", "provider_results"),
    ("geographic_intelligence", "Geographic Intelligence Agent", "Interprets numbering-plan geography without inventing coordinates.", "provider_results"),
    ("gis_mapping", "GIS Mapping Agent", "Selects the country/region reference used for map highlighting.", "provider_results"),
    ("fraud_risk", "Fraud Risk Analysis Agent", "Interprets supported fraud-risk indicators.", "provider_results"),
    ("sim_security", "SIM Security Agent", "Interprets authorized SIM-security signals (Unavailable when none).", "provider_results"),
    ("data_correlation", "Data Correlation Agent", "Compares provider responses and records conflicts.", "provider_results"),
    ("confidence_scoring", "Confidence Scoring Agent", "Scores reliability from documented factors.", "provider_results"),
    ("api_health", "API Health Agent", "Monitors provider connectivity and circuit state.", "provider_registry"),
    ("cost_optimization", "API Cost Optimization Agent", "Prevents unnecessary paid requests (cache, local-first).", "provider_registry"),
    ("privacy_protection", "Privacy Protection Agent", "Enforces consent, masking and data minimization.", "consent_records"),
    ("database", "Database Agent", "Validates persistence and data integrity.", "storage"),
    ("ai_code_audit", "AI Code Audit Agent", "Reviews the module output for implementation errors.", "analysis_only"),
    ("ai_autofix", "AI Auto-Fix Agent", "Proposes controlled repairs; never applies them without approval.", "analysis_only"),
    ("monitoring", "Monitoring Agent", "Monitors integration health and authorized jobs.", "read_only"),
    ("reporting", "Reporting Agent", "Generates professional reports from stored results.", "storage"),
    ("verification", "Independent Verification Agent", "Verifies results and remediation evidence.", "analysis_only"),
)

AGENTS_BY_ID = {aid: {"id": aid, "name": name, "responsibility": resp, "permission": perm}
               for aid, name, resp, perm in AGENT_MANIFESTS}


class AgentPermissionError(PermissionError):
    """Raised when a step asks for a capability its agent does not hold."""


class AgentTaskRunner:
    """Executes one step per agent and persists a structured task record."""

    def __init__(self, lookup_id: str, store=phone_store):
        self.lookup_id = lookup_id
        self.store = store
        self.tasks: list[dict[str, Any]] = []

    def _record(self, task: dict[str, Any]) -> dict[str, Any]:
        self.tasks.append(task)
        try:
            self.store.save_agent_task(task)
        except Exception:  # noqa: BLE001 - persistence failure must not hide the result
            logger.warning("Could not persist agent task %s", task.get("task_id"), exc_info=True)
        return task

    async def run(self, agent_id: str, fn: Callable[[], Awaitable[Any]],
                  input_data: dict[str, Any] | None = None,
                  granted_permission: str | None = None) -> Any:
        manifest = AGENTS_BY_ID.get(agent_id)
        if not manifest:
            raise AgentPermissionError(f"Unknown agent {agent_id}")
        if granted_permission and granted_permission not in ("orchestration", manifest["permission"]):
            raise AgentPermissionError(
                f"Agent {agent_id} holds '{manifest['permission']}', not '{granted_permission}'"
            )
        task_id = f"task_{uuid.uuid4().hex[:12]}"
        started = datetime.now(timezone.utc)
        task = {
            "task_id": task_id, "lookup_id": self.lookup_id, "agent_id": agent_id,
            "agent_name": manifest["name"], "status": "RUNNING",
            "input": input_data or {}, "output": None,
            "confidence": None, "started_at": started.isoformat(),
            "finished_at": None, "duration_ms": None, "error": None,
        }
        self._record(task)
        began = time.perf_counter()
        try:
            output = await fn()
            task.update({
                "status": "COMPLETED", "output": output,
                "confidence": (output or {}).get("confidence") if isinstance(output, dict) else None,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "duration_ms": round((time.perf_counter() - began) * 1000, 2),
            })
            self._record(task)
            return output
        except Exception as exc:
            task.update({
                "status": "FAILED", "error": str(exc)[:300],
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "duration_ms": round((time.perf_counter() - began) * 1000, 2),
            })
            self._record(task)
            raise


def list_agents() -> list[dict[str, Any]]:
    return [dict(a) for a in AGENTS_BY_ID.values()]
