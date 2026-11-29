"""
Category F: Automation Plugins
Integrates SNMK's AutomationEngine workflows and scheduled workflow checks with
scope validation and explicit approval requirements for active runs.
"""

from __future__ import annotations

import time
from typing import Any

from core.automation_engine import automation_engine
from core.scope_policy import validate_tool_target
from core.time_utils import elapsed_seconds, utc_iso
from plugins.sdk import BasePlugin, PluginContext, PluginExecutionResult, PluginHealthStatus


class AutomationWorkflowPlugin(BasePlugin):
    """Bridges SNMK AutomationEngine workflows and scheduled triggers."""

    def health_check(self) -> PluginHealthStatus:
        workflows = automation_engine.list_workflows()
        scheduled = automation_engine.get_scheduled_workflows()
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message=f"{len(workflows)} workflows registered ({len(scheduled)} scheduled)",
            details={"workflow_count": len(workflows), "scheduled_count": len(scheduled)},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        action = str(request.get("action") or "list").strip().lower()
        if action == "list":
            workflows = automation_engine.list_workflows()
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED",
                success=True,
                executed=True,
                summary=f"Retrieved {len(workflows)} automation workflow(s)",
                data={"workflows": workflows[:25]},
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        workflow_id = str(request.get("workflow_id") or "").strip()
        target = str(request.get("target") or "").strip()
        approved = bool(request.get("approved", False))
        if not workflow_id or not target:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=False,
                error="Running an automation workflow requires 'workflow_id' and 'target'",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        if not approved:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="DENIED",
                success=False,
                executed=False,
                error="Explicit operator approval ('approved=true') is required to run automation workflows",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        scope = validate_tool_target(target, tool_id=self.plugin_id)
        if not scope.is_allowed:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="DENIED",
                success=False,
                executed=False,
                error=f"Scope Policy Refusal: {scope.reason}",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        res = await automation_engine.execute_workflow(
            workflow_id=workflow_id,
            target=target,
            initiated_by=context.actor if context else "plugin",
        )
        ok = res.get("status") not in ("FAILED", "ERROR")
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED" if ok else "FAILED",
            success=ok,
            executed=True,
            summary=f"Workflow '{workflow_id}' finished with status {res.get('status')}",
            data=res,
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )
