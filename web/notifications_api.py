"""
SNMK Notifications API
=====================
CRUD for notification rules, a redacted dispatch test and the dispatch log.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.notification_rules import (
    SUPPORTED_EVENTS,
    NotificationRuleError,
    notification_rules,
)

router = APIRouter(prefix="/api/notifications", tags=["Notifications"])


class RuleCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    event_type: str
    min_severity: str = "INFO"
    channel: str = "slack"
    enabled: bool = True


class RuleUpdate(BaseModel):
    enabled: bool | None = None
    min_severity: str | None = None


class DispatchTest(BaseModel):
    event_type: str = "critical_finding"
    severity: str = "CRITICAL"
    title: str = "SNMK notification test"
    summary: str = "This is a test notification; no evidence or credentials are included."
    context: dict[str, Any] = Field(default_factory=dict)


@router.get("/events")
async def list_events() -> dict[str, Any]:
    return {
        "events": [
            {"type": key, "label": value["label"], "default_severity": value["default_severity"]}
            for key, value in SUPPORTED_EVENTS.items()
        ]
    }


@router.get("/status")
async def notification_status() -> dict[str, Any]:
    credentials = notification_rules.slack_credentials()
    return {
        "channel": "slack",
        "configured": bool(credentials),
        "auth_method": (
            "bot_token" if credentials and credentials.get("bot_token")
            else ("webhook" if credentials else None)
        ),
        "note": "Configure SLACK_WEBHOOK_URL / SLACK_BOT_TOKEN or the Slack integration.",
    }


@router.get("/rules", dependencies=[Depends(require_role(["admin", "operator"]))])
async def list_rules() -> dict[str, Any]:
    rules = notification_rules.list_rules()
    return {"total": len(rules), "rules": rules}


@router.post("/rules", dependencies=[Depends(require_role(["admin", "operator"]))])
async def create_rule(req: RuleCreate) -> dict[str, Any]:
    try:
        return notification_rules.create_rule(
            name=req.name, event_type=req.event_type, min_severity=req.min_severity,
            channel=req.channel, enabled=req.enabled,
        )
    except NotificationRuleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.patch("/rules/{rule_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def update_rule(rule_id: str, req: RuleUpdate) -> dict[str, Any]:
    try:
        rule = notification_rules.update_rule(rule_id, enabled=req.enabled, min_severity=req.min_severity)
    except NotificationRuleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found.")
    return rule


@router.delete("/rules/{rule_id}", dependencies=[Depends(require_role(["admin", "operator"]))])
async def delete_rule(rule_id: str) -> dict[str, Any]:
    return {"rule_id": rule_id, "deleted": notification_rules.delete_rule(rule_id)}


@router.post("/dispatch-test", dependencies=[Depends(require_role(["admin"]))])
async def dispatch_test(req: DispatchTest) -> dict[str, Any]:
    """Dispatches a redacted test event through the matching rules."""
    try:
        return await notification_rules.dispatch(
            event_type=req.event_type, severity=req.severity, title=req.title,
            summary=req.summary, context=req.context,
        )
    except NotificationRuleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/log", dependencies=[Depends(require_role(["admin", "operator"]))])
async def dispatch_log(limit: int = 50) -> dict[str, Any]:
    entries = notification_rules.recent_log(limit)
    return {"total": len(entries), "entries": entries}
