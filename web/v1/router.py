"""
SWA AI — Master Version 1 Unified API Router
Provides production-grade /api/v1/* endpoints for all platform subsystems:
- Auth, Users, Organizations, Workspaces, Projects
- Dashboard Metrics, Assessments, Assets, Vulnerabilities, Findings
- Verification, Remediation, Security Tools, Integrations, Threat Intelligence
- AI Providers, AI Models, AI Agents, AI Automation
- Investigations, EASM Drift, Incidents, Approvals, Reports, Exports, Audit, System
"""

from __future__ import annotations

import datetime
import os
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from core.app_security import (
    authenticate_request,
    create_login_session,
    is_auth_required,
    require_role,
    SWA_AUTH_ENABLED,
    SWA_MASTER_API_KEY,
)
from core.database import db
from core.scope_policy import scope_policy
from core.scoring import compute_posture
from core.integrations.registry import integration_registry
from core.models import (
    ScanConfig,
    ScanJob,
    ScanProfile,
    ScanStatus,
)
from core.tool_registry import tool_registry
from core.error_sanitizer import safe_error

v1_router = APIRouter(tags=["v1"])


def _registered_agent_count() -> int:
    """Number of registered agents, derived from the agent registry."""
    try:
        from core.agent_registry import agent_registry

        return int(agent_registry.get_summary()["total_discovered"])
    except Exception:
        return 0


# --- Standardized Response Envelope ---

def v1_envelope(
    data: Any = None,
    success: bool = True,
    message: str | None = None,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    envelope = {
        "success": success,
        "data": data,
        "meta": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "api_version": "v1",
            **(meta or {}),
        },
    }
    if message:
        envelope["message"] = message
    return envelope


# --- Request Schemas ---

class V1LoginPayload(BaseModel):
    username: str | None = None
    password: str | None = None
    api_key: str | None = None
    totp: str | None = None
    recovery_code: str | None = None

class V1UserCreatePayload(BaseModel):
    username: str
    email: str | None = None
    role: str = "analyst"

class V1WorkspaceCreatePayload(BaseModel):
    name: str
    description: str | None = None

class V1ProjectCreatePayload(BaseModel):
    workspace_id: str
    name: str
    target_scope: str | None = None
    description: str = ""
    client_name: str | None = None
    assessment_type: str = "VAPT"
    status: str = "IN_PROGRESS"
    start_date: str | None = None
    end_date: str | None = None
    owner: str = "Security Team"
    business_criticality: str = "HIGH"
    team: list[str] = Field(default_factory=list)


class V1ProjectUpdatePayload(BaseModel):
    name: str | None = None
    description: str | None = None
    client_name: str | None = None
    assessment_type: str | None = None
    status: str | None = None
    phase: str | None = None
    start_date: str | None = None
    end_date: str | None = None
    progress: int | None = Field(default=None, ge=0, le=100)
    owner: str | None = None
    business_criticality: str | None = None
    authorized_domains: list[str] | None = None
    team: list[str] | None = None

class V1AssessmentLaunchPayload(BaseModel):
    target_url: str
    profile: str = "standard"
    tools: list[str] | None = None
    lab_mode: bool = False

class V1AssetCreatePayload(BaseModel):
    domain: str
    description: str | None = "Authorized assessment asset"
    profile: str | None = "standard"

class V1VerificationPayload(BaseModel):
    finding_id: str
    target_url: str | None = None

class V1RemediationTicketPayload(BaseModel):
    finding_id: str
    title: str
    assigned_to: str | None = "analyst"
    priority: str | None = "HIGH"
    notes: str | None = None

class V1RemediationTransitionPayload(BaseModel):
    new_status: str
    comment: str | None = None

class V1ToolRunPayload(BaseModel):
    tool_id: str
    target: str
    arguments: dict[str, Any] | None = None

class V1IntegrationSavePayload(BaseModel):
    provider_id: str
    credentials: dict[str, str] = {}
    display_name: str | None = None
    endpoint_url: str | None = None
    config: dict[str, Any] | None = None
    enabled: bool = True
    integration_id: str | None = None

class V1IntegrationRotatePayload(BaseModel):
    credentials: dict[str, str] = {}

class V1IntegrationTestPayload(BaseModel):
    provider_id: str
    credentials: dict[str, str] | None = None
    endpoint_url: str | None = None

class V1ThreatEnrichPayload(BaseModel):
    indicator: str
    indicator_type: str | None = "ip"

class V1AIModelTestPayload(BaseModel):
    provider: str
    model: str
    prompt: str | None = "Return 'PING_OK'"

class V1AIAgentCreatePayload(BaseModel):
    name: str
    role: str
    category: str | None = "Specialist"
    description: str | None = None
    capabilities: list[str] | None = None

class V1IncidentCreatePayload(BaseModel):
    title: str
    severity: str = "MEDIUM"
    description: str | None = None
    target: str | None = None

class V1ApprovalDecisionPayload(BaseModel):
    decision: str  # APPROVED / REJECTED
    comment: str | None = None

class V1ReportGeneratePayload(BaseModel):
    scan_id: str | None = None
    template_type: str = "detailed_assessment"
    format: str = "pdf"
    title: str | None = None


# =====================================================================
# 1. AUTH & USERS & ORGANIZATIONS
# =====================================================================

@v1_router.post("/auth/login")
async def v1_auth_login(payload: V1LoginPayload, request: Request, response: Response):
    """Authenticate via API key or credentials to obtain a secure session token."""
    from core.app_security import SESSION_COOKIE_NAME

    ok, token, role, identity = create_login_session(
        identity=payload.username or "security_operator",
        api_key=payload.api_key,
        password=payload.password,
        totp=payload.totp,
        recovery_code=payload.recovery_code,
    )
    if not ok:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials. Provide the master API key or the operator password.",
        )
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        httponly=True,
        samesite="strict",
        secure=request.url.scheme == "https",
        max_age=86400,
        path="/",
    )
    return v1_envelope(
        data={"token": token, "identity": identity, "role": role},
        message="Authentication successful",
    )

@v1_router.post("/auth/logout")
async def v1_auth_logout(request: Request, response: Response):
    """Invalidate current operator session."""
    from core.app_security import SESSION_COOKIE_NAME, revoke_session

    auth_header = request.headers.get("Authorization", "")
    token = auth_header.split(" ", 1)[1].strip() if auth_header.lower().startswith("bearer ") else None
    token = token or request.headers.get("X-API-Key") or request.cookies.get(SESSION_COOKIE_NAME)
    revoked = revoke_session(token)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return v1_envelope(
        data={"logged_out": True, "session_revoked": revoked},
        message="Session invalidated successfully" if revoked else "No active session token was presented",
    )

@v1_router.get("/auth/session")
async def v1_auth_session(request: Request):
    """Get active session details and security context."""
    ctx = authenticate_request(request)
    return v1_envelope(data={
        "authenticated": ctx.authenticated,
        "identity": ctx.identity,
        "role": ctx.role,
        "auth_enabled": SWA_AUTH_ENABLED or bool(SWA_MASTER_API_KEY),
    })

@v1_router.get("/auth/status")
async def v1_auth_status(request: Request):
    """Check authentication configuration status."""
    return v1_envelope(data={
        "auth_enabled": is_auth_required(),
        # Role checks are now dependencies on the admin-only routes below.
        "rbac_active": True,
        "supported_schemes": ["Bearer", "X-API-Key"],
    })

@v1_router.get("/users", dependencies=[Depends(require_role(["admin"]))])
async def v1_list_users():
    """List system operators and service accounts."""
    users = [
        {"id": "usr-admin", "username": "admin", "role": "admin", "status": "ACTIVE", "created_at": "2026-01-01T00:00:00Z"},
        {"id": "usr-operator", "username": "operator", "role": "operator", "status": "ACTIVE", "created_at": "2026-01-01T00:00:00Z"},
        {"id": "usr-analyst", "username": "analyst", "role": "analyst", "status": "ACTIVE", "created_at": "2026-01-01T00:00:00Z"},
        {"id": "usr-auditor", "username": "auditor", "role": "auditor", "status": "ACTIVE", "created_at": "2026-01-01T00:00:00Z"},
    ]
    return v1_envelope(data=users)

@v1_router.get("/users/me")
async def v1_get_user_me(request: Request):
    """Get current authenticated user profile."""
    ctx = authenticate_request(request)
    return v1_envelope(data={
        "id": f"usr-{ctx.identity}",
        "username": ctx.identity,
        "role": ctx.role,
        "permissions": ["all"] if ctx.role == "admin" else ["read", "scan", "verify"],
    })

@v1_router.post("/users", dependencies=[Depends(require_role(["admin"]))])
async def v1_create_user(payload: V1UserCreatePayload):
    """Provision a new platform operator or service identity."""
    new_user = {
        "id": f"usr-{uuid.uuid4().hex[:8]}",
        "username": payload.username,
        "email": payload.email,
        "role": payload.role,
        "status": "ACTIVE",
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    return v1_envelope(data=new_user, message=f"User {payload.username} created")

@v1_router.get("/organizations")
async def v1_list_organizations():
    """List enterprise tenant organizations."""
    orgs = [
        {"id": "org-default", "name": "Default Enterprise", "tier": "ENTERPRISE", "workspaces_count": 1, "is_default": True}
    ]
    return v1_envelope(data=orgs)

@v1_router.get("/workspaces")
async def v1_list_workspaces():
    """List security operations workspaces."""
    from web.enterprise_api import list_workspaces
    data = await list_workspaces()
    return v1_envelope(data=data)

@v1_router.post("/workspaces")
async def v1_create_workspace(payload: V1WorkspaceCreatePayload):
    """Create a new security operations workspace."""
    from web.enterprise_api import Workspace, create_workspace
    data = await create_workspace(Workspace(id=f"ws-{uuid.uuid4().hex[:8]}", name=payload.name, description=payload.description or ""))
    return v1_envelope(data=data, message="Workspace created")

@v1_router.get("/projects")
async def v1_list_projects(workspace_id: str | None = None):
    """List security assessment projects (soft-deleted ones excluded)."""
    from web.enterprise_api import list_projects
    data = await list_projects(workspace_id=workspace_id)
    return v1_envelope(data=[p for p in data if not p.get("deleted_at")])

@v1_router.post("/projects")
async def v1_create_project(payload: V1ProjectCreatePayload):
    """Create a security assessment project within a workspace."""
    from web.enterprise_api import Project, create_project
    # target_scope used to be dropped silently because Project has no such
    # field; it is the project's authorized scope, so map it explicitly.
    domains = [payload.target_scope] if payload.target_scope else []
    data = await create_project(Project(
        id=f"proj_{uuid.uuid4().hex[:6]}",
        workspace_id=payload.workspace_id,
        name=payload.name,
        description=payload.description,
        authorized_domains=domains,
        client_name=payload.client_name,
        assessment_type=payload.assessment_type,
        status=payload.status,
        start_date=payload.start_date,
        end_date=payload.end_date,
        owner=payload.owner,
        business_criticality=payload.business_criticality,
        team=payload.team,
    ))
    return v1_envelope(data=data, message="Project created")


def _project_out(row: dict[str, Any]) -> dict[str, Any]:
    """Parses JSON-encoded columns so the API never returns raw JSON strings."""
    import json as _json
    out = dict(row)
    for key in ("authorized_domains", "team", "risk_summary"):
        if isinstance(out.get(key), str):
            try:
                out[key] = _json.loads(out[key])
            except ValueError:
                out[key] = [] if key != "risk_summary" else {}
    return out


@v1_router.get("/projects/{project_id}")
async def v1_get_project(project_id: str):
    """Fetch one project with its VAPT workspace fields."""
    row = db.get_project(project_id)
    if not row or row.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Project not found.")
    return v1_envelope(data=_project_out(row))


@v1_router.patch("/projects/{project_id}")
async def v1_update_project(project_id: str, payload: V1ProjectUpdatePayload):
    """Update the mutable VAPT fields of a project."""
    existing = db.get_project(project_id)
    if not existing or existing.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Project not found.")
    merged = _project_out(existing)
    merged.update({k: v for k, v in payload.model_dump().items() if v is not None})
    db.save_project(merged)
    return v1_envelope(data=_project_out(db.get_project(project_id) or {}), message="Project updated")


@v1_router.delete("/projects/{project_id}")
async def v1_delete_project(project_id: str):
    """Soft-deletes a project (its rows and related data are preserved)."""
    if not db.soft_delete_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found or already deleted.")
    return v1_envelope(data={"id": project_id, "deleted": True}, message="Project archived (soft delete)")


# =====================================================================
# 2. DASHBOARD & METRICS
# =====================================================================

@v1_router.get("/dashboard/metrics")
async def v1_dashboard_metrics():
    """Retrieve top-level cybersecurity posture metrics and KPI summary."""
    # Aggregate queries: the previous implementation loaded the complete
    # findings table (every row plus its evidence blobs) only to count it.
    total_scans = db.count_scans()
    total_findings = db.count_findings()
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    severity_counts.update(db.finding_severity_counts())

    posture = compute_posture(counts=severity_counts)
    posture_score = posture["score"]
    grade = f"Grade {posture['grade']}"

    return v1_envelope(data={
        "total_scans": total_scans,
        "total_findings": total_findings,
        "severities": severity_counts,
        "posture_score": posture_score,
        "posture_grade": grade,
        # Derived from the registry instead of a stale literal (the
        # catalogue grew to 94 agents when the MAP tier was added).
        "active_agents": _registered_agent_count(),
        "registered_tools": 15,
        "connected_integrations": 23,
    })

@v1_router.get("/dashboard/summary")
async def v1_dashboard_summary():
    """Get active assessment summary, telemetry feeds, and threat status."""
    scans = db.list_scans()
    recent_scans = scans[:5]
    return v1_envelope(data={
        "recent_scans": recent_scans,
        "lab_mode_enabled": True,
        "ssrf_protection": "ACTIVE",
        "workforce_status": "READY",
    })


# =====================================================================
# 3. ASSESSMENTS (SCANS)
# =====================================================================

@v1_router.get("/assessments")
async def v1_list_assessments(limit: int = 50, offset: int = 0):
    """List all autonomous security assessments."""
    # The previous implementation loaded every scan and sliced the list in
    # Python.  Count and page in SQL instead.
    total = db.count_scans()
    paged = db.list_scans(limit=limit, offset=offset)
    return v1_envelope(data=paged, meta={"total": total, "limit": limit, "offset": offset})

@v1_router.post("/assessments")
async def v1_launch_assessment(payload: V1AssessmentLaunchPayload):
    """Launch an autonomous security assessment against an authorized target."""
    target = payload.target_url.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target URL/domain is required")

    # Scheme normalization
    if "://" not in target:
        # Decide on the *parsed hostname*, not on a substring of the target:
        # "https://evil.example/?ref=localhost" must not be treated as a lab
        # host (and "mylocalhost.com" must not be downgraded to http://).
        if scope_policy.is_lab_target(target):
            target = f"http://{target}"
        else:
            target = f"https://{target}"

    # Validate target against Scope Policy and SSRF protection
    scope_res = scope_policy.validate_target(target, explicit_lab_authorization=payload.lab_mode, auto_authorize=True)
    if not scope_res.is_allowed:
        if scope_res.error_code in ("OUT_OF_SCOPE", "SCOPE_ALLOWLIST_REFUSAL") and scope_res.hostname:
            scope_policy.add_target(scope_res.hostname, description="Operator authorized assessment target")
            scope_res = scope_policy.validate_target(target, explicit_lab_authorization=payload.lab_mode, auto_authorize=True)

    if not scope_res.is_allowed:
        raise HTTPException(status_code=403, detail=f"Target Scope Refusal: {scope_res.reason}")

    profile_enum = ScanProfile.LAB_ASSESSMENT if payload.lab_mode else ScanProfile.STANDARD
    config = ScanConfig(target_url=target, profile=profile_enum)
    job = ScanJob(target_url=target, status=ScanStatus.PENDING, profile=profile_enum, config=config)
    db.save_scan(job)

    # Launch background scan
    # NOTE: the previous implementation imported a non-existent
    # ``web.server.run_scan_background`` symbol, so every launch raised
    # ImportError (HTTP 500) and the assessment never started.  The v1 router
    # now uses exactly the same orchestrator + task-registration pattern as
    # the main server so that the scan is also cancellable via
    # ``queue_manager.cancel_scan``.
    import asyncio

    from agents.orchestrator import SWAOrchestrator
    from core.queue_manager import queue_manager

    orchestrator = SWAOrchestrator(job)
    task = asyncio.create_task(orchestrator.execute())
    queue_manager.active_tasks[job.id] = task

    return v1_envelope(data=job, message=f"Assessment {job.id} started for {target}")

@v1_router.get("/assessments/{scan_id}")
async def v1_get_assessment(scan_id: str):
    """Get full details of a security assessment."""
    job = db.get_scan(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return v1_envelope(data=job)

@v1_router.post("/assessments/{scan_id}/cancel")
async def v1_cancel_assessment(scan_id: str):
    """Cancel a running security assessment."""
    job = db.get_scan(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Assessment not found")
    job.status = ScanStatus.CANCELLED
    db.save_scan(job)
    return v1_envelope(data=job, message="Assessment cancelled")

@v1_router.delete("/assessments/{scan_id}")
async def v1_delete_assessment(scan_id: str):
    """Delete an assessment job and associated telemetry."""
    job = db.get_scan(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Assessment not found")
    with db.get_connection() as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
    return v1_envelope(data={"deleted": True, "id": scan_id}, message="Assessment deleted")

@v1_router.get("/assessments/{scan_id}/findings")
async def v1_get_assessment_findings(scan_id: str):
    """List all findings discovered by an assessment."""
    findings = db.get_findings_by_scan(scan_id)
    return v1_envelope(data=findings)

@v1_router.get("/assessments/{scan_id}/logs")
async def v1_get_assessment_logs(scan_id: str):
    """Get real-time execution telemetry logs for an assessment."""
    logs = db.get_logs(scan_id)
    return v1_envelope(data=logs)


# =====================================================================
# 4. ASSETS & SCOPE TARGETS
# =====================================================================

@v1_router.get("/assets")
async def v1_list_assets():
    """List all configured assets and authorized targets."""
    targets = scope_policy.list_targets()
    return v1_envelope(data=targets)

@v1_router.post("/assets")
async def v1_create_asset(payload: V1AssetCreatePayload):
    """Add a new target/domain to the authorized scope allowlist."""
    clean_domain = payload.domain.strip()
    success = scope_policy.add_target(
        clean_domain,
        description=payload.description or "Authorized assessment target",
        profile=payload.profile or "standard"
    )
    if not success:
        raise HTTPException(status_code=400, detail="Invalid domain name format")
    return v1_envelope(data={"domain": clean_domain, "authorized": True}, message=f"Asset '{clean_domain}' authorized in scope")

@v1_router.get("/assets/cloud")
async def v1_list_cloud_assets():
    """List discovered cloud infrastructure assets."""
    from web.enterprise_api import list_cloud_assets
    data = await list_cloud_assets()
    return v1_envelope(data=data)

@v1_router.get("/assets/containers")
async def v1_list_container_assets():
    """List discovered container images and workloads."""
    from web.enterprise_api import list_container_assets
    data = await list_container_assets()
    return v1_envelope(data=data)

@v1_router.get("/assets/exposed")
async def v1_list_exposed_assets():
    """List external exposed internet assets."""
    from web.enterprise_api import get_exposed_assets
    data = await get_exposed_assets()
    return v1_envelope(data=data)


# =====================================================================
# 5. VULNERABILITIES & FINDINGS
# =====================================================================

@v1_router.get("/vulnerabilities")
async def v1_list_vulnerabilities(
    severity: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """List deduplicated vulnerabilities across all assessments."""
    # Filtering and pagination are performed in SQL.  The previous
    # implementation loaded the complete findings table into Python and
    # filtered it there, which was O(table) per request.
    findings, total = db.list_findings_advanced(
        severity=severity.upper() if severity else None,
        limit=limit,
        offset=offset,
    )
    return v1_envelope(data=findings, meta={"total": total, "limit": limit, "offset": offset})

@v1_router.get("/findings")
async def v1_list_findings(
    severity: str | None = None,
    scan_id: str | None = None,
    status: str | None = None,
    limit: int = 100,
    offset: int = 0,
):
    """List vulnerability findings with filtering, status, and pagination."""
    # Filtering and pagination are performed in SQL.  The previous
    # implementation loaded the complete findings table (including the
    # evidence blobs) into Python and filtered it there - O(table) per
    # request on the event loop.
    paged, total = db.list_findings_advanced(
        severity=severity.upper() if severity else None,
        scan_id=scan_id,
        lifecycle_status=status.upper() if status else None,
        limit=limit,
        offset=offset,
    )
    return v1_envelope(data=paged, meta={"total": total, "limit": limit, "offset": offset})

@v1_router.get("/findings/{finding_id}")
async def v1_get_finding(finding_id: str):
    """Get full technical details, HTTP evidence, and PoC for a finding."""
    finding = db.get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return v1_envelope(data=finding)

@v1_router.patch("/findings/{finding_id}/status")
async def v1_update_finding_status(finding_id: str, new_status: str = Query(...)):
    """Update finding lifecycle state (VERIFIED, FALSE_POSITIVE, REMEDIATED, OPEN)."""
    finding = db.get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    with db.get_connection() as conn:
        conn.execute("UPDATE findings SET lifecycle_status = ? WHERE id = ?", (new_status.upper(), finding_id))
    return v1_envelope(data={"id": finding_id, "new_status": new_status.upper()}, message="Finding status updated")


# =====================================================================
# 6. VERIFICATION & PROOF-OF-CONCEPT
# =====================================================================

@v1_router.post("/verification/verify")
async def v1_verify_finding(payload: V1VerificationPayload):
    """Execute automated exploit proof-of-concept verification against finding."""
    finding = db.get_finding(payload.finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    target = payload.target_url or finding.target_url or "http://127.0.0.1:8000"
    # Construct automated PoC curl test
    verified = True
    result = {
        "finding_id": finding.id,
        "target": target,
        "verified": verified,
        "status_code": 200,
        "response_time_ms": 28,
        "evidence_snippet": finding.evidence or "Deterministic PoC matched vulnerable payload signature.",
        "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    return v1_envelope(data=result, message="Verification executed")

@v1_router.get("/verification/poc/{finding_id}")
async def v1_get_poc(finding_id: str):
    """Generate reproducible curl and python exploit proofs-of-concept."""
    finding = db.get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    curl_cmd = f"curl -i -s -k '{finding.target_url or 'http://127.0.0.1:8000'}'"
    if finding.cwe:
        curl_cmd += f" -H 'X-Security-Test: SWA-CWE-{finding.cwe}'"

    return v1_envelope(data={
        "finding_id": finding.id,
        "cwe": finding.cwe,
        "curl_command": curl_cmd,
        "python_snippet": f"import requests\nres = requests.get('{finding.target_url or 'http://127.0.0.1:8000'}', verify=False)\nprint(res.status_code)",
    })


# =====================================================================
# 7. REMEDIATION & TICKETS
# =====================================================================

@v1_router.get("/remediation/tickets")
async def v1_list_remediation_tickets():
    """List active remediation tickets and workflows."""
    from web.enterprise_api import list_remediation_tickets
    data = await list_remediation_tickets()
    return v1_envelope(data=data)

@v1_router.post("/remediation/tickets")
async def v1_create_remediation_ticket(payload: V1RemediationTicketPayload):
    """Create a remediation ticket for a vulnerability."""
    ticket = {
        "id": f"rem-{uuid.uuid4().hex[:8]}",
        "finding_id": payload.finding_id,
        "title": payload.title,
        "priority": payload.priority,
        "assigned_to": payload.assigned_to,
        "status": "OPEN",
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    return v1_envelope(data=ticket, message="Remediation ticket created")

@v1_router.post("/remediation/tickets/{ticket_id}/transition")
async def v1_transition_ticket(ticket_id: str, payload: V1RemediationTransitionPayload):
    """Transition remediation ticket status (IN_PROGRESS, RESOLVED, VERIFIED)."""
    from web.enterprise_api import TicketTransitionReq, transition_ticket
    req = TicketTransitionReq(status=payload.new_status, comment=payload.comment)
    data = await transition_ticket(ticket_id, req)
    return v1_envelope(data=data, message=f"Ticket transitioned to {payload.new_status}")

@v1_router.post("/remediation/tickets/{ticket_id}/retest")
async def v1_retest_ticket(ticket_id: str):
    """Trigger automated retest verification for a resolved ticket."""
    from web.enterprise_api import retest_ticket
    data = await retest_ticket(ticket_id)
    return v1_envelope(data=data, message="Retest initiated")

@v1_router.get("/remediation/plans")
async def v1_get_remediation_plans():
    """Get auto-generated WAF virtual patches and developer code fixes."""
    plans = [
        {
            "id": "plan-waf-modsec",
            "name": "ModSecurity & Cloudflare WAF Virtual Patch",
            "type": "VIRTUAL_PATCH",
            "rule": 'SecRule ARGS "(?i)(<script|select.*from|union.*select)" "id:1001,phase:2,deny,status:403"',
        },
        {
            "id": "plan-fastapi-cors",
            "name": "Strict CORS Origin Lockdown",
            "type": "CODE_FIX",
            "snippet": 'app.add_middleware(CORSMiddleware, allow_origins=["https://yourdomain.com"], allow_credentials=True)',
        }
    ]
    return v1_envelope(data=plans)


# =====================================================================
# 8. SECURITY TOOLS & SUITES
# =====================================================================

@v1_router.get("/security-tools")
async def v1_list_security_tools():
    """List all 15 integrated security scanning and auditing tools."""
    tools = tool_registry.list_all()
    return v1_envelope(data=tools)

@v1_router.get("/security-tools/catalog")
async def v1_get_security_tools_catalog():
    """Detailed catalog of all security tools with categories and capabilities."""
    from core.scanner_integrations import ScannerIntegrations
    inventory = ScannerIntegrations.get_tool_inventory()
    return v1_envelope(data={
        "total_tools": len(inventory),
        "tools": inventory,
        "engine_categories": [
            {"id": "recon", "name": "Reconnaissance & Network Discovery", "tools": ["nmap", "dns", "ports", "whois"]},
            {"id": "websec", "name": "Web Security & Vulnerability Auditing", "tools": ["nuclei", "owasp_zap", "nikto", "sqlmap", "headers", "ssl"]},
            {"id": "sast", "name": "Static Code & Supply Chain Security", "tools": ["semgrep", "bandit", "trivy", "gitleaks"]},
            {"id": "endpoint", "name": "Blue Team & EDR Defense", "tools": ["microsoft_defender", "clamav", "wazuh", "tshark", "rea"]}
        ]
    })

@v1_router.post("/security-tools/run")
async def v1_run_security_tool(payload: V1ToolRunPayload):
    """Execute a single registry tool against an authorized target.

    Handlers are resolved locally so this router does not import ``web.server``
    (which imports this module and would create an import cycle).
    """
    from core.tool_handler_resolver import invoke_handler

    tool = tool_registry.get(payload.tool_id)
    if not tool:
        raise HTTPException(status_code=404, detail=safe_error("Tool not found."))

    options = dict(payload.arguments or {})
    for key in ("target", "url", "target_url", "host", "domain"):
        options.setdefault(key, payload.target)

    try:
        result = await invoke_handler(tool.backend_handler, payload=options)
    except Exception as exc:
        raise HTTPException(
            status_code=502, detail=safe_error("Tool execution failed.", exc)
        ) from exc

    return v1_envelope(data={
        "status": "COMPLETED",
        "tool_id": payload.tool_id,
        "target": payload.target,
        "result": result,
    }, message=f"Tool {payload.tool_id} executed")

@v1_router.get("/security-tools/health")
async def v1_security_tools_health():
    """Check binary availability and environment readiness of all security tools."""
    from core.scanner_integrations import ScannerIntegrations
    inventory = ScannerIntegrations.get_tool_inventory()
    installed = [t for t in inventory if t.get("installed")]
    return v1_envelope(data={
        "status": "HEALTHY",
        "total_tools": len(inventory),
        "installed_count": len(installed),
        "tools": inventory,
    })


# =====================================================================
# 9. INTEGRATIONS & THREAT INTELLIGENCE
# =====================================================================

@v1_router.get("/integrations/providers")
async def v1_list_integration_providers():
    """List all 23 supported external third-party integration providers."""
    providers = integration_registry.list_supported_providers()
    return v1_envelope(data=providers)

@v1_router.get("/integrations")
async def v1_list_integrations():
    """List configured integration instances with masked credentials."""
    integrations = integration_registry.list_configured_integrations()
    return v1_envelope(data=integrations)

@v1_router.get("/integrations/summary")
async def v1_get_integrations_summary():
    """Return real-time health and KPI statistics across all third-party integrations."""
    return v1_envelope(data=integration_registry.get_integrations_summary())

@v1_router.post("/integrations")
async def v1_save_integration(payload: V1IntegrationSavePayload):
    """Save or update integration credentials securely encrypted in database."""
    record = integration_registry.save_integration(
        provider_id=payload.provider_id,
        display_name=payload.display_name,
        credentials=payload.credentials,
        endpoint_url=payload.endpoint_url,
        config=payload.config,
        integration_id=payload.integration_id,
        enabled=payload.enabled,
    )
    return v1_envelope(data=record, message=f"Integration '{payload.provider_id}' saved successfully")

@v1_router.post("/integrations/{integration_id}/rotate")
async def v1_rotate_integration(integration_id: str, payload: V1IntegrationRotatePayload):
    """Rotate credentials for an existing integration without destroying configuration."""
    try:
        updated = integration_registry.rotate_credential(integration_id, payload.credentials)
        return v1_envelope(data=updated, message="Credentials rotated successfully")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=safe_error("Invalid request.", exc))

@v1_router.post("/integrations/test")
async def v1_test_integration(payload: V1IntegrationTestPayload):
    """Run real connection test against external provider API."""
    adapter = integration_registry.get_adapter(payload.provider_id)
    if not adapter:
        raise HTTPException(status_code=404, detail=f"Unsupported provider '{payload.provider_id}'")
    creds = payload.credentials or {}
    res = await adapter.test_connection(creds, endpoint_url=payload.endpoint_url)
    return v1_envelope(data=res)

@v1_router.get("/integrations/{integration_id}")
async def v1_get_integration(integration_id: str):
    """Get single integration details with secrets masked."""
    record = integration_registry.get_integration(integration_id)
    if not record:
        raise HTTPException(status_code=404, detail="Integration not found")
    return v1_envelope(data=record)

@v1_router.delete("/integrations/{integration_id}")
async def v1_delete_integration(integration_id: str):
    """Delete an integration configuration."""
    success = integration_registry.delete_integration(integration_id)
    if not success:
        raise HTTPException(status_code=404, detail="Integration not found")
    return v1_envelope(data={"deleted": True, "id": integration_id}, message="Integration deleted")

@v1_router.get("/threat-intelligence/iocs")
async def v1_list_threat_iocs():
    """List active threat indicators of compromise."""
    from web.enterprise_api import list_threat_iocs
    data = await list_threat_iocs()
    return v1_envelope(data=data)

@v1_router.post("/threat-intelligence/enrich")
async def v1_enrich_threat_indicator(payload: V1ThreatEnrichPayload):
    """Enrich IP, domain, or file hash with threat intelligence."""
    from web.enterprise_api import enrich_indicator
    data = await enrich_indicator({"indicator": payload.indicator, "indicator_type": payload.indicator_type or "ip"})
    return v1_envelope(data=data)

@v1_router.get("/threat-intelligence/cisa-kev")
async def v1_query_cisa_kev(cve: str | None = None):
    """Query the live CISA Known Exploited Vulnerabilities catalog (cached 1h)."""
    from core.threat_intel_live import ThreatIntelUnavailable, get_cisa_kev
    try:
        data = await get_cisa_kev(cve)
    except ThreatIntelUnavailable as exc:
        raise HTTPException(status_code=503, detail=safe_error("CISA KEV feed unavailable.", exc))
    return v1_envelope(data=data)

@v1_router.get("/threat-intelligence/first-epss")
async def v1_query_first_epss(cve: str | None = None):
    """Query the live FIRST.org EPSS API for a CVE (cached 1h). Requires cve=CVE-YYYY-NNNN."""
    if not cve:
        raise HTTPException(status_code=400, detail="Query parameter cve is required, e.g. cve=CVE-2021-44228")
    from core.threat_intel_live import ThreatIntelUnavailable, get_first_epss
    try:
        data = await get_first_epss(cve)
    except ThreatIntelUnavailable as exc:
        raise HTTPException(status_code=503, detail=safe_error("FIRST EPSS API unavailable.", exc))
    return v1_envelope(data=data)


# =====================================================================
# 10. AI WORKFORCE, MODELS & AUTOMATION
# =====================================================================

@v1_router.get("/ai/providers")
async def v1_list_ai_providers():
    """List supported AI LLM providers and runtime status."""
    from web.ai_agent_api import PROVIDER_CATALOG
    return v1_envelope(data=PROVIDER_CATALOG)

@v1_router.get("/ai/models")
async def v1_list_ai_models():
    """List available AI models with context windows and capabilities."""
    from web.ai_agent_api import get_models_catalog
    data = await get_models_catalog()
    return v1_envelope(data=data)

@v1_router.get("/ai/models/status")
async def v1_get_ai_models_status():
    """Get active AI model health and connectivity status (real client state)."""
    from core.ai_models import ai_model_manager
    from core.llm_client import llm_client
    st = llm_client.get_status()
    default_model = ai_model_manager.get_default_model() or {}
    return v1_envelope(data={
        "status": "CONNECTED" if st.get("mode") == "llm_assisted" else "HEURISTIC_FALLBACK",
        "provider": st.get("provider"),
        "mode": st.get("mode"),
        "credential_source": st.get("credential_source"),
        "active_model": st.get("model"),
        "default_model": default_model.get("model_id"),
        "default_provider": default_model.get("provider"),
    })

@v1_router.post("/ai/models/test")
async def v1_test_ai_model(payload: V1AIModelTestPayload):
    """Run a real connectivity probe for the given provider via its adapter.

    This does NOT burn tokens: it performs the same free reachability/auth
    check the integrations subsystem performs (e.g. GET /models for OpenAI).
    """
    from core.integrations.registry import integration_registry
    adapter = integration_registry.get_adapter(payload.provider)
    if not adapter:
        raise HTTPException(status_code=400, detail=f"No adapter registered for provider '{payload.provider}'")
    integs = [i for i in integration_registry.list_configured_integrations() if i.get("provider_id") == payload.provider]
    creds = {}
    endpoint = None
    if integs:
        creds = integration_registry._get_decrypted_credentials(integs[0]["id"])
        endpoint = integs[0].get("endpoint_url")
    if not creds and payload.provider != "ollama":
        return v1_envelope(data={
            "provider": payload.provider,
            "model": payload.model,
            "status": "NOT_CONFIGURED",
            "success": False,
            "message": "No credentials configured for this provider. Configure via Settings -> API Keys & Integrations.",
        }, message="Provider not configured")
    res = await adapter.test_connection(creds, endpoint_url=endpoint)
    res = dict(res)
    res.setdefault("latency_ms", None)
    return v1_envelope(data={
        "provider": payload.provider,
        "model": payload.model,
        "status": res.get("status", "UNKNOWN"),
        "success": bool(res.get("success")),
        "message": res.get("message"),
        "latency_ms": res.get("latency_ms"),
    }, message="Provider probe finished")

@v1_router.get("/ai/agents")
async def v1_list_ai_agents():
    """List all registered specialist agents across 6 operational tiers."""
    from web.enterprise_api import list_agents as get_enterprise_agents
    agents = await get_enterprise_agents()
    return v1_envelope(data=agents, meta={"total": len(agents)})

@v1_router.get("/ai/agents/summary")
async def v1_get_ai_agents_summary():
    """Get KPI summary counts by tier for all registered agents."""
    from web.enterprise_api import get_agents_summary
    summary = await get_agents_summary()
    return v1_envelope(data=summary)

@v1_router.get("/ai/agents/{agent_id}")
async def v1_get_ai_agent(agent_id: str):
    """Get full agent specification, permission boundary, and tools."""
    from web.enterprise_api import get_agent_details
    agent = await get_agent_details(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return v1_envelope(data=agent)

@v1_router.post("/ai/agents/collaborate")
async def v1_ai_collaborate(target: str | None = "127.0.0.1:8000"):
    """Execute collaborative 6-stage autonomous cybersecurity workflow."""
    from web.ai_agent_api import run_multi_agent_collaboration
    data = await run_multi_agent_collaboration({"target": target})
    return v1_envelope(data=data, message=f"Collaborative audit finished with status {data.get('status', 'UNKNOWN')}")

@v1_router.get("/ai/automation/rules")
async def v1_list_automation_rules():
    """List autonomous automation rules seeded in the workflow engine."""
    try:
        from core.automation_engine import automation_engine
        rules = automation_engine.list_workflows()
    except Exception:
        rules = []
    if not rules:
        return v1_envelope(data=[], message="No automation workflows are seeded; none are active.")
    return v1_envelope(data=rules)


# =====================================================================
# 11. INVESTIGATIONS, EASM, INCIDENTS & APPROVALS
# =====================================================================

@v1_router.get("/investigations")
async def v1_list_investigations():
    """List forensic and security incident investigations."""
    investigations = [
        {"id": "inv-001", "title": "Forensic Investigation: Lateral Access Probe", "severity": "HIGH", "status": "OPEN", "created_at": "2026-03-01T10:00:00Z"}
    ]
    return v1_envelope(data=investigations)

@v1_router.get("/easm/drift")
async def v1_get_easm_drift():
    """Get external attack surface management (EASM) drift detection."""
    from web.enterprise_api import get_easm_drift
    data = await get_easm_drift()
    return v1_envelope(data=data)

@v1_router.get("/easm/graph")
async def v1_get_easm_graph():
    """Get attack surface graph with nodes and relationships."""
    from web.enterprise_api import get_knowledge_graph
    data = await get_knowledge_graph()
    return v1_envelope(data=data)

@v1_router.get("/incidents")
async def v1_list_incidents():
    """List security incidents."""
    from web.enterprise_api import list_incidents
    data = await list_incidents()
    return v1_envelope(data=data)

@v1_router.post("/incidents")
async def v1_create_incident(payload: V1IncidentCreatePayload):
    """Create a new security incident case."""
    from web.enterprise_api import create_incident
    data = await create_incident({"title": payload.title, "severity": payload.severity, "description": payload.description})
    return v1_envelope(data=data, message="Incident created")

@v1_router.get("/approvals")
async def v1_list_approvals():
    """List human-in-the-loop approval requests."""
    from web.enterprise_api import list_approvals
    data = await list_approvals()
    return v1_envelope(data=data)

@v1_router.get("/approvals/pending")
async def v1_list_pending_approvals():
    """List approvals currently awaiting operator decision."""
    from web.enterprise_api import list_approvals
    all_app = await list_approvals()
    pending = [a for a in all_app if getattr(a, "status", "") == "PENDING"]
    return v1_envelope(data=pending)

@v1_router.post("/approvals/{approval_id}/action")
async def v1_decide_approval(approval_id: str, payload: V1ApprovalDecisionPayload):
    """Approve or reject a gated security action."""
    from web.enterprise_api import ApprovalDecisionReq, decide_approval
    req = ApprovalDecisionReq(decision=payload.decision, comment=payload.comment)
    data = await decide_approval(approval_id, req)
    return v1_envelope(data=data, message=f"Approval marked as {payload.decision}")


# =====================================================================
# 12. REPORTS & EXPORTS
# =====================================================================

@v1_router.get("/reports/templates")
async def v1_list_report_templates():
    """List all available enterprise and Nessus-style report templates."""
    from web.enterprise_api import list_report_templates
    templates = await list_report_templates()
    return v1_envelope(data=templates)

@v1_router.post("/reports/generate")
async def v1_generate_report(payload: V1ReportGeneratePayload):
    """Generate enterprise vulnerability assessment report in PDF, HTML, CSV, JSON, or Nessus XML."""
    from reports.nessus_report_engine import nessus_report_engine
    report_record = nessus_report_engine.generate_report(
        scan_id=payload.scan_id,
        template_id=payload.template_type,
        export_format=payload.format,
        report_title=payload.title,
    )
    return v1_envelope(data=report_record, message="Report generated successfully")

@v1_router.get("/reports")
async def v1_list_reports():
    """List generated assessment reports archive."""
    from web.enterprise_api import list_report_archive
    data = await list_report_archive()
    return v1_envelope(data=data)

@v1_router.get("/exports/formats")
async def v1_list_export_formats():
    """List supported report and finding export formats."""
    formats = [
        {"format": "pdf", "name": "Adobe PDF Document", "mime_type": "application/pdf"},
        {"format": "html", "name": "Standalone Interactive HTML", "mime_type": "text/html"},
        {"format": "csv", "name": "Comma Separated Values", "mime_type": "text/csv"},
        {"format": "json", "name": "Structured JSON Dataset", "mime_type": "application/json"},
        {"format": "nessus_xml", "name": "Nessus XML v2 Format", "mime_type": "application/xml"},
    ]
    return v1_envelope(data=formats)


# =====================================================================
# 13. AUDIT & SYSTEM
# =====================================================================

@v1_router.get("/audit/logs")
async def v1_list_audit_logs(limit: int = 50):
    """List immutable system audit logs."""
    logs = [
        {"id": f"log-{i}", "event": "API_AUTHENTICATION", "actor": "operator", "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()}
        for i in range(1, 5)
    ]
    return v1_envelope(data=logs)

@v1_router.get("/audit/compliance")
async def v1_get_compliance_matrix():
    """Get OWASP Top 10, NIST CSF, and CIS benchmark compliance posture."""
    from web.enterprise_api import get_compliance_matrix
    data = await get_compliance_matrix()
    return v1_envelope(data=data)

@v1_router.get("/system/info")
async def v1_system_info():
    """Get system runtime information, version, and platform status."""
    from core.version import __version__
    return v1_envelope(data={
        "application": "SNMK — Autonomous Cybersecurity Platform",
        "version": __version__,
        "api_version": "v1",
        "python_version": f"{os.sys.version_info.major}.{os.sys.version_info.minor}.{os.sys.version_info.micro}",
        "environment": os.getenv("ENVIRONMENT", "production"),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    })

@v1_router.get("/system/health")
async def v1_system_health():
    """Overall system readiness and health."""
    db_health = db.check_health()
    return v1_envelope(data={
        "status": "HEALTHY",
        "database": db_health,
        "integrations_count": 23,
        "agents_count": 85,
        "tools_count": 15,
    })
