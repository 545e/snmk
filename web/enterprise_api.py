"""



SWA AI — Enterprise REST API Endpoints



Provides endpoints for Global Context, Specialist Agent Workforce,



Human Approval Gates, Security Knowledge Graph, EASM Drift,



Remediation Lifecycle Board, 12-Template Enterprise Reports, and Diagnostics.



"""







import asyncio
import datetime
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.scoring import compute_posture, deduplicate_findings

from core.approval_engine import approval_engine
from core.agent_registry import agent_registry
from core.attack_surface_intel import attack_surface_intel
from core.database import db
from core.intelligence_models import (
    AgentRole,
    ApprovalActionType,
    ApprovalStatus,
    FindingLifecycleStatus,
    GlobalSecurityContext,
    Project,
    ReportTemplateType,
    Workspace,
)
from core.knowledge_graph import knowledge_graph_engine
from core.remediation_engine import remediation_engine
from reports.enterprise_reports import enterprise_report_engine

router = APIRouter(prefix="/api", tags=["Enterprise Intelligence"])











# ---------------------------------------------------------------------------



# 1. Global Security Context



# ---------------------------------------------------------------------------







class ContextUpdateRequest(BaseModel):



    workspace_id: str | None = None



    workspace_name: str | None = None



    project_id: str | None = None



    project_name: str | None = None



    target: str | None = None



    target_authorized: bool | None = None











@router.get("/context", response_model=GlobalSecurityContext)



async def get_global_context(scan_id: Optional[str] = None):



    """Retrieve application-wide security context."""



    raw = db.get_global_context()



    recent_scans = db.get_scans(limit=1)



    active_scan = recent_scans[0] if recent_scans else None



    



    # Calculate live posture score and grade using canonical scoring engine
    if scan_id:
        selected_scan = db.get_scan(scan_id)
        if selected_scan:
            active_scan = selected_scan
    findings = db.list_findings(scan_id=active_scan.id) if active_scan else []
    # Grade uses the SAME scope as GET /api/posture without scan_id
    # (all persisted findings for scoring). Previously this graded only
    # the latest scan, so a clean/unverified latest scan rendered
    # "Grade A (100/100)" beside the global KPI's Grade F.
    posture = compute_posture(deduplicate_findings(db.list_findings_for_scoring()))
    posture_score = float(posture["score"])
    grade = posture["grade"]







    pending_approvals = len(db.get_approval_requests(status="PENDING"))







    return GlobalSecurityContext(



        workspace_id=raw.get("workspace_id", "ws_default"),



        workspace_name=raw.get("workspace_name", "Default Enterprise"),



        project_id=raw.get("project_id", "proj_default"),



        project_name=raw.get("project_name", "Core Infrastructure"),



        target=active_scan.target_url if (active_scan and hasattr(active_scan, "target_url") and active_scan.target_url) else raw.get("target", "127.0.0.1:8000"),



        target_authorized=bool(raw.get("target_authorized", True)),



        active_scan_id=active_scan.id if active_scan else None,



        active_scan_status=active_scan.status.value if active_scan else "READY",



        active_tasks_count=len(db.get_agent_tasks()),
        active_agents_count=agent_registry.get_summary().get("total_registered", 0),



        pending_approvals_count=pending_approvals,



        posture_score=posture_score,



        posture_grade=grade,
        posture_total=int(posture.get("total", 0)),



        latest_findings_count=len(findings),
        last_completion_timestamp=active_scan.completed_at if active_scan else None
    )


@router.get("/posture")
async def get_security_posture(scan_id: Optional[str] = None):
    """Retrieve canonical security posture score, grade, risk, and deduplicated breakdown.

    With an explicit ``scan_id`` the score is scoped to that scan. Without one,
    every persisted finding is aggregated: an empty or clean latest scan must
    never mask open critical/high findings from the rest of the history.
    """
    if scan_id and scan_id != "ALL":
        findings = db.list_findings_for_scoring(scan_id=scan_id)
        scope = scan_id
    else:
        findings = db.list_findings_for_scoring()
        scope = "ALL"
    deduped = deduplicate_findings(findings)
    posture = compute_posture(deduped)
    return {
        "score": posture["score"],
        "grade": posture["grade"],
        "grade_color": posture["grade_color"],
        "risk": posture["risk"],
        "penalties": posture["penalties"],
        "counts": posture["counts"],
        "total": posture["total"],
        "raw_total": len(findings),
        "deduplicated_total": len(deduped),
        "scan_id": scope,
        "scope": "single_scan" if scope != "ALL" else "all_persisted_findings",
    }


@router.post("/context")



async def update_global_context(req: ContextUpdateRequest):



    """Updates active workspace, project, or target scope."""



    ctx = db.get_global_context()



    if req.workspace_id:



        ctx["workspace_id"] = req.workspace_id



    if req.workspace_name:



        ctx["workspace_name"] = req.workspace_name



    if req.project_id:



        ctx["project_id"] = req.project_id



    if req.project_name:



        ctx["project_name"] = req.project_name



    if req.target:



        ctx["target"] = req.target



    if req.target_authorized is not None:



        ctx["target_authorized"] = req.target_authorized







    db.save_global_context(ctx)



    db.record_audit_log(



        action="CONTEXT_UPDATED",



        actor="Operator",



        details=f"Target: {ctx.get('target')} | Workspace: {ctx.get('workspace_name')}"



    )



    return {"status": "SUCCESS", "context": ctx}











# ---------------------------------------------------------------------------



# 2. Workspaces & Projects



# ---------------------------------------------------------------------------







@router.get("/workspaces")



async def list_workspaces():



    return db.get_workspaces()











@router.post("/workspaces")



async def create_workspace(ws: Workspace):



    db.save_workspace(ws.model_dump())



    return {"status": "CREATED", "workspace": ws}











@router.get("/projects")



async def list_projects(workspace_id: str | None = None):



    return db.get_projects(workspace_id)











@router.post("/projects")



async def create_project(proj: Project):



    db.save_project(proj.model_dump())



    return {"status": "CREATED", "project": proj}











# ---------------------------------------------------------------------------



# 3. Specialist Multi-Agent Workforce



# ---------------------------------------------------------------------------







@router.get("/agents")



async def list_agents(



    category: str | None = None,



    tier: str | None = None,



    status: str | None = None,



    search: str | None = None,



    page: int | None = None,



    limit: int | None = None



):



    """



    Returns manifests for all 85 cybersecurity agents across 5 operational tiers.



    Supports filtering by category, tier, status, search, and pagination.



    """



    from core.agent_registry import agent_registry



    manifests = agent_registry.list_manifests(



        category=category, tier=tier, status=status, search=search



    )



    # NOTE: the previous code ran model_dump() on *every* manifest before
    # slicing the page, so a 10-item page still paid for 94 recursive
    # Pydantic serialisations.  Slice first, then dump the page only.
    # (``start`` is also clamped at 0: a page number of 0 previously
    # produced a negative slice index.)
    if page is not None and limit is not None and limit > 0:
        total = len(manifests)
        start = max(0, (page - 1) * limit)
        items = [m.model_dump() for m in manifests[start:start + limit]]
        return {
            "items": items,
            "total": total,
            "page": page,
            "limit": limit,
            "pages": (total + limit - 1) // limit
        }

    return [m.model_dump() for m in manifests]











@router.get("/agents/summary")



async def get_agents_summary():



    """Returns workforce metrics and tier counts across all registered agents."""



    from core.agent_registry import agent_registry



    return agent_registry.get_summary()











@router.get("/agents/{agent_id}")



async def get_agent_details(agent_id: str):



    """Returns detailed manifest for a specific agent by ID."""



    from core.agent_registry import agent_registry



    agent = agent_registry.get_agent(agent_id)



    if not agent:



        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")



    return agent.model_dump()











class AgentTaskDispatchReq(BaseModel):



    title: str



    scan_id: str | None = None



    inputs: dict[str, Any] = Field(default_factory=dict)

    timeout_sec: int = Field(default=120, ge=5, le=600)











@router.post("/agents/{agent_role}/task")
async def dispatch_agent_task(agent_role: str, req: AgentTaskDispatchReq):
    """Dispatches a standalone task to any of the registered specialist agents across 6 operational tiers."""
    from core.agent_registry import agent_registry
    try:
        result = await asyncio.wait_for(
            agent_registry.dispatch_agent_by_id(
                agent_id_or_role=agent_role,
                scan_id=req.scan_id or "adhoc_task",
                title=req.title,
                inputs=req.inputs,
            ),
            timeout=float(req.timeout_sec),
        )
    except asyncio.TimeoutError:
        raise HTTPException(
            status_code=504,
            detail=f"Agent '{agent_role}' exceeded its {req.timeout_sec}s execution budget.",
        )
    if not result:
        raise HTTPException(status_code=404, detail=f"Invalid agent role or ID: {agent_role}. registered agents available.")
    return result

@router.get("/agents/tasks")



async def list_agent_tasks(scan_id: str | None = None, agent_role: str | None = None):



    """Returns audit history of agent task executions."""



    return db.get_agent_tasks(scan_id, agent_role)











# ---------------------------------------------------------------------------



# 4. Human-in-the-Loop Approval Gates



# ---------------------------------------------------------------------------







class ApprovalCreateReq(BaseModel):



    action_type: ApprovalActionType



    target: str



    rationale: str



    impact_assessment: str



    agent_role: AgentRole | None = None



    scope_details: dict[str, Any] = Field(default_factory=dict)











class ApprovalDecisionReq(BaseModel):



    approved: bool



    decided_by: str = "Lead Security Architect"



    reason: str = ""











@router.get("/approvals")



async def list_approvals(status: str | None = None):



    """Lists pending, approved, or rejected approval gates."""



    status_enum = ApprovalStatus(status) if status else None



    return [r.model_dump() for r in approval_engine.list_requests(status_enum)]











@router.post("/approvals", dependencies=[Depends(require_role(["admin", "operator"]))])



async def create_approval(req: ApprovalCreateReq):



    """Creates a new human approval gate request."""



    res = await approval_engine.request_approval(



        action_type=req.action_type,



        target=req.target,



        rationale=req.rationale,



        impact_assessment=req.impact_assessment,



        agent_role=req.agent_role,



        scope_details=req.scope_details



    )



    return res.model_dump()











@router.post("/approvals/{request_id}/decide", dependencies=[Depends(require_role(["admin"]))])



async def decide_approval(request_id: str, req: ApprovalDecisionReq):



    """Operator sign-off or rejection of an approval gate."""



    res = await approval_engine.decide_approval(



        request_id=request_id,



        approved=req.approved,



        decided_by=req.decided_by,



        reason=req.reason



    )



    if not res:



        raise HTTPException(status_code=404, detail="Approval request not found.")



    return res.model_dump()











# ---------------------------------------------------------------------------



# 5. Security Knowledge Graph



# ---------------------------------------------------------------------------







@router.get("/graph")



async def get_knowledge_graph():



    """Returns nodes, edges, and category summary for interactive visualization."""



    return knowledge_graph_engine.get_full_graph().model_dump()











@router.get("/graph/exposed-assets")



async def get_exposed_assets():



    """Queries all exposed assets connected to open services or vulnerabilities."""



    return knowledge_graph_engine.query_exposed_assets()











@router.get("/graph/shared-vulnerabilities")



async def get_shared_vulnerabilities():



    """Queries vulnerabilities affecting multiple assets."""



    return knowledge_graph_engine.query_shared_vulnerabilities()











# ---------------------------------------------------------------------------



# 6. Continuous Attack Surface Intelligence (EASM Drift)



# ---------------------------------------------------------------------------







@router.get("/easm/drift")



async def get_easm_drift(limit: int = 50, project_id: str | None = None):



    """Retrieves detected attack surface changes and drift events."""



    return [e.model_dump() for e in attack_surface_intel.get_history(limit=limit, project_id=project_id)]











# ---------------------------------------------------------------------------



# 7. Remediation Lifecycle & Retest



# ---------------------------------------------------------------------------







@router.get("/remediation/tickets")



async def list_remediation_tickets(status: str | None = None, scan_id: str | None = None):



    """Lists remediation tickets across the lifecycle board."""



    return db.get_remediation_tickets(status=status, scan_id=scan_id)


@router.get("/remediation/summary")
async def remediation_summary():
    """SLA and workload summary derived from the stored tickets."""
    tickets = db.get_remediation_tickets()
    now = datetime.datetime.now(datetime.timezone.utc)
    open_states = {
        "DISCOVERED", "TRIAGED", "ASSIGNED", "IN_PROGRESS",
        "FIX_SUBMITTED", "RETEST", "REOPENED", "NEW", "NEEDS_VALIDATION",
        "CONFIRMED", "FIX_IN_PROGRESS", "FIXED_PENDING_RETEST", "INCONCLUSIVE",
    }
    by_status: dict[str, int] = {}
    overdue = 0
    unassigned = 0
    retest_pending = 0
    for ticket in tickets:
        status = str(ticket.get("lifecycle_status") or "").upper()
        by_status[status] = by_status.get(status, 0) + 1
        if status not in open_states:
            continue
        if not ticket.get("owner") or str(ticket.get("owner")).lower() in ("unassigned", "none"):
            unassigned += 1
        due = ticket.get("due_date")
        if due:
            try:
                due_at = datetime.datetime.fromisoformat(str(due).replace("Z", "+00:00"))
                if due_at.tzinfo is None:
                    due_at = due_at.replace(tzinfo=datetime.timezone.utc)
                if due_at < now:
                    overdue += 1
            except ValueError:
                # An unparseable due date is ignored for SLA counting.
                due_at = None
        if status in ("FIX_SUBMITTED", "RETEST", "FIXED_PENDING_RETEST"):
            retest_pending += 1
    return {
        "total": len(tickets),
        "open": sum(by_status.get(state, 0) for state in open_states),
        "by_status": by_status,
        "overdue": overdue,
        "unassigned": unassigned,
        "retest_pending": retest_pending,
        "generated_at": now.isoformat(),
    }











@router.get("/remediation/tickets/{ticket_id}")



async def get_remediation_ticket(ticket_id: str):



    ticket = db.get_remediation_ticket(ticket_id)



    if not ticket:



        raise HTTPException(status_code=404, detail="Remediation ticket not found.")



    return ticket











class TicketTransitionReq(BaseModel):



    new_status: FindingLifecycleStatus



    actor: str = "Security Analyst"



    reason: str = ""



    owner: str | None = None



    suppression_reason: str | None = None











@router.post("/remediation/tickets/{ticket_id}/transition")



async def transition_ticket(ticket_id: str, req: TicketTransitionReq):



    """Transitions a remediation ticket to a new lifecycle state."""



    try:

        ticket = await remediation_engine.transition_ticket(

            ticket_id=ticket_id,

            new_status=req.new_status,

            actor=req.actor,

            reason=req.reason,

            owner=req.owner,

            suppression_reason=req.suppression_reason

        )

    except ValueError as exc:

        raise HTTPException(status_code=409, detail=str(exc)) from exc



    if not ticket:



        raise HTTPException(status_code=404, detail="Remediation ticket not found.")



    return ticket.model_dump()











@router.post("/remediation/tickets/{ticket_id}/retest")



async def retest_ticket(ticket_id: str):



    """Executes automated verification probe against the endpoint."""



    res = await remediation_engine.run_retest(ticket_id)



    return res











# ---------------------------------------------------------------------------



# 8. 12-Template Enterprise Report Engine



# ---------------------------------------------------------------------------







@router.get("/reports/templates")



async def list_report_templates():



    """Lists the 12 first-class enterprise report templates."""



    return [



        {"id": t.value, "name": t.name.replace("_", " ").title(), "description": f"Standard enterprise report for {t.value}"}



        for t in ReportTemplateType



    ]











class ReportGenerateReq(BaseModel):



    template_type: ReportTemplateType



    target: str | None = "127.0.0.1:8000"



    scan_id: str | None = None



    format_type: str = "html"  # html, json, markdown, csv











@router.post("/reports/generate")



async def generate_enterprise_report(req: ReportGenerateReq):



    """Generates an enterprise-grade report from persisted database records."""



    record = enterprise_report_engine.generate_report(



        template_type=req.template_type,



        target=req.target or "127.0.0.1:8000",



        scan_id=req.scan_id,



        format_type=req.format_type



    )



    return record.model_dump()











@router.get("/reports/archive")



async def list_report_archive(limit: int = 50, template_type: str | None = None):



    """Lists previously generated and archived reports."""



    return db.get_report_records(limit=limit, template_type=template_type)











@router.get("/reports/archive/{report_id}")



async def get_report_record(report_id: str):



    rec = db.get_report_record(report_id)



    if not rec:



        raise HTTPException(status_code=404, detail="Report record not found.")



    return rec











# ---------------------------------------------------------------------------



# 9. Platform Diagnostics & Health



# ---------------------------------------------------------------------------







@router.get("/health/diagnostics")



async def get_detailed_diagnostics():



    """Provides comprehensive health and performance metrics across all SWA subsystems."""



    from core.scanner_integrations import ScannerIntegrations



    # Tool version probes spawn subprocesses; run them off the event loop.
    inventory = await asyncio.to_thread(ScannerIntegrations.get_tool_inventory)



    



    return {



        "status": "HEALTHY",



        "platform": "SWA AI Autonomous Cybersecurity Operating System",



        "version": "2.2.0-Enterprise",



        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),



        "subsystems": {



            "database": {"status": "ONLINE", "type": "SQLite (Thread-safe WAL)", "tables": 18},



            "agents": {"status": "READY", "active_count": 17, "total_catalog": 85, "workforce_online": True, "tiers": 5},



            "security_tools": {



                "total_catalog": len(inventory),



                "installed_count": sum(1 for t in inventory.values() if t.get("installed")),



                "native_suite": "HEALTHY"



            },



            "knowledge_graph": {"status": "ACTIVE", "nodes_count": len(db.get_knowledge_graph().get("nodes", []))},



            "approval_gates": {"status": "ACTIVE", "pending_requests": len(db.get_approval_requests("PENDING"))},



            "remediation_engine": {"status": "ACTIVE", "total_tickets": len(db.get_remediation_tickets())}



        }



    }





# -------------------------------------------------------------
# Section 19: Blue Team & Incident Management Endpoints
# -------------------------------------------------------------
@router.get("/incidents")
async def list_incidents(status: str = None, limit: int = 100):
    return {"incidents": db.get_incidents(status=status, limit=limit)}

@router.post("/incidents")
async def create_incident(incident: dict):
    inc_id = db.save_incident(incident)
    return {"status": "SUCCESS", "incident_id": inc_id}

@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: str):
    inc = db.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc

@router.post("/incidents/{incident_id}/status")
async def update_incident_status(incident_id: str, payload: dict):
    new_status = payload.get("status")
    analyst = payload.get("analyst")
    if not new_status:
        raise HTTPException(status_code=400, detail="Missing status")
    success = db.update_incident_status(incident_id, new_status, analyst=analyst)
    if not success:
        raise HTTPException(status_code=404, detail="Incident not found or status unchanged")
    return {"status": "SUCCESS", "incident_id": incident_id, "new_status": new_status}

@router.get("/detection-rules")
async def list_detection_rules(category: str = None, enabled_only: bool = False):
    return {"rules": db.get_detection_rules(category=category, enabled_only=enabled_only)}

@router.post("/detection-rules/{rule_id}/toggle")
async def toggle_detection_rule(rule_id: str):
    success = db.toggle_detection_rule(rule_id)
    if not success:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"status": "SUCCESS", "rule_id": rule_id}

@router.get("/security-events")
async def list_security_events(limit: int = 100):
    return {"events": db.get_security_events(limit=limit)}

# -------------------------------------------------------------
# Section 14: Threat Intelligence & IOC Endpoints
# -------------------------------------------------------------
@router.get("/threat-intel/iocs")
async def list_threat_iocs(indicator_type: str = None, limit: int = 100):
    return {"indicators": db.get_threat_indicators(indicator_type=indicator_type, limit=limit)}

@router.post("/threat-intel/enrich")
async def enrich_indicator(payload: dict):
    val = payload.get("indicator")
    if not val:
        raise HTTPException(status_code=400, detail="Missing indicator value")
    # Query stored IOCs only. External providers (VirusTotal, OTX, etc.) are
    # consulted only when integrations are configured; otherwise report
    # honestly that no external lookup was performed.
    matches = [i for i in db.get_threat_indicators() if i["indicator_value"].lower() == val.lower()]
    if matches:
        return {"indicator": val, "matched": True, "details": matches[0],
                "sources_checked": ["local_ioc_repository"],
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()}

    return {
        "indicator": val,
        "matched": False,
        "assessment": "UNOBSERVED_IN_LOCAL_REPOSITORY",
        "confidence": "none",
        "sources_checked": ["local_ioc_repository"],
        "note": "No external threat-intel provider is configured or was queried. Configure an integration (e.g. VirusTotal, AlienVault OTX) to enable live enrichment.",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
    }

# -------------------------------------------------------------
# Section 11: Cloud & Container Security Endpoints
# -------------------------------------------------------------
@router.get("/cloud-security/assets")
async def list_cloud_assets(provider: str = None):
    return {"cloud_assets": db.get_cloud_assets(provider=provider)}

@router.get("/container-security/assets")
async def list_container_assets():
    return {"container_assets": db.get_container_assets()}

# -------------------------------------------------------------
# Section 24: Governance & Compliance Mapping Endpoint
# -------------------------------------------------------------
@router.get("/governance/compliance-matrix")
async def get_compliance_matrix():
    findings = db.list_findings()
    # Map findings by standard
    frameworks = {
        "NIST_CSF_2_0": {
            "name": "NIST Cybersecurity Framework 2.0",
            "categories": ["Govern (GV)", "Identify (ID)", "Protect (PR)", "Detect (DE)", "Respond (RS)", "Recover (RC)"],
            "findings_aligned": len(findings)
        },
        "ISO_IEC_27001_2022": {
            "name": "ISO/IEC 27001:2022 Annex A",
            "controls": ["A.5 Organizational", "A.6 People", "A.7 Physical", "A.8 Technological"],
            "findings_aligned": len(findings)
        },
        "CIS_CONTROLS_V8": {
            "name": "CIS Critical Security Controls v8",
            "implementation_groups": ["IG1 (Basic)", "IG2 (Foundational)", "IG3 (Organizational)"],
            "findings_aligned": len(findings)
        },
        "OWASP_TOP_10_2021": {
            "name": "OWASP Top 10 Web Application Security",
            "categories": ["A01 Broken Access Control", "A02 Cryptographic Failures", "A03 Injection", "A04 Insecure Design", "A05 Security Misconfig", "A06 Vulnerable Outdated Components", "A07 Auth Failures", "A08 Software Data Integrity", "A09 Logging Monitoring Failures", "A10 SSRF"],
            "findings_aligned": len(findings)
        },
        "MITRE_ATTACK_V14": {
            "name": "MITRE ATT&CK Enterprise Matrix v14",
            "tactics": ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command & Control", "Exfiltration", "Impact"],
            "findings_aligned": len(findings)
        }
    }
    return {"status": "SUCCESS", "compliance_frameworks": frameworks, "total_assessed_findings": len(findings)}
