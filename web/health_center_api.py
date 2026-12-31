"""FastAPI Router for SNMK V7.4 — Self-Diagnostics & Application Health Center."""

from __future__ import annotations

import json
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from core.app_security import SecurityContext, require_role
from core.error_sanitizer import safe_error
from core.health_center_v74.engine import RunConflictError, health_center_engine
from core.health_center_v74.registry import build_provider_dependency_graph
from core.health_center_v74.reports import (
    build_csv_report,
    build_html_report,
    build_json_report,
    build_pdf_report,
    safe_filename,
)

health_center_router = APIRouter(prefix="/api/health-center", tags=["SNMK V7.4 Health Center"])

_WS_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ALLOWED_MODES = {"quick", "complete", "component", "recheck_failed", "recheck_warnings", "custom", "post_update"}


def _ws(request: Request, explicit: str | None = None) -> str:
    raw = explicit or request.headers.get("X-Workspace-Id") or request.query_params.get("workspace_id") or "ws_default"
    clean = str(raw).strip()
    if not _WS_RE.match(clean):
        raise HTTPException(status_code=400, detail="Invalid workspace identifier.")
    return clean


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"


class StartRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: str = Field(default="quick", max_length=32)
    component_ids: list[str] = Field(default_factory=list, max_length=40)
    check_ids: list[str] = Field(default_factory=list, max_length=200)
    step_delay_ms: float = Field(default=0.0, ge=0.0, le=400.0)


class RepairPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repair_id: str = Field(min_length=1, max_length=80)
    check_id: str = Field(min_length=1, max_length=120)


class RepairConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm_token: str = Field(min_length=8, max_length=128)


class SetBaselineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: str = Field(min_length=1, max_length=80)
    label: str = Field(default="Trusted V7.4 baseline", min_length=1, max_length=120)


@health_center_router.get("/summary")
def hc_summary(
    request: Request,
    response: Response,
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    return health_center_engine.get_summary(_ws(request))


@health_center_router.get("/components")
def hc_components(
    request: Request,
    response: Response,
    run_id: str | None = Query(default=None, max_length=80),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    return {"workspace_id": ws, "components": health_center_engine.get_components_view(ws, run_id=run_id)}


@health_center_router.get("/checks")
def hc_checks(
    response: Response,
    component_id: str | None = Query(default=None, max_length=80),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    checks = health_center_engine.registry.list_checks(component_id=component_id)
    return {"total": len(checks), "checks": [c.model_dump() for c in checks]}


@health_center_router.get("/startup")
def hc_startup(
    request: Request,
    response: Response,
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    run = health_center_engine.store.get_latest_startup_run(ws)
    results = health_center_engine.store.get_run_results(run["run_id"], ws) if run else []
    return {"startup_run": run, "results": results}


@health_center_router.post("/runs", status_code=202)
async def hc_start_run(
    body: StartRunRequest,
    request: Request,
    response: Response,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    _no_store(response)
    mode = body.mode.strip().lower()
    if mode not in _ALLOWED_MODES:
        raise HTTPException(status_code=400, detail=f"Unsupported diagnostic mode '{mode}'.")
    ws = _ws(request)
    try:
        run = await health_center_engine.start_run(
            mode=mode,
            workspace_id=ws,
            actor=ctx.identity,
            component_ids=body.component_ids or None,
            check_ids=body.check_ids or None,
            step_delay_ms=body.step_delay_ms,
        )
        return {"run": run}
    except RunConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@health_center_router.get("/runs/{run_id}")
def hc_get_run(
    run_id: str,
    request: Request,
    response: Response,
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    run = health_center_engine.store.get_run(run_id, ws)
    if not run:
        raise HTTPException(status_code=404, detail="Diagnostic run not found.")
    results = health_center_engine.store.get_run_results(run_id, ws)
    return {"run": run, "results": results}


@health_center_router.get("/runs/{run_id}/events")
async def hc_run_events(
    run_id: str,
    request: Request,
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
):
    ws = _ws(request)

    async def gen():
        async for ev in health_center_engine.stream_events(run_id, ws):
            yield f"data: {json.dumps(ev)}\n\n"

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@health_center_router.post("/runs/{run_id}/pause")
def hc_pause_run(
    run_id: str,
    request: Request,
    response: Response,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    _no_store(response)
    try:
        return {"run": health_center_engine.pause_run(run_id, _ws(request), actor=ctx.identity)}
    except KeyError:
        raise HTTPException(status_code=404, detail="Active diagnostic run not found.")


@health_center_router.post("/runs/{run_id}/resume")
def hc_resume_run(
    run_id: str,
    request: Request,
    response: Response,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    _no_store(response)
    try:
        return {"run": health_center_engine.resume_run(run_id, _ws(request), actor=ctx.identity)}
    except KeyError:
        raise HTTPException(status_code=404, detail="Active diagnostic run not found.")


@health_center_router.post("/runs/{run_id}/cancel")
def hc_cancel_run(
    run_id: str,
    request: Request,
    response: Response,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    _no_store(response)
    try:
        return {"run": health_center_engine.cancel_run(run_id, _ws(request), actor=ctx.identity)}
    except KeyError:
        raise HTTPException(status_code=404, detail="Active diagnostic run not found.")


@health_center_router.get("/issues")
def hc_issues(
    request: Request,
    response: Response,
    run_id: str | None = Query(default=None, max_length=80),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    issues = health_center_engine.build_issues(ws, run_id=run_id)
    return {"total": len(issues), "issues": issues}


@health_center_router.post("/checks/{check_id}/recheck")
async def hc_recheck_one(
    check_id: str,
    request: Request,
    response: Response,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    _no_store(response)
    chk = health_center_engine.registry.get_check(check_id)
    if not chk:
        raise HTTPException(status_code=404, detail="Diagnostic check ID not found.")
    ws = _ws(request)
    run = await health_center_engine.start_run(
        mode="custom", workspace_id=ws, actor=ctx.identity,
        check_ids=[check_id], wait=True, allow_parallel_recheck=True,
    )
    results = health_center_engine.store.get_run_results(run["run_id"], ws)
    return {"run": run, "result": results[0] if results else None}


@health_center_router.get("/repairs")
def hc_list_repairs(
    response: Response,
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    return {"repairs": [r.model_dump() for r in health_center_engine.repairs.list_repairs()]}


@health_center_router.post("/repairs/preview")
def hc_preview_repair(
    body: RepairPreviewRequest,
    request: Request,
    response: Response,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    chk = health_center_engine.registry.get_check(body.check_id)
    if not chk:
        raise HTTPException(status_code=404, detail="Target check not found.")
    latest = health_center_engine.store.get_latest_results_by_check(ws).get(body.check_id) or {}
    try:
        preview = health_center_engine.repairs.create_preview(
            repair_id=body.repair_id,
            check_id=body.check_id,
            actor=ctx.identity,
            workspace_id=ws,
            before_state={
                "check_id": body.check_id,
                "status": latest.get("status", "unknown"),
                "observed_result": latest.get("observed_result", ""),
            },
        )
        health_center_engine.store.log_activity(
            workspace_id=ws, event_category="repair_preview", actor=ctx.identity,
            check_id=body.check_id, description=f"Previewed allowlisted repair '{body.repair_id}' for {body.check_id}.",
        )
        return {"preview": preview.model_dump()}
    except KeyError:
        raise HTTPException(status_code=400, detail="Requested repair action is not allowlisted.")


@health_center_router.post("/repairs/confirm")
async def hc_confirm_repair(
    body: RepairConfirmRequest,
    request: Request,
    response: Response,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    try:
        rec = await health_center_engine.confirm_and_recheck_repair(
            confirm_token=body.confirm_token, actor=ctx.identity, workspace_id=ws,
        )
        return {"repair": rec}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))


@health_center_router.get("/repairs/history")
def hc_repair_history(
    request: Request,
    response: Response,
    limit: int = Query(default=50, ge=1, le=200),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    return {"repairs": health_center_engine.store.list_repairs(_ws(request), limit=limit)}


@health_center_router.get("/history")
def hc_history(
    request: Request,
    response: Response,
    limit: int = Query(default=30, ge=1, le=200),
    mode: str | None = Query(default=None, max_length=32),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    return {"workspace_id": ws, "runs": health_center_engine.store.list_runs(ws, limit=limit, mode=mode)}


@health_center_router.get("/activity")
def hc_activity(
    request: Request,
    response: Response,
    limit: int = Query(default=80, ge=1, le=500),
    category: str | None = Query(default=None, max_length=48),
    run_id: str | None = Query(default=None, max_length=80),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    return {"events": health_center_engine.store.list_activity(ws, limit=limit, category=category, run_id=run_id)}


@health_center_router.get("/compare")
def hc_compare(
    request: Request,
    response: Response,
    current_run_id: str = Query(..., max_length=80),
    previous_run_id: str = Query(..., max_length=80),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    try:
        return health_center_engine.compare_runs(current_run_id, previous_run_id, _ws(request))
    except KeyError:
        raise HTTPException(status_code=404, detail="One or both runs not found.")


@health_center_router.get("/regressions")
def hc_regressions(
    request: Request,
    response: Response,
    run_id: str | None = Query(default=None, max_length=80),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    return health_center_engine.detect_regressions(run_id=run_id, workspace_id=_ws(request))


@health_center_router.post("/baselines")
def hc_set_baseline(
    body: SetBaselineRequest,
    request: Request,
    response: Response,
    ctx: SecurityContext = Depends(require_role(["admin", "operator"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    run = health_center_engine.store.get_run(body.run_id, ws)
    if not run:
        raise HTTPException(status_code=404, detail="Diagnostic run not found.")
    if run.get("status") not in ("completed", "completed_with_warnings"):
        raise HTTPException(status_code=400, detail="Only completed non-failed runs can be promoted as a trusted baseline.")
    baseline = health_center_engine.store.set_baseline(workspace_id=ws, run=run, label=body.label, actor=ctx.identity)
    return {"baseline": baseline}


@health_center_router.get("/dependencies")
def hc_dependencies(
    response: Response,
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    return build_provider_dependency_graph()


@health_center_router.get("/telemetry")
def hc_telemetry(
    request: Request,
    response: Response,
    limit: int = Query(default=60, ge=1, le=180),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
) -> dict[str, Any]:
    _no_store(response)
    ws = _ws(request)
    samples = health_center_engine.store.get_latency_samples(ws, limit=limit)
    return {"workspace_id": ws, "count": len(samples), "samples": samples}


@health_center_router.get("/reports/{run_id}")
def hc_export_report(
    run_id: str,
    request: Request,
    format: str = Query(default="html", pattern="^(html|csv|json|pdf)$"),
    _ctx: SecurityContext = Depends(require_role(["admin", "operator", "auditor"])),
):
    ws = _ws(request)
    run = health_center_engine.store.get_run(run_id, ws)
    if not run:
        raise HTTPException(status_code=404, detail="Diagnostic run not found.")
    results = health_center_engine.store.get_run_results(run_id, ws)
    issues = health_center_engine.build_issues(ws, run_id=run_id)
    repairs = health_center_engine.store.list_repairs(ws, limit=50)
    fname = safe_filename(run_id, format)
    headers = {
        "Content-Disposition": f'attachment; filename="{fname}"',
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
    }
    health_center_engine.store.log_activity(
        workspace_id=ws, run_id=run_id, event_category="report_exported",
        actor=_ctx.identity, description=f"Exported {format.upper()} report for run {run_id}.",
    )
    if format == "json":
        return Response(content=build_json_report(run, results, issues, repairs), media_type="application/json", headers=headers)
    if format == "csv":
        return Response(content=build_csv_report(run, results), media_type="text/csv; charset=utf-8", headers=headers)
    if format == "html":
        return Response(content=build_html_report(run, results, issues, repairs), media_type="text/html; charset=utf-8", headers=headers)
    try:
        pdf_bytes = build_pdf_report(run, results, issues)
        return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)
    except Exception as exc:
        raise HTTPException(status_code=501, detail=safe_error("PDF export unavailable on this environment.", exc))
