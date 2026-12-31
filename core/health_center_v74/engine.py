"""Bounded Diagnostic Execution Engine for SNMK V7.4 Health Center.

Features:
- Unique run IDs & duplicate-run prevention per workspace.
- Dependency-ordered execution (blocked checks attributed to root-cause dependency).
- Configurable bounded concurrency & per-check timeouts.
- Pause / Resume (halts new eligible checks cleanly) & Cancel (never marks cancelled as passed).
- Real-time SSE event broadcast bus with automatic cleanup.
- Lightweight once-per-lifecycle startup diagnostics.
- Interrupted-run recovery on server startup.
- Historical run comparison & version-aware post-update regression detection.
- Root-cause issue grouping prioritizing failures over optional warnings.
- Real measured latency sample recording for live response waveform.
"""

from __future__ import annotations

import asyncio
import datetime
import logging
import secrets
import threading
import time
from collections import Counter
from typing import Any, AsyncIterator

from core.health_center_v74.models import (
    CheckStatus,
    DiagnosticCheckDefinition,
    DiagnosticResult,
    DiagnosticRunRecord,
    Severity,
    StartupCondition,
    get_version_snapshot,
    redact_dict,
    redact_text,
    utc_now_iso,
)
from core.health_center_v74.registry import CheckOutcome, DiagnosticRegistry, build_default_registry
from core.health_center_v74.repairs import SafeRepairManager
from core.health_center_v74.storage import HealthCenterStore

logger = logging.getLogger("snmk.health_center_v74")


class RunConflictError(RuntimeError):
    """Raised when a duplicate diagnostic run is already active in the workspace."""


class _RunController:
    """In-memory cooperative pause/resume/cancel handle for an active run."""

    def __init__(self, run_id: str, workspace_id: str) -> None:
        self.run_id = run_id
        self.workspace_id = workspace_id
        self.resume_event = asyncio.Event()
        self.resume_event.set()
        self.cancelled = False
        self.paused = False
        self.task: asyncio.Task[Any] | None = None
        self.started_monotonic = time.monotonic()


def _topo_sort_checks(checks: list[DiagnosticCheckDefinition]) -> list[DiagnosticCheckDefinition]:
    """Deterministic topological sort preserving registry order where unconstrained."""
    by_id = {c.id: c for c in checks}
    visited: set[str] = set()
    visiting: set[str] = set()
    ordered: list[DiagnosticCheckDefinition] = []

    def visit(cid: str) -> None:
        if cid in visited or cid in visiting:
            return
        chk = by_id.get(cid)
        if chk is None:
            return
        visiting.add(cid)
        for dep in chk.dependencies:
            if dep in by_id:
                visit(dep)
        visiting.remove(cid)
        visited.add(cid)
        ordered.append(chk)

    for c in checks:
        visit(c.id)
    return ordered


def _classify_startup_condition(run: DiagnosticRunRecord, results: list[DiagnosticResult]) -> str:
    if run.status == "cancelled":
        return StartupCondition.INCOMPLETE.value
    crit_failed = [r for r in results if r.status == CheckStatus.FAILED and r.severity == Severity.CRITICAL]
    any_failed = [r for r in results if r.status == CheckStatus.FAILED]
    any_warn = [r for r in results if r.status in (CheckStatus.WARNING, CheckStatus.BLOCKED, CheckStatus.UNAVAILABLE)]
    if crit_failed:
        return StartupCondition.CRITICAL_UNAVAILABLE.value
    if any_failed:
        return StartupCondition.DEGRADED.value
    if any_warn:
        return StartupCondition.OPERATIONAL_WITH_WARNINGS.value
    return StartupCondition.HEALTHY.value


class HealthCenterEngine:
    """Orchestrates SNMK V7.4 self-diagnostics, live progress, repairs, and comparisons."""

    def __init__(
        self,
        *,
        registry: DiagnosticRegistry | None = None,
        store: HealthCenterStore | None = None,
        repairs: SafeRepairManager | None = None,
        max_concurrency: int = 4,
    ) -> None:
        self.registry = registry or build_default_registry()
        self.store = store or HealthCenterStore()
        self.repairs = repairs or SafeRepairManager()
        self.max_concurrency = max(1, min(8, int(max_concurrency)))
        self._active_runs: dict[str, _RunController] = {}
        self._active_by_ws: dict[str, str] = {}
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}
        self._startup_done = False
        self._startup_lock = threading.Lock()
        self._startup_run_id: str | None = None

    # ---- SSE pub/sub ----

    def subscribe(self, run_id: str) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._subscribers.setdefault(run_id, []).append(q)
        return q

    def unsubscribe(self, run_id: str, q: asyncio.Queue[dict[str, Any]]) -> None:
        lst = self._subscribers.get(run_id)
        if not lst:
            return
        try:
            lst.remove(q)
        except ValueError:
            return  # Already unsubscribed.
        if not lst:
            self._subscribers.pop(run_id, None)

    def _emit(self, run_id: str, event_type: str, payload: dict[str, Any]) -> None:
        msg = {"type": event_type, "run_id": run_id, "timestamp_utc": utc_now_iso(), "data": payload}
        for q in list(self._subscribers.get(run_id, [])):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                try:
                    q.get_nowait()
                    q.put_nowait(msg)
                except (asyncio.QueueEmpty, asyncio.QueueFull):
                    logger.debug("Health event queue changed during replacement")

    # ---- Startup recovery & lightweight startup diagnostics ----

    def recover_on_startup(self) -> int:
        try:
            self.store.ensure_tables()
            return self.store.recover_interrupted_runs()
        except Exception as exc:
            logger.warning("Health Center startup recovery failed: %s", type(exc).__name__)
            return 0

    async def run_startup_diagnostics_once(self, workspace_id: str = "ws_default") -> dict[str, Any] | None:
        with self._startup_lock:
            if self._startup_done:
                if self._startup_run_id:
                    return self.store.get_run(self._startup_run_id, workspace_id)
                return self.store.get_latest_startup_run(workspace_id)
            self._startup_done = True
        self.recover_on_startup()
        try:
            run = await self.start_run(
                mode="startup",
                workspace_id=workspace_id,
                actor="startup_lifecycle",
                is_startup=True,
                wait=True,
            )
            self._startup_run_id = run["run_id"]
            return run
        except Exception as exc:
            logger.warning("Startup diagnostics failed cleanly: %s", type(exc).__name__)
            return None

    # ---- Run lifecycle ----

    async def start_run(
        self,
        *,
        mode: str = "quick",
        workspace_id: str = "ws_default",
        actor: str = "operator",
        component_ids: list[str] | None = None,
        check_ids: list[str] | None = None,
        is_startup: bool = False,
        wait: bool = False,
        allow_parallel_recheck: bool = False,
        step_delay_ms: float = 0.0,
    ) -> dict[str, Any]:
        self.store.ensure_tables()
        if not allow_parallel_recheck:
            active_id = self._active_by_ws.get(workspace_id)
            if active_id and active_id in self._active_runs:
                raise RunConflictError(f"Diagnostic run '{active_id}' is already active in workspace '{workspace_id}'.")

        prev_results = self.store.get_latest_results_by_check(workspace_id) if mode in ("recheck_failed", "recheck_warnings") else None
        selected = self.registry.select_for_mode(
            mode,
            component_ids=component_ids,
            check_ids=check_ids,
            previous_results=prev_results,
        )
        ordered = _topo_sort_checks(selected)
        ts_compact = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
        run_id = f"hc-{ts_compact}-{secrets.token_hex(3)}"

        db_schema_ver = "tracked"
        try:
            from core.database import db
            if hasattr(db, "get_schema_version"):
                vi = db.get_schema_version()
                db_schema_ver = str((vi or {}).get("version") or (vi or {}).get("current_version") or "tracked")
        except Exception:
            db_schema_ver = "unknown"
        snap = get_version_snapshot(db_schema_ver)

        run = DiagnosticRunRecord(
            run_id=run_id,
            workspace_id=workspace_id,
            mode=mode,
            status="running",
            actor=actor,
            started_at=utc_now_iso(),
            total_checks=len(ordered),
            pending=len(ordered),
            current_phase="initializing",
            target_components=list(component_ids or []),
            target_checks=[c.id for c in ordered],
            application_version=snap.application_version,
            git_commit=snap.git_commit,
            git_branch=snap.git_branch,
            registry_version=snap.registry_version,
            frontend_build_id=snap.frontend_build_id,
            db_schema_version=snap.db_schema_version,
            dependency_manifest_hash=snap.dependency_manifest_hash,
            is_startup=is_startup,
        )
        self.store.save_run(run)
        ev = self.store.log_activity(
            workspace_id=workspace_id,
            run_id=run_id,
            event_category="run_started",
            actor=actor,
            description=f"Started {mode} diagnostic run ({len(ordered)} check(s) queued).",
        )
        self._emit(run_id, "run_started", {"run": run.model_dump(), "activity": ev})

        ctrl = _RunController(run_id, workspace_id)
        if not allow_parallel_recheck:
            self._active_by_ws[workspace_id] = run_id
        self._active_runs[run_id] = ctrl

        coro = self._execute_run(run, ordered, ctrl, step_delay_ms=step_delay_ms)
        if wait:
            await coro
            return self.store.get_run(run_id, workspace_id) or run.model_dump()
        ctrl.task = asyncio.create_task(coro)
        return run.model_dump()

    def _tally(self, run: DiagnosticRunRecord, results: dict[str, DiagnosticResult]) -> None:
        counts = Counter(r.status.value for r in results.values())
        run.passed = counts.get(CheckStatus.PASSED.value, 0)
        run.warnings = counts.get(CheckStatus.WARNING.value, 0)
        run.failed = counts.get(CheckStatus.FAILED.value, 0)
        run.blocked = counts.get(CheckStatus.BLOCKED.value, 0)
        run.skipped = counts.get(CheckStatus.SKIPPED.value, 0)
        run.cancelled = counts.get(CheckStatus.CANCELLED.value, 0)
        run.unavailable = counts.get(CheckStatus.UNAVAILABLE.value, 0)
        run.completed_checks = len(results)
        run.pending = max(0, run.total_checks - run.completed_checks)

    async def _execute_one(
        self,
        run: DiagnosticRunRecord,
        chk: DiagnosticCheckDefinition,
        *,
        db_path_override: str | None = None,
    ) -> DiagnosticResult:
        started_at = utc_now_iso()
        t0 = time.perf_counter()
        handler = self.registry.get_handler(chk.id)
        if handler is None:
            return DiagnosticResult(
                run_id=run.run_id, check_id=chk.id, component_id=chk.component_id,
                check_name=chk.name, status=CheckStatus.UNAVAILABLE, severity=chk.severity,
                summary="Check handler is not registered.", started_at=started_at, finished_at=utc_now_iso(),
                duration_ms=0.0, application_version=run.application_version,
                repair_available=bool(chk.repair_id), repair_id=chk.repair_id,
                optional_config=chk.optional_config,
            )
        ctx: dict[str, Any] = {
            "run_id": run.run_id,
            "workspace_id": run.workspace_id,
            "mode": run.mode,
            "db_path": db_path_override or self.store.db_path,
            "store": self.store,
        }
        try:
            if asyncio.iscoroutinefunction(handler):
                raw = await asyncio.wait_for(handler(ctx), timeout=chk.timeout_sec)
            else:
                raw = await asyncio.wait_for(asyncio.to_thread(handler, ctx), timeout=chk.timeout_sec)
            ms = round((time.perf_counter() - t0) * 1000, 2)
            if isinstance(raw, CheckOutcome):
                out = raw
            elif isinstance(raw, dict):
                out = CheckOutcome(
                    CheckStatus(raw.get("status", "passed")),
                    str(raw.get("summary", "")),
                    expected=str(raw.get("expected", "")),
                    observed=str(raw.get("observed", "")),
                    details=raw.get("details") or {},
                    remediation=str(raw.get("remediation", "")),
                    error_category=str(raw.get("error_category", "")),
                    affected_modules=list(raw.get("affected_modules") or []),
                )
            else:
                out = CheckOutcome(CheckStatus.FAILED, f"Unexpected check return type: {type(raw).__name__}.")
            return DiagnosticResult(
                run_id=run.run_id,
                check_id=chk.id,
                component_id=chk.component_id,
                check_name=chk.name,
                status=out.status,
                severity=chk.severity,
                summary=redact_text(out.summary, 600),
                expected_result=redact_text(out.expected, 400),
                observed_result=redact_text(out.observed, 600),
                sanitized_details=redact_dict(out.details),
                started_at=started_at,
                finished_at=utc_now_iso(),
                duration_ms=ms,
                evidence_reference=out.evidence_ref or f"{run.run_id}:{chk.id}",
                error_category=out.error_category,
                remediation=redact_text(out.remediation, 800),
                repair_available=bool(chk.repair_id and self.repairs.get_repair(chk.repair_id)),
                repair_id=chk.repair_id if (chk.repair_id and self.repairs.get_repair(chk.repair_id)) else None,
                retry_available=True,
                source="live",
                application_version=run.application_version,
                verification_status=out.verification_status,
                optional_config=chk.optional_config,
                affected_modules=out.affected_modules or [chk.component_id],
            )
        except asyncio.TimeoutError:
            ms = round((time.perf_counter() - t0) * 1000, 2)
            return DiagnosticResult(
                run_id=run.run_id, check_id=chk.id, component_id=chk.component_id,
                check_name=chk.name, status=CheckStatus.FAILED, severity=chk.severity,
                summary=f"Check timed out after {chk.timeout_sec}s.",
                expected_result=f"Complete within {chk.timeout_sec}s",
                observed_result=f"Timed out after {ms} ms",
                started_at=started_at, finished_at=utc_now_iso(), duration_ms=ms,
                error_category="timeout",
                remediation="Inspect the slow subsystem and retry this check.",
                repair_available=bool(chk.repair_id), repair_id=chk.repair_id,
                application_version=run.application_version,
                optional_config=chk.optional_config,
                affected_modules=[chk.component_id],
            )
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 2)
            return DiagnosticResult(
                run_id=run.run_id, check_id=chk.id, component_id=chk.component_id,
                check_name=chk.name, status=CheckStatus.FAILED, severity=chk.severity,
                summary=f"Check raised {type(exc).__name__} during execution.",
                expected_result="Check executes without unhandled exception",
                observed_result=f"Exception class: {type(exc).__name__}",
                sanitized_details={"error_type": type(exc).__name__},
                started_at=started_at, finished_at=utc_now_iso(), duration_ms=ms,
                error_category="exception",
                remediation="Review server logs for details; raw exception text is withheld for security.",
                repair_available=bool(chk.repair_id), repair_id=chk.repair_id,
                application_version=run.application_version,
                optional_config=chk.optional_config,
                affected_modules=[chk.component_id],
            )

    async def _execute_run(
        self,
        run: DiagnosticRunRecord,
        ordered: list[DiagnosticCheckDefinition],
        ctrl: _RunController,
        *,
        step_delay_ms: float = 0.0,
    ) -> None:
        results: dict[str, DiagnosticResult] = {}
        try:
            selected_ids = {c.id for c in ordered}
            remaining = list(ordered)
            while remaining:
                # Cooperatively wait if paused (no new checks start while paused)
                if ctrl.paused and not ctrl.cancelled:
                    run.status = "paused"
                    run.current_phase = "paused"
                    self.store.save_run(run)
                    self._emit(run.run_id, "run_paused", {"run": run.model_dump()})
                    await ctrl.resume_event.wait()
                    if not ctrl.cancelled:
                        run.status = "running"
                        run.current_phase = "resuming"
                        self.store.save_run(run)
                        self._emit(run.run_id, "run_resumed", {"run": run.model_dump()})

                if ctrl.cancelled:
                    now = utc_now_iso()
                    for rem in remaining:
                        c_res = DiagnosticResult(
                            run_id=run.run_id, check_id=rem.id, component_id=rem.component_id,
                            check_name=rem.name, status=CheckStatus.CANCELLED, severity=rem.severity,
                            summary="Cancelled before execution started (not counted as passed).",
                            started_at=now, finished_at=now, duration_ms=0.0,
                            error_category="cancelled",
                            application_version=run.application_version,
                            verification_status="not_executed",
                            optional_config=rem.optional_config,
                        )
                        results[rem.id] = c_res
                        self.store.save_result(c_res, run.workspace_id)
                    break

                # Pick ready wave: checks whose selected dependencies are completed
                wave: list[DiagnosticCheckDefinition] = []
                blocked_wave: list[tuple[DiagnosticCheckDefinition, list[str]]] = []
                next_remaining: list[DiagnosticCheckDefinition] = []
                for chk in remaining:
                    deps_in_run = [d for d in chk.dependencies if d in selected_ids]
                    if all(d in results for d in deps_in_run):
                        bad_deps = [d for d in deps_in_run if results[d].status in (CheckStatus.FAILED, CheckStatus.BLOCKED, CheckStatus.UNAVAILABLE)]
                        if bad_deps:
                            blocked_wave.append((chk, bad_deps))
                        elif len(wave) < self.max_concurrency:
                            wave.append(chk)
                        else:
                            next_remaining.append(chk)
                    else:
                        next_remaining.append(chk)

                # Record blocked checks attributed directly to their root-cause dep
                now = utc_now_iso()
                for chk, bad_deps in blocked_wave:
                    b_res = DiagnosticResult(
                        run_id=run.run_id, check_id=chk.id, component_id=chk.component_id,
                        check_name=chk.name, status=CheckStatus.BLOCKED, severity=chk.severity,
                        summary=f"Blocked by upstream dependency failure: {', '.join(bad_deps)}.",
                        expected_result=f"Upstream dependency {', '.join(bad_deps)} passes",
                        observed_result="Upstream check failed or blocked",
                        started_at=now, finished_at=now, duration_ms=0.0,
                        error_category="dependency_blocked",
                        remediation=f"Resolve {', '.join(bad_deps)} first, then recheck this component.",
                        blocked_by=bad_deps,
                        application_version=run.application_version,
                        verification_status="blocked_by_dependency",
                        optional_config=chk.optional_config,
                        affected_modules=[chk.component_id],
                    )
                    results[chk.id] = b_res
                    self.store.save_result(b_res, run.workspace_id)
                    self.store.log_activity(
                        workspace_id=run.workspace_id, run_id=run.run_id,
                        component_id=chk.component_id, check_id=chk.id,
                        event_category="dependency_blocked", actor=run.actor,
                        description=f"{chk.id} blocked by {', '.join(bad_deps)}.",
                    )
                    self._tally(run, results)
                    self._emit(run.run_id, "check_completed", {"result": b_res.model_dump(), "run": run.model_dump()})

                if not wave and next_remaining:
                    # Safety breaker against dependency cycles
                    for rem in next_remaining:
                        s_res = DiagnosticResult(
                            run_id=run.run_id, check_id=rem.id, component_id=rem.component_id,
                            check_name=rem.name, status=CheckStatus.BLOCKED, severity=rem.severity,
                            summary="Skipped due to unresolved or cyclic check dependency.",
                            started_at=now, finished_at=now, duration_ms=0.0,
                            error_category="dependency_cycle",
                            application_version=run.application_version,
                        )
                        results[rem.id] = s_res
                        self.store.save_result(s_res, run.workspace_id)
                    break

                if wave:
                    run.current_phase = f"running {wave[0].component_id}"
                    run.current_component = wave[0].component_id
                    run.current_check = wave[0].id
                    self._tally(run, results)
                    self.store.save_run(run)
                    self._emit(run.run_id, "check_started", {"checks": [w.id for w in wave], "run": run.model_dump()})

                    if step_delay_ms > 0:
                        await asyncio.sleep(min(step_delay_ms / 1000.0, 0.5))

                    # Execute wave with bounded concurrency
                    wave_results = await asyncio.gather(*(self._execute_one(run, w) for w in wave))
                    for res in wave_results:
                        results[res.check_id] = res
                        self.store.save_result(res, run.workspace_id)
                        # Record genuine latency measurement for waveform
                        self.store.record_latency_sample(
                            workspace_id=run.workspace_id,
                            source="diagnostic",
                            label=res.check_id,
                            latency_ms=res.duration_ms,
                            status=res.status.value,
                        )
                        if res.status in (CheckStatus.FAILED, CheckStatus.WARNING):
                            self.store.log_activity(
                                workspace_id=run.workspace_id, run_id=run.run_id,
                                component_id=res.component_id, check_id=res.check_id,
                                event_category="failure_detected" if res.status == CheckStatus.FAILED else "warning_detected",
                                actor=run.actor,
                                description=f"{res.check_id}: {res.summary[:180]}",
                            )
                        self._tally(run, results)
                        self._emit(run.run_id, "check_completed", {"result": res.model_dump(), "run": run.model_dump()})

                remaining = next_remaining

            # Finalize run state honestly
            self._tally(run, results)
            run.finished_at = utc_now_iso()
            run.duration_ms = round((time.monotonic() - ctrl.started_monotonic) * 1000, 2)
            run.current_check = ""
            run.current_component = ""
            if ctrl.cancelled:
                run.status = "cancelled"
                run.current_phase = "cancelled"
            elif run.failed > 0:
                run.status = "completed_with_failures"
                run.current_phase = "completed"
            elif run.warnings > 0 or run.blocked > 0 or run.unavailable > 0:
                run.status = "completed_with_warnings"
                run.current_phase = "completed"
            else:
                run.status = "completed"
                run.current_phase = "completed"

            if run.is_startup:
                run.startup_condition = _classify_startup_condition(run, list(results.values()))

            self.store.save_run(run)
            ev = self.store.log_activity(
                workspace_id=run.workspace_id, run_id=run.run_id,
                event_category="run_cancelled" if ctrl.cancelled else "run_completed",
                actor=run.actor,
                description=(
                    f"Run {run.status}: {run.passed} passed, {run.warnings} warnings, "
                    f"{run.failed} failed, {run.blocked} blocked, {run.skipped} skipped, "
                    f"{run.cancelled} cancelled ({run.duration_ms} ms)."
                ),
            )
            self._emit(run.run_id, "run_finished", {"run": run.model_dump(), "activity": ev})
        except Exception as exc:
            logger.error("Health Center run %s crashed: %s", run.run_id, type(exc).__name__)
            run.status = "failed"
            run.current_phase = "engine_error"
            run.finished_at = utc_now_iso()
            run.duration_ms = round((time.monotonic() - ctrl.started_monotonic) * 1000, 2)
            self.store.save_run(run)
            self._emit(run.run_id, "run_finished", {"run": run.model_dump()})
        finally:
            self._active_runs.pop(run.run_id, None)
            if self._active_by_ws.get(run.workspace_id) == run.run_id:
                self._active_by_ws.pop(run.workspace_id, None)

    def pause_run(self, run_id: str, workspace_id: str = "ws_default", actor: str = "operator") -> dict[str, Any]:
        ctrl = self._active_runs.get(run_id)
        if not ctrl or ctrl.workspace_id != workspace_id:
            raise KeyError("Active diagnostic run not found.")
        ctrl.paused = True
        ctrl.resume_event.clear()
        run_d = self.store.get_run(run_id, workspace_id) or {}
        run_d["status"] = "paused"
        run_d["current_phase"] = "paused"
        self.store.save_run(DiagnosticRunRecord(**run_d))
        self.store.log_activity(workspace_id=workspace_id, run_id=run_id, event_category="run_paused", actor=actor, description=f"Run {run_id} paused.")
        self._emit(run_id, "run_paused", {"run": run_d})
        return run_d

    def resume_run(self, run_id: str, workspace_id: str = "ws_default", actor: str = "operator") -> dict[str, Any]:
        ctrl = self._active_runs.get(run_id)
        if not ctrl or ctrl.workspace_id != workspace_id:
            raise KeyError("Active diagnostic run not found.")
        ctrl.paused = False
        ctrl.resume_event.set()
        run_d = self.store.get_run(run_id, workspace_id) or {}
        run_d["status"] = "running"
        run_d["current_phase"] = "resuming"
        self.store.save_run(DiagnosticRunRecord(**run_d))
        self.store.log_activity(workspace_id=workspace_id, run_id=run_id, event_category="run_resumed", actor=actor, description=f"Run {run_id} resumed.")
        self._emit(run_id, "run_resumed", {"run": run_d})
        return run_d

    def cancel_run(self, run_id: str, workspace_id: str = "ws_default", actor: str = "operator") -> dict[str, Any]:
        ctrl = self._active_runs.get(run_id)
        if not ctrl or ctrl.workspace_id != workspace_id:
            raise KeyError("Active diagnostic run not found.")
        ctrl.cancelled = True
        ctrl.paused = False
        ctrl.resume_event.set()
        self.store.log_activity(workspace_id=workspace_id, run_id=run_id, event_category="run_cancel_requested", actor=actor, description=f"Cancellation requested for run {run_id}.")
        return self.store.get_run(run_id, workspace_id) or {"run_id": run_id, "status": "cancelling"}

    async def stream_events(self, run_id: str, workspace_id: str = "ws_default") -> AsyncIterator[dict[str, Any]]:
        """Yield live events for a run; ends cleanly when run finishes."""
        existing = self.store.get_run(run_id, workspace_id)
        if not existing:
            yield {"type": "error", "data": {"message": "Run not found"}}
            return
        q = self.subscribe(run_id)
        try:
            yield {"type": "snapshot", "run_id": run_id, "timestamp_utc": utc_now_iso(), "data": {"run": existing, "results": self.store.get_run_results(run_id, workspace_id)}}
            if existing.get("status") not in ("running", "paused"):
                return
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield ev
                    if ev.get("type") == "run_finished":
                        return
                except asyncio.TimeoutError:
                    cur = self.store.get_run(run_id, workspace_id)
                    yield {"type": "heartbeat", "run_id": run_id, "timestamp_utc": utc_now_iso(), "data": {"status": (cur or {}).get("status")}}
                    if not cur or cur.get("status") not in ("running", "paused"):
                        return
        finally:
            self.unsubscribe(run_id, q)

    # ---- Summary, Components, Issues ----

    def get_summary(self, workspace_id: str = "ws_default") -> dict[str, Any]:
        self.store.ensure_tables()
        all_checks = self.registry.list_checks()
        all_comps = self.registry.list_components()
        latest_run = self.store.get_latest_run(workspace_id, exclude_startup=False)
        latest_complete = self.store.get_latest_run(workspace_id, exclude_startup=True, complete_only=True)
        startup_run = self.store.get_latest_startup_run(workspace_id)
        latest_by_check = self.store.get_latest_results_by_check(workspace_id)

        # Counts strictly from the active/latest run when available (so numbers belong to the same run)
        active_id = self._active_by_ws.get(workspace_id)
        focus_run = self.store.get_run(active_id, workspace_id) if active_id else latest_run
        focus_results = self.store.get_run_results(focus_run["run_id"], workspace_id) if focus_run else []
        res_counts = Counter(r["status"] for r in focus_results)

        failed = res_counts.get("failed", 0)
        warnings = res_counts.get("warning", 0)
        blocked = res_counts.get("blocked", 0)
        skipped = res_counts.get("skipped", 0)
        cancelled = res_counts.get("cancelled", 0)
        unavailable = res_counts.get("unavailable", 0)
        passed = res_counts.get("passed", 0)
        total_in_run = focus_run.get("total_checks", len(focus_results)) if focus_run else 0

        if not focus_run:
            condition = "Waiting for diagnostics"
        elif focus_run.get("status") == "running":
            condition = "Diagnostics running"
        elif focus_run.get("status") == "paused":
            condition = "Diagnostics paused"
        elif failed > 0:
            condition = "Attention required"
        elif warnings > 0 or blocked > 0:
            condition = "Operational with warnings"
        else:
            condition = "Healthy"

        last_success_ts = None
        for r in latest_by_check.values():
            if r.get("status") == "passed" and (not last_success_ts or (r.get("finished_at") or "") > last_success_ts):
                last_success_ts = r.get("finished_at")

        affected_components = sorted({r["component_id"] for r in focus_results if r["status"] in ("failed", "warning", "blocked")})
        snap = get_version_snapshot((focus_run or {}).get("db_schema_version", "tracked"))
        return {
            "condition": condition,
            "workspace_id": workspace_id,
            "active_run_id": active_id,
            "focus_run": focus_run,
            "latest_complete_run": latest_complete,
            "startup_run": startup_run,
            "registered_components": len(all_comps),
            "registered_checks": len(all_checks),
            "run_counts": {
                "total": total_in_run,
                "completed": len(focus_results),
                "passed": passed,
                "warnings": warnings,
                "failed": failed,
                "blocked": blocked,
                "skipped": skipped,
                "cancelled": cancelled,
                "unavailable": unavailable,
                "pending": max(0, total_in_run - len(focus_results)),
            },
            "affected_components": affected_components,
            "last_successful_check_at": last_success_ts,
            "version": snap.model_dump(),
            "active_baseline": self.store.get_active_baseline(workspace_id),
        }

    def get_components_view(self, workspace_id: str = "ws_default", run_id: str | None = None) -> list[dict[str, Any]]:
        self.store.ensure_tables()
        if run_id:
            res_list = self.store.get_run_results(run_id, workspace_id)
            by_check = {r["check_id"]: r for r in res_list}
        else:
            latest = self.store.get_latest_run(workspace_id)
            by_check = self.store.get_latest_results_by_check(workspace_id)
            if latest:
                for r in self.store.get_run_results(latest["run_id"], workspace_id):
                    by_check[r["check_id"]] = r

        out = []
        for comp in self.registry.list_components():
            checks = self.registry.list_checks(comp.id)
            c_res = [by_check.get(c.id) for c in checks]
            statuses = [r["status"] for r in c_res if r]
            cnt = Counter(statuses)
            if cnt.get("running"):
                st = "running"
            elif cnt.get("failed"):
                st = "failed"
            elif cnt.get("blocked"):
                st = "blocked"
            elif cnt.get("warning"):
                st = "warning"
            elif cnt.get("unavailable"):
                st = "unavailable"
            elif statuses and all(s in ("passed", "skipped") for s in statuses):
                st = "passed" if cnt.get("passed") else "skipped"
            elif statuses:
                st = "passed" if cnt.get("passed") else "idle"
            else:
                st = "idle"
            last_ts = max((r.get("finished_at") or "" for r in c_res if r), default="")
            rows = []
            for chk in checks:
                r = by_check.get(chk.id)
                rows.append({
                    "definition": chk.model_dump(),
                    "result": r,
                    "repair_meta": self.repairs.get_repair(chk.repair_id).model_dump() if (chk.repair_id and self.repairs.get_repair(chk.repair_id)) else None,
                })
            out.append({
                "component": comp.model_dump(),
                "status": st,
                "checks_total": len(checks),
                "checks_completed": len(statuses),
                "passed": cnt.get("passed", 0),
                "warnings": cnt.get("warning", 0),
                "failed": cnt.get("failed", 0),
                "blocked": cnt.get("blocked", 0),
                "skipped": cnt.get("skipped", 0),
                "cancelled": cnt.get("cancelled", 0),
                "unavailable": cnt.get("unavailable", 0),
                "last_executed_at": last_ts or None,
                "checks": rows,
            })
        return out

    def build_issues(self, workspace_id: str = "ws_default", run_id: str | None = None) -> list[dict[str, Any]]:
        """Group root-cause failures, warnings, and blocked dependents cleanly."""
        if run_id:
            results = self.store.get_run_results(run_id, workspace_id)
        else:
            latest = self.store.get_latest_run(workspace_id)
            results = self.store.get_run_results(latest["run_id"], workspace_id) if latest else list(self.store.get_latest_results_by_check(workspace_id).values())

        blocked_map: dict[str, list[str]] = {}
        for r in results:
            if r["status"] == "blocked":
                for dep in (r.get("blocked_by") or []):
                    blocked_map.setdefault(dep, []).append(r["check_id"])

        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        st_rank = {"failed": 0, "unavailable": 1, "warning": 2, "blocked": 3}
        issues: list[dict[str, Any]] = []
        for r in results:
            if r["status"] not in ("failed", "warning", "unavailable"):
                continue
            cid = r["check_id"]
            is_opt = bool(r.get("optional_config"))
            issues.append({
                "check_id": cid,
                "component_id": r["component_id"],
                "title": r.get("check_name") or cid,
                "status": r["status"],
                "severity": r["severity"],
                "optional_config": is_opt,
                "summary": r.get("summary", ""),
                "expected_result": r.get("expected_result", ""),
                "observed_result": r.get("observed_result", ""),
                "remediation": r.get("remediation", ""),
                "error_category": r.get("error_category", ""),
                "affected_modules": r.get("affected_modules") or [r["component_id"]],
                "blocked_dependents": blocked_map.get(cid, []),
                "repair_available": bool(r.get("repair_available")),
                "repair_id": r.get("repair_id"),
                "first_occurrence": r.get("started_at"),
                "last_occurrence": r.get("finished_at"),
                "run_id": r.get("run_id"),
            })
        issues.sort(key=lambda i: (1 if i["optional_config"] else 0, st_rank.get(i["status"], 9), sev_rank.get(i["severity"], 9), i["check_id"]))
        return issues

    # ---- Historical comparison & regression detection ----

    def compare_runs(self, current_run_id: str, previous_run_id: str, workspace_id: str = "ws_default") -> dict[str, Any]:
        cur = self.store.get_run(current_run_id, workspace_id)
        prev = self.store.get_run(previous_run_id, workspace_id)
        if not cur or not prev:
            raise KeyError("One or both runs were not found in this workspace.")
        cur_res = {r["check_id"]: r for r in self.store.get_run_results(current_run_id, workspace_id)}
        prev_res = {r["check_id"]: r for r in self.store.get_run_results(previous_run_id, workspace_id)}
        all_ids = sorted(set(cur_res) | set(prev_res))

        newly_failed, resolved, persistent_failures, new_warnings, newly_blocked, added, removed, changed = [], [], [], [], [], [], [], []
        latency_deltas = []

        for cid in all_ids:
            c = cur_res.get(cid)
            p = prev_res.get(cid)
            if c and not p:
                added.append({"check_id": cid, "status": c["status"], "component_id": c["component_id"]})
                continue
            if p and not c:
                # NEVER interpret removed checks as resolved defects!
                removed.append({"check_id": cid, "previous_status": p["status"], "component_id": p["component_id"]})
                continue
            cs, ps = c["status"], p["status"]
            dt = round((c.get("duration_ms") or 0) - (p.get("duration_ms") or 0), 2)
            latency_deltas.append({"check_id": cid, "current_ms": c.get("duration_ms"), "previous_ms": p.get("duration_ms"), "delta_ms": dt})
            if cs == "failed" and ps != "failed":
                newly_failed.append({"check_id": cid, "from": ps, "to": cs, "summary": c.get("summary")})
            elif cs == "failed" and ps == "failed":
                persistent_failures.append({"check_id": cid, "summary": c.get("summary")})
            elif cs == "passed" and ps in ("failed", "warning", "blocked", "unavailable"):
                resolved.append({"check_id": cid, "from": ps, "to": cs})
            elif cs == "warning" and ps != "warning":
                new_warnings.append({"check_id": cid, "from": ps, "to": cs, "summary": c.get("summary")})
            elif cs == "blocked" and ps != "blocked":
                newly_blocked.append({"check_id": cid, "blocked_by": c.get("blocked_by")})
            elif cs != ps:
                changed.append({"check_id": cid, "from": ps, "to": cs})

        warnings_list = []
        if cur.get("registry_version") != prev.get("registry_version"):
            warnings_list.append("Check registry versions differ between runs.")
        if cur.get("status") in ("running", "paused", "cancelled") or prev.get("status") in ("running", "paused", "cancelled"):
            warnings_list.append("At least one compared run is incomplete or cancelled.")

        return {
            "current_run": cur,
            "previous_run": prev,
            "compatibility_warnings": warnings_list,
            "newly_failed": newly_failed,
            "resolved": resolved,
            "persistent_failures": persistent_failures,
            "new_warnings": new_warnings,
            "newly_blocked": newly_blocked,
            "added_checks": added,
            "removed_checks": removed,
            "changed": changed,
            "top_latency_changes": sorted(latency_deltas, key=lambda x: abs(x["delta_ms"]), reverse=True)[:12],
        }

    def detect_regressions(self, run_id: str | None = None, workspace_id: str = "ws_default") -> dict[str, Any]:
        baseline = self.store.get_active_baseline(workspace_id)
        focus = self.store.get_run(run_id, workspace_id) if run_id else self.store.get_latest_run(workspace_id, exclude_startup=True)
        if not baseline or not focus:
            return {
                "baseline_available": bool(baseline),
                "baseline": baseline,
                "current_run": focus,
                "status": "baseline_unavailable" if not baseline else "no_current_run",
                "categories": {
                    "new_issue": [], "existing_issue": [], "resolved_issue": [],
                    "changed_behaviour": [], "check_unavailable": [], "baseline_unavailable": [] if baseline else ["No trusted baseline promoted yet."],
                },
            }
        cmp = self.compare_runs(focus["run_id"], baseline["run_id"], workspace_id)
        cur_res = {r["check_id"]: r for r in self.store.get_run_results(focus["run_id"], workspace_id)}
        unavailable_items = [{"check_id": cid, "status": r["status"]} for cid, r in cur_res.items() if r["status"] in ("unavailable", "skipped", "cancelled")]
        return {
            "baseline_available": True,
            "baseline": baseline,
            "current_run": focus,
            "version_changed": (
                baseline.get("application_version") != focus.get("application_version")
                or baseline.get("git_commit") != focus.get("git_commit")
                or baseline.get("frontend_build_id") != focus.get("frontend_build_id")
            ),
            "status": "regression_detected" if cmp["newly_failed"] else ("warnings_added" if cmp["new_warnings"] else "clean"),
            "categories": {
                "new_issue": cmp["newly_failed"] + cmp["new_warnings"] + cmp["newly_blocked"],
                "existing_issue": cmp["persistent_failures"],
                "resolved_issue": cmp["resolved"],
                "changed_behaviour": cmp["changed"] + cmp["added_checks"],
                "check_unavailable": unavailable_items + cmp["removed_checks"],
                "baseline_unavailable": [],
            },
            "compatibility_warnings": cmp["compatibility_warnings"],
        }

    # ---- Safe repair + automatic recheck ----

    async def confirm_and_recheck_repair(self, *, confirm_token: str, actor: str, workspace_id: str) -> dict[str, Any]:
        rec, check_id = self.repairs.execute_confirmed(
            confirm_token=confirm_token, actor=actor, workspace_id=workspace_id, store=self.store
        )
        self.store.log_activity(
            workspace_id=workspace_id, event_category="repair_executed", actor=actor,
            check_id=check_id, description=f"Executed repair '{rec.repair_id}': {rec.summary}",
        )
        if rec.status != "failed":
            recheck_run = await self.start_run(
                mode="custom", workspace_id=workspace_id, actor=actor,
                check_ids=[check_id], wait=True, allow_parallel_recheck=True,
            )
            recheck_results = self.store.get_run_results(recheck_run["run_id"], workspace_id)
            target_res = next((r for r in recheck_results if r["check_id"] == check_id), None)
            rec.recheck_run_id = recheck_run["run_id"]
            rec.recheck_status = (target_res or {}).get("status", "unknown")
            # A repair is successful ONLY when the relevant recheck passes!
            rec.status = "succeeded" if rec.recheck_status == "passed" else "failed_recheck"
            self.store.log_activity(
                workspace_id=workspace_id, run_id=recheck_run["run_id"],
                event_category="repair_recheck", actor=actor, check_id=check_id,
                description=f"Post-repair recheck for {check_id} returned '{rec.recheck_status}' (repair marked {rec.status}).",
            )
        self.store.save_repair(rec)
        return rec.model_dump()


# Singleton engine used by FastAPI router and server startup hook.
health_center_engine = HealthCenterEngine()
