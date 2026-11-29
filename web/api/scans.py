"""
SNMK Scan Lifecycle Management API Router
Handles scan initiation, status checks, task cancellations, and historical comparisons.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, UTC
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from core.database import db
from core.models import ScanJob, ScanStatus, VulnerabilityFinding, LogEvent
from core.nmap_scan_engine import cancel_nmap_scan, nmap_scan_engine
from core.persistent_store import persistent_store
from core.queue_manager import queue_manager
from core.scope_policy import validate_tool_target

logger = logging.getLogger("snmk.api.scans")
router = APIRouter(prefix="/scans", tags=["scans"])


class CompareScansRequest(BaseModel):
    base_scan_id: str
    target_scan_id: str


class PortRecord(BaseModel):
    """One evidence-backed port observation. All states are preserved."""
    port: int
    protocol: str = "tcp"
    state: str = "unknown"
    confirmed_open: bool = False
    service: str = "unknown"
    product: str = ""
    version: str = ""
    cpe: list[str] = Field(default_factory=list)
    reason: str = ""
    confidence: str = "unknown"
    scanned_at: str | None = None
    evidence_source: str | None = None


class PortInventoryResponse(BaseModel):
    """Port inventory with explicit, non-silent pagination metadata."""
    scan_id: str
    target: str | None = None
    total: int
    returned: int
    open_count: int
    ports: list[PortRecord]
    duplicate_count: int = 0
    scan_complete: bool = True
    partial: bool = False
    source: str = "unknown"
    errors: list[str] = Field(default_factory=list)
    limit: int | None = None
    offset: int = 0
    generated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class NmapScanRequest(BaseModel):
    ports: str | list[int] = "1-65535"
    protocol: str = "tcp"
    service_detection: bool = True
    timeout: int | None = None
    syn: bool = False


def _normalize_port(raw: object) -> PortRecord | None:
    """Normalise a stored port dict/int without inventing state or services."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return PortRecord(port=raw)
    if not isinstance(raw, dict):
        return None
    raw_port = raw.get("port", raw.get("portid"))
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None
    state = str(raw.get("state") or "unknown").strip().lower()
    cpe = raw.get("cpe") or []
    if isinstance(cpe, str):
        cpe = [cpe]
    return PortRecord(
        port=port,
        protocol=str(raw.get("protocol") or "tcp").lower(),
        state=state,
        confirmed_open=state == "open",
        service=str(raw.get("service") or "unknown"),
        product=str(raw.get("product") or ""),
        version=str(raw.get("version") or ""),
        cpe=[str(c) for c in cpe],
        reason=str(raw.get("reason") or ""),
        confidence=str(raw.get("confidence") or "unknown"),
        scanned_at=raw.get("scanned_at"),
        evidence_source=raw.get("evidence_source"),
    )


def _load_port_records(scan_id: str) -> tuple[list[PortRecord], dict[str, object]]:
    """Load the authoritative port inventory for a scan.

    Priority: stored Nmap evidence -> legacy recon_data fallback.  Duplicate
    observations are removed by (protocol, port) with the strongest state kept.
    """
    rows = persistent_store.get_results(scan_id)
    nmap_rows = [row for row in rows if row.get("result_type") == "nmap_ports"]
    meta: dict[str, object] = {
        "target": None, "scan_complete": True, "partial": False,
        "errors": [], "duplicate_count": 0, "source": "unknown",
    }
    if nmap_rows:
        try:
            payload = json.loads(nmap_rows[-1].get("result_data") or "{}")
        except (TypeError, ValueError):
            payload = {}
        raw_ports = payload.get("ports") or []
        meta.update({
            "target": payload.get("target"),
            "scan_complete": bool(payload.get("complete", False)),
            "partial": bool(payload.get("partial", False)),
            "errors": payload.get("errors") or [],
            "duplicate_count": int(payload.get("duplicate_count") or 0),
            "source": "nmap",
        })
        # A failed/unavailable Nmap run is recorded with an empty port list.
        # That is not evidence of "no open ports" — retain the socket-derived
        # inventory so valid observations are never silently discarded.
        has_execution_evidence = bool(
            payload.get("evidence")
            or payload.get("exit_code") is not None
            or payload.get("complete")
            or payload.get("partial")
            or raw_ports
        )
        if not has_execution_evidence:
            scan = db.get_scan(scan_id)
            recon = getattr(scan, "recon_data", None)
            raw_ports = getattr(recon, "open_ports", None) or []
            if not meta["target"]:
                meta["target"] = getattr(scan, "target_url", None)
            meta["source"] = "socket_fallback"
    else:
        scan = db.get_scan(scan_id)
        recon = getattr(scan, "recon_data", None)
        raw_ports = getattr(recon, "open_ports", None) or []
        meta["target"] = getattr(scan, "target_url", None)
        meta["source"] = "socket_fallback"

    deduped: dict[tuple[str, int], PortRecord] = {}
    seen_duplicates = 0
    for item in raw_ports:
        record = _normalize_port(item)
        if record is None:
            continue
        key = (record.protocol, record.port)
        if key in deduped:
            seen_duplicates += 1
            if record.confirmed_open and not deduped[key].confirmed_open:
                deduped[key] = record
            continue
        deduped[key] = record
    meta["duplicate_count"] = int(meta["duplicate_count"]) + seen_duplicates
    records = sorted(deduped.values(), key=lambda p: (p.protocol, p.port))
    return records, meta


def _port_response(
    scan_id: str,
    records: list[PortRecord],
    meta: dict[str, object],
    *,
    limit: int | None,
    offset: int,
    services_only: bool = False,
) -> PortInventoryResponse:
    if services_only:
        records = [p for p in records if p.service not in ("", "unknown")]
    total = len(records)
    page = records[offset:] if limit is None else records[offset:offset + limit]
    return PortInventoryResponse(
        scan_id=scan_id,
        target=str(meta.get("target")) if meta.get("target") else None,
        total=total,
        returned=len(page),
        open_count=len([p for p in records if p.confirmed_open]),
        ports=page,
        duplicate_count=int(meta.get("duplicate_count") or 0),
        scan_complete=bool(meta.get("scan_complete", True)),
        partial=bool(meta.get("partial", False)),
        source=str(meta.get("source") or "unknown"),
        errors=[str(e) for e in (meta.get("errors") or [])],
        limit=limit,
        offset=offset,
    )


@router.get("", response_model=list[ScanJob])
async def list_scans():
    """List all scans with status, duration, and finding counts, reconciling dead in-memory tasks."""
    scans = db.list_scans()
    active_ids = set(queue_manager.active_tasks.keys())
    for s in scans:
        if s.status == ScanStatus.RUNNING and s.id not in active_ids:
            s.status = ScanStatus.FAILED
            db.update_scan_status(s.id, ScanStatus.FAILED)
    return scans


@router.get("/{scan_id}", response_model=ScanJob)
async def get_scan(scan_id: str):
    """Get scan details, progress, and reconnaissance summary."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/{scan_id}/ports", response_model=PortInventoryResponse)
async def get_scan_ports(
    scan_id: str,
    protocol: str | None = None,  # query: tcp or udp
    state: str | None = None,     # query: actual detected state
    search: str | None = None,    # query: port / service / product / version
    limit: int | None = None,     # query: explicit page size; omit to return all
    offset: int = 0,              # query: page offset
):
    """Return every valid port observed for a scan, with explicit pagination.

    No default truncation is applied and no state is rewritten: closed,
    filtered and open|filtered results remain distinct from confirmed open.
    """
    if not db.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    records, meta = _load_port_records(scan_id)
    if protocol:
        records = [p for p in records if p.protocol == protocol.lower()]
    if state:
        records = [p for p in records if p.state == state.lower()]
    if search:
        needle = search.lower()
        records = [
            p for p in records
            if needle in str(p.port)
            or needle in p.service.lower()
            or needle in p.product.lower()
            or needle in p.version.lower()
        ]
    return _port_response(scan_id, records, meta, limit=limit, offset=offset)


@router.get("/{scan_id}/services", response_model=PortInventoryResponse)
async def get_scan_services(
    scan_id: str,
    limit: int | None = None,
    offset: int = 0,
):
    """Return detected services only. Ports with unknown services stay in /ports."""
    if not db.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    records, meta = _load_port_records(scan_id)
    return _port_response(scan_id, records, meta, limit=limit, offset=offset, services_only=True)


@router.post("/{scan_id}/nmap-scan", response_model=PortInventoryResponse)
async def run_nmap_scan(scan_id: str, request: NmapScanRequest):
    """Execute an authorized Nmap scan and persist every observed port.

    The target and its authorization are derived from the existing scan; a
    caller cannot supply an arbitrary target through this endpoint.
    """
    if not re.fullmatch(r"^[A-Za-z0-9_.-]{1,64}$", scan_id) or ".." in scan_id:
        raise HTTPException(status_code=400, detail="Invalid scan_id format.")
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    target = urlparse(scan.target_url).hostname or scan.target_url
    scope = validate_tool_target(target, tool_id="nmap")
    if not scope.is_allowed:
        raise HTTPException(status_code=403, detail=f"Scope refusal: {scope.reason}")

    result = await nmap_scan_engine.run_scan(
        target,
        ports=request.ports,
        protocol=request.protocol,
        timeout=request.timeout,
        service_detection=request.service_detection,
        syn=request.syn,
        scan_id=scan_id,
    )
    persistent_store.record_result(scan_id, "nmap_ports", {
        "target": target,
        "ports": result.get("ports") or [],
        "hosts": result.get("hosts") or [],
        "scan_info": result.get("scan_info") or {},
        "extraports": result.get("extraports") or [],
        "command": result.get("command", ""),
        "exit_code": result.get("exit_code"),
        "evidence": result.get("evidence") or {},
        "errors": result.get("errors") or [],
        "complete": bool(result.get("complete")),
        "partial": bool(result.get("partial")),
        "timed_out": bool(result.get("timed_out")),
        "cancelled": bool(result.get("cancelled")),
        "duplicate_count": int(result.get("duplicate_count") or 0),
        "duration_seconds": result.get("duration_seconds", 0),
        "raw_summary": result.get("raw_summary", ""),
    })

    # Keep legacy recon_data consumers working, preserving actual states.
    recon = getattr(scan, "recon_data", None)
    if recon is not None:
        recon.open_ports = result.get("ports") or []
        try:
            db.update_scan_recon(scan_id, recon, getattr(scan, "endpoints_count", 0))
        except Exception as exc:  # pragma: no cover - defensive logging
            logger.warning("Could not update recon_data with Nmap ports: %s", exc)

    records, meta = _load_port_records(scan_id)
    return _port_response(scan_id, records, meta, limit=None, offset=0)


@router.get("/{scan_id}/port-report", response_model=dict)
async def get_scan_report(scan_id: str):
    """Reconciled evidence report for a scan (counts across stored stages)."""
    if not db.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    records, meta = _load_port_records(scan_id)
    return {
        "scan_id": scan_id,
        "target": meta.get("target"),
        "discovered_ports": len(records),
        "open_ports": len([p for p in records if p.confirmed_open]),
        "tcp_ports": len([p for p in records if p.protocol == "tcp"]),
        "udp_ports": len([p for p in records if p.protocol == "udp"]),
        "duplicates_removed": meta.get("duplicate_count", 0),
        "scan_complete": meta.get("scan_complete", True),
        "partial": meta.get("partial", False),
        "errors": meta.get("errors", []),
    }


@router.post("/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    """Cancel an active background scan or reconcile an orphaned scan."""
    nmap_cancelled = cancel_nmap_scan(scan_id)
    success = queue_manager.cancel_scan(scan_id)
    if nmap_cancelled and not success:
        db.update_scan_status(scan_id, ScanStatus.CANCELLED)
        return {"status": "cancelled", "scan_id": scan_id, "nmap_cancelled": True}
    if not success:
        scan = db.get_scan(scan_id)
        if scan and scan.status == ScanStatus.RUNNING:
            db.update_scan_status(scan_id, ScanStatus.CANCELLED)
            return {"status": "reconciled", "scan_id": scan_id}
        raise HTTPException(status_code=404, detail="Scan not active or not found")
    db.update_scan_status(scan_id, ScanStatus.CANCELLED)
    return {"status": "cancelled", "scan_id": scan_id}


@router.delete("/{scan_id}")
async def delete_scan(scan_id: str):
    """Delete a scan record and its associated findings and logs."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    queue_manager.cancel_scan(scan_id)
    db.delete_scan(scan_id)
    return {"status": "deleted", "scan_id": scan_id}


@router.get("/{scan_id}/findings", response_model=list[VulnerabilityFinding])
async def get_scan_findings(scan_id: str):
    """Get all findings associated with a specific scan."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return db.get_findings(scan_id)


@router.get("/{scan_id}/logs", response_model=list[LogEvent])
async def get_scan_logs(scan_id: str):
    """Get all execution logs for a specific scan."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return db.get_logs(scan_id)


@router.post("/compare")
async def compare_scans(req: CompareScansRequest):
    """Compares two historical scans, calculating new vs resolved findings and score delta."""
    base_scan = db.get_scan(req.base_scan_id)
    target_scan = db.get_scan(req.target_scan_id)
    if not base_scan or not target_scan:
        raise HTTPException(status_code=404, detail="One or both scans not found")

    base_findings = {f.title: f for f in db.get_findings(req.base_scan_id)}
    target_findings = {f.title: f for f in db.get_findings(req.target_scan_id)}

    new_findings = [f for t, f in target_findings.items() if t not in base_findings]
    resolved_findings = [f for t, f in base_findings.items() if t not in target_findings]
    persistent_findings = [f for t, f in target_findings.items() if t in base_findings]

    return {
        "base_scan_id": req.base_scan_id,
        "target_scan_id": req.target_scan_id,
        "new_findings_count": len(new_findings),
        "resolved_findings_count": len(resolved_findings),
        "persistent_findings_count": len(persistent_findings),
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
    }
