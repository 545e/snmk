"""
SNMK Snort IDS API
==================
Runs Snort 3 against an authorized PCAP, returns normalized alerts and can
persist them as SNMK findings. Detection mode only.
"""

from __future__ import annotations

import datetime
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.error_sanitizer import safe_error
from core.snort_engine import SnortEngine

router = APIRouter(prefix="/api/snort", tags=["Snort IDS"])

_LATEST: dict[str, Any] | None = None


class SnortAnalyzeRequest(BaseModel):
    pcap_path: str = Field(..., min_length=1, description="Path to an authorized .pcap/.pcapng file")
    config_path: str | None = Field(default=None, description="Snort 3 snort.lua (defaults to SNORT_CONFIG)")
    timeout: int = Field(default=180, ge=10, le=1800)
    persist: bool = Field(default=False, description="Store alerts as findings in the database")


@router.get("/status")
async def snort_status() -> dict[str, Any]:
    """Reports real installation and configuration state."""
    return SnortEngine.detect()


@router.post("/analyze", dependencies=[Depends(require_role(["admin", "operator"]))])
async def snort_analyze(req: SnortAnalyzeRequest) -> dict[str, Any]:
    """Analyzes a PCAP with Snort and returns the parsed alerts."""
    global _LATEST
    try:
        result = await SnortEngine.analyze_pcap(
            req.pcap_path, config_path=req.config_path, timeout=req.timeout
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=safe_error("Invalid Snort request.", exc)) from exc

    result["analyzed_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    _LATEST = result

    if req.persist and result.get("alerts"):
        result["persistence"] = _persist_alerts(result["alerts"], req.pcap_path)
    return result


@router.get("/alerts/latest", dependencies=[Depends(require_role(["admin", "operator"]))])
async def snort_latest() -> dict[str, Any]:
    """Returns the most recent analysis result, or an explicit empty state."""
    if _LATEST is None:
        return {"status": "NO_DATA", "message": "No Snort analysis has run in this process yet.", "alerts": []}
    return _LATEST


def _persist_alerts(alerts: list[dict[str, Any]], pcap_path: str) -> dict[str, Any]:
    """Persists a Snort run as a scan plus findings. Reports failures honestly."""
    try:
        from core.database import db
        from core.models import ScanConfig, ScanJob, ScanProfile, ScanStatus

        job = ScanJob(
            target_url=pcap_path,
            status=ScanStatus.COMPLETED,
            profile=ScanProfile.PASSIVE_RECON,
            findings_count=len(alerts),
            current_phase="Snort PCAP analysis",
            config=ScanConfig(target_url=pcap_path, profile=ScanProfile.PASSIVE_RECON),
        )
        db.save_scan(job)
        findings = SnortEngine.to_findings(alerts, job.id)
        for finding in findings:
            db.add_finding(finding)
        return {"persisted": True, "scan_id": job.id, "findings_saved": len(findings)}
    except Exception as exc:  # noqa: BLE001 - report, never hide scan results
        logging.getLogger(__name__).debug("Could not persist Snort alerts: %s", exc)
        return {"persisted": False, "error": "PERSISTENCE_FAILED"}
