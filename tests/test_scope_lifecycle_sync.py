"""Regression tests for scope status evaluation and assessment lifecycle sync."""

from __future__ import annotations

import uuid
from fastapi.testclient import TestClient

from core.database import db
from core.models import ReconResult, ScanConfig, ScanJob, ScanStatus, Severity, VulnerabilityFinding
from core.scope_policy import ScopePolicy
from web.server import app


def _seed_scan(
    *,
    status: ScanStatus = ScanStatus.COMPLETED,
    target_url: str = "https://example.com/",
    profile: str = "standard",
    current_phase: str = "Completed",
    recon_data: dict | None = None,
    with_finding: bool = False,
    verified: bool = False,
    with_evidence: bool = False,
    with_report: bool = False,
    with_retest: bool = False,
) -> str:
    scan_id = f"scan_test_{uuid.uuid4().hex[:8]}"
    job = ScanJob(
        id=scan_id,
        target_url=target_url,
        config=ScanConfig(target_url=target_url, profile=profile),
        status=status,
        profile=profile,
        progress_percent=100 if status == ScanStatus.COMPLETED else 45,
        current_phase=current_phase,
        recon_data=ReconResult(target=target_url, **(recon_data or {})),
    )
    db.save_scan(job)
    db.update_scan_status(scan_id, status)
    db.update_scan_progress(
        scan_id,
        100 if status == ScanStatus.COMPLETED else 45,
        current_phase,
    )
    if with_finding:
        fid = f"find_{uuid.uuid4().hex[:8]}"
        finding = VulnerabilityFinding(
            id=fid,
            scan_id=scan_id,
            title="Test Finding",
            description="Synthetic test finding",
            severity=Severity.LOW,
            cvss_score=3.1,
            endpoint=f"{target_url.rstrip('/')}/test",
            evidence="Synthetic evidence" if verified else "",
            remediation="None",
            verified=verified,
        )
        db.save_finding(finding)
        if with_evidence:
            db.save_evidence({
                "id": f"ev_{uuid.uuid4().hex[:8]}",
                "scan_id": scan_id,
                "finding_id": fid,
                "endpoint": "/test",
                "http_status_code": 200,
                "evidence_type": "http_response",
                "payload": "synthetic",
                "content_sha256": "0" * 64,
                "collected_at": "2026-12-26T00:00:00+00:00",
            })
    if with_report:
        db.save_vuln_assessment_report({
            "report_id": f"rep_{uuid.uuid4().hex[:8]}",
            "scan_id": scan_id,
            "title": "Synthetic Assessment Report",
            "format_type": "json",
            "target_scope": target_url,
            "file_path": "reports/synthetic.json",
        })
    if with_retest:
        db.save_remediation_ticket({
            "id": f"rem_{uuid.uuid4().hex[:8]}",
            "finding_id": fid if with_finding else f"find_{uuid.uuid4().hex[:8]}",
            "scan_id": scan_id,
            "target": target_url,
            "title": "Retested item",
            "severity": "LOW",
            "lifecycle_status": "VERIFIED",
            "retest_status": "VERIFIED",
        })
    return scan_id


def test_evaluate_scope_policy_unit_cases(tmp_path):
    targets_file = tmp_path / "targets.json"
    targets_file.write_text('[{"domain": "example.com", "enabled": true}]', encoding="utf-8")
    pol = ScopePolicy(targets_config_path=str(targets_file), allow_lab_mode=False)

    empty = pol.evaluate_scope_status("")
    assert empty["target_selected"] is False
    assert empty["authorization_confirmed"] is False

    allowed = pol.evaluate_scope_status("HTTPS://Example.COM:8443/login/")
    assert allowed["target_selected"] is True
    assert allowed["scope_matched"] is True
    assert allowed["authorization_confirmed"] is True
    assert allowed["excluded"] is False

    sub = pol.evaluate_scope_status("api.example.com")
    assert sub["scope_matched"] is True
    assert sub["authorization_confirmed"] is True

    out = pol.evaluate_scope_status("unlisted-domain.invalid")
    assert out["target_selected"] is True
    assert out["scope_matched"] is False
    assert out["authorization_confirmed"] is False
    assert out["error_code"] == "OUT_OF_SCOPE"

    imds = pol.evaluate_scope_status("http://169.254.169.254/latest/meta-data/")
    assert imds["excluded"] is True
    assert imds["authorization_confirmed"] is False

    bad_scheme = pol.evaluate_scope_status("ftp://example.com")
    assert bad_scheme["excluded"] is True
    assert bad_scheme["error_code"] == "INVALID_SCHEME"

    lab_disabled = pol.evaluate_scope_status("http://127.0.0.1:8000/")
    assert lab_disabled["is_lab_target"] is True
    assert lab_disabled["authorization_confirmed"] is False


def test_api_scope_evaluate_endpoint():
    client = TestClient(app)
    r_empty = client.get("/api/scope/evaluate", params={"target": ""})
    assert r_empty.status_code == 200
    assert r_empty.json()["target_selected"] is False

    r_out = client.get("/api/scope/evaluate", params={"target": "https://unlisted-test.invalid/"})
    assert r_out.status_code == 200
    body = r_out.json()
    assert body["scope_matched"] is False
    assert body["authorization_confirmed"] is False
    assert body["assessment_permitted"] is False


def test_lifecycle_missing_scan_returns_404():
    client = TestClient(app)
    r = client.get("/api/scans/nonexistent_scan_id_999/lifecycle")
    assert r.status_code == 404


def test_lifecycle_never_infers_validation_reporting_retest_without_records():
    client = TestClient(app)
    scan_id = _seed_scan(
        status=ScanStatus.COMPLETED,
        target_url="https://unlisted-historical.invalid/",
        recon_data={"subdomains": [{"domain": "a.unlisted-historical.invalid", "source": "synthetic"}]},
        with_finding=True,
        verified=False,
        with_evidence=False,
        with_report=False,
        with_retest=False,
    )
    r = client.get(f"/api/scans/{scan_id}/lifecycle")
    assert r.status_code == 200
    data = r.json()
    phases = {p["name"]: p for p in data["phases"]}

    # Historical phases completed even though current authorization is unconfirmed
    assert phases["Authorization"]["state"] == "current"
    assert phases["Reconnaissance"]["state"] == "completed"
    assert phases["Discovery"]["state"] == "completed"
    assert phases["Detection"]["state"] == "completed"
    # Validation, Reporting, Retest must NOT be marked completed without records
    assert phases["Validation"]["state"] != "completed"
    assert phases["Reporting"]["state"] == "pending"
    assert phases["Retest"]["state"] == "pending"
    assert data["report_summary"]["status"] == "not_generated"


def test_lifecycle_reflects_recorded_evidence_report_and_retest():
    client = TestClient(app)
    scan_id = _seed_scan(
        status=ScanStatus.COMPLETED,
        target_url="https://example.com/",
        recon_data={"subdomains": [{"domain": "www.example.com", "source": "synthetic"}], "urls": ["https://example.com/"]},
        with_finding=True,
        verified=True,
        with_evidence=True,
        with_report=True,
        with_retest=True,
    )
    r = client.get(f"/api/scans/{scan_id}/lifecycle")
    assert r.status_code == 200
    data = r.json()
    phases = {p["name"]: p for p in data["phases"]}
    assert phases["Validation"]["state"] == "completed"
    assert phases["Reporting"]["state"] == "completed"
    assert phases["Retest"]["state"] == "completed"
    assert data["evidence_summary"]["status"] == "evidence_available"
    assert data["report_summary"]["status"] == "available"


def test_lifecycle_running_failed_cancelled_states():
    client = TestClient(app)
    s_run = _seed_scan(status=ScanStatus.RUNNING, current_phase="Discovery & Crawling")
    r_run = client.get(f"/api/scans/{s_run}/lifecycle").json()
    p_run = {p["name"]: p for p in r_run["phases"]}
    assert p_run["Discovery"]["state"] == "current"

    s_fail = _seed_scan(status=ScanStatus.FAILED, current_phase="Failed")
    r_fail = client.get(f"/api/scans/{s_fail}/lifecycle").json()
    p_fail = {p["name"]: p for p in r_fail["phases"]}
    assert p_fail["Detection"]["state"] == "failed"

    s_can = _seed_scan(status=ScanStatus.CANCELLED, current_phase="Cancelled")
    r_can = client.get(f"/api/scans/{s_can}/lifecycle").json()
    p_can = {p["name"]: p for p in r_can["phases"]}
    assert p_can["Detection"]["state"] == "cancelled"


def test_scope_evaluate_explicit_exclusion_and_lab_mode_separation(monkeypatch, tmp_path):
    from core import scope_policy as sp_mod

    targets_file = tmp_path / "targets.json"
    targets_file.write_text('[{"domain": "example.com", "enabled": true}]', encoding="utf-8")
    policy = ScopePolicy(targets_config_path=str(targets_file), allow_lab_mode=True)
    monkeypatch.setattr(sp_mod, "scope_policy", policy)
    client = TestClient(app)

    # Cloud metadata / loopback / private IP must be explicitly excluded
    r_meta = client.get("/api/scope/evaluate?target=http://169.254.169.254/latest/meta-data/")
    assert r_meta.status_code == 200
    d_meta = r_meta.json()
    assert d_meta["authorization_confirmed"] is False
    assert d_meta["scope_matched"] is False
    assert d_meta["excluded"] is True

    # Lab mode must NOT grant authorization for an unlisted external target
    r_unlisted = client.get("/api/scope/evaluate?target=https://unlisted-external.invalid/")
    assert r_unlisted.status_code == 200
    d_unlisted = r_unlisted.json()
    assert d_unlisted["authorization_confirmed"] is False
    assert d_unlisted["scope_matched"] is False


def test_scope_evaluate_pending_and_rejected_approval_states(monkeypatch, tmp_path):
    from core import scope_policy as sp_mod

    targets_file = tmp_path / "targets.json"
    targets_file.write_text('[{"domain": "example.com", "enabled": true}]', encoding="utf-8")
    policy = ScopePolicy(targets_config_path=str(targets_file), allow_lab_mode=False)
    monkeypatch.setattr(sp_mod, "scope_policy", policy)

    # Pending approval in DB for example.com
    monkeypatch.setattr(
        db,
        "get_approval_requests",
        lambda status=None, limit=50: [
            {"id": "apr_1", "target": "https://example.com/", "status": "pending", "created_at": "2026-12-26T00:00:00Z"}
        ],
    )
    client = TestClient(app)
    r_pend = client.get("/api/scope/evaluate?target=https://example.com/")
    assert r_pend.status_code == 200
    d_pend = r_pend.json()
    assert d_pend["scope_matched"] is True
    assert d_pend["approval_status"] == "pending"

    # Rejected / expired approval must not mark approval_status as approved
    monkeypatch.setattr(
        db,
        "get_approval_requests",
        lambda status=None, limit=50: [
            {"id": "apr_2", "target": "https://example.com/", "status": "rejected", "created_at": "2026-12-26T00:00:00Z"}
        ],
    )
    r_rej = client.get("/api/scope/evaluate?target=https://example.com/")
    assert r_rej.status_code == 200
    d_rej = r_rej.json()
    assert d_rej["scope_matched"] is True
    assert d_rej["approval_status"] == "rejected"


def test_scope_and_lifecycle_require_auth_when_enabled(monkeypatch):
    from fastapi import HTTPException
    from types import SimpleNamespace
    from core import app_security

    def _raise_401(_req):
        raise HTTPException(status_code=401, detail="Authentication required")

    monkeypatch.setattr(app_security, "authenticate_request", _raise_401)
    client = TestClient(app)
    assert client.get("/api/scope/evaluate?target=https://example.com/").status_code == 401
    assert client.get("/api/scans/scan_nonexistent/lifecycle").status_code == 401

    monkeypatch.setattr(app_security, "authenticate_request", lambda _req: SimpleNamespace(role="viewer"))
    assert client.get("/api/scope/evaluate?target=https://example.com/").status_code == 403
    assert client.get("/api/scans/scan_nonexistent/lifecycle").status_code == 403


def test_lifecycle_cross_project_isolation_and_empty_target():
    client = TestClient(app)
    r_empty = client.get("/api/scope/evaluate?target=")
    assert r_empty.status_code == 200
    assert r_empty.json()["target_selected"] is False
    assert r_empty.json()["authorization_confirmed"] is False

    # Two scans in different projects must not leak evidence/reports across scan_id
    s1 = _seed_scan(
        status=ScanStatus.COMPLETED,
        target_url="https://example.com/",
        with_finding=True,
        verified=True,
        with_evidence=True,
        with_report=True,
    )
    s2 = _seed_scan(
        status=ScanStatus.COMPLETED,
        target_url="https://other.example.com/",
        with_finding=False,
        verified=False,
        with_evidence=False,
        with_report=False,
    )
    d1 = client.get(f"/api/scans/{s1}/lifecycle").json()
    d2 = client.get(f"/api/scans/{s2}/lifecycle").json()
    assert d1["evidence_summary"]["count"] >= 1
    assert d1["report_summary"]["status"] == "available"
    assert d2["evidence_summary"]["count"] == 0
    assert d2["report_summary"]["status"] == "not_generated"
