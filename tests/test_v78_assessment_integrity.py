"""SNMK V7.8 — Assessment Integrity, Scope, Deduplication, Accuracy & Benchmark Suite."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from agents.amass_engine import AmassSubdomainEngine
from core.assessment_integrity import (
    audit_database_integrity,
    build_integrity_review,
    classify_scope,
    compute_reconciled_posture,
    cvss_v3_severity,
    deduplicate_findings,
    normalize_cvss_consistency,
    record_analyst_review,
)
from core.database import Database


def test_amass_never_falls_back_to_example_com_for_localhost():
    engine = AmassSubdomainEngine(scan_id="scan_test_local", base_domain="localhost")
    assert engine._normalize_domain("localhost") == ""
    assert engine._normalize_domain("http://localhost/DVWA/vulnerabilities/xss_s/") == ""
    assert engine._normalize_domain("http://127.0.0.1:8000/") == ""
    subs, takeovers = asyncio.run(engine.run())
    assert subs == []
    assert takeovers == []


def test_dvwa_scope_classification_isolates_linkedin_and_example_com():
    target = "http://localhost/DVWA/vulnerabilities/xss_s/"
    assert classify_scope(target, "http://localhost/DVWA/login.php")["scope_status"] == "IN_SCOPE"
    assert classify_scope(target, "http://localhost/DVWA/vulnerabilities/xss_s/")["scope_status"] == "IN_SCOPE"
    assert classify_scope(target, "http://localhost/linkedin/")["scope_status"] == "OUT_OF_SCOPE"
    assert classify_scope(target, "http://localhost/linkedin/login.php")["scope_status"] == "OUT_OF_SCOPE"
    assert classify_scope(target, "http://localhost/server-status")["scope_status"] == "OUT_OF_SCOPE"
    assert classify_scope(target, "http://example.com")["scope_status"] == "OUT_OF_SCOPE"
    assert classify_scope(target, "http://localhost/")["scope_status"] == "RELATED_INFRASTRUCTURE"
    assert classify_scope(target, "")["scope_status"] == "UNKNOWN_SCOPE"


def test_conservative_deduplication_and_reconciled_scoring():
    findings = [
        SimpleNamespace(id="f1", title="Exposed Asset Confirmed: Apache Server Status (/server-status)", severity="MEDIUM", cvss_score=5.3, endpoint="http://localhost/server-status", verified=False, response_evidence="HTTP 200"),
        SimpleNamespace(id="f2", title="Apache Server-Status Exposure", severity="MEDIUM", cvss_score=5.0, endpoint="http://localhost/server-status", verified=False, response_evidence=""),
        SimpleNamespace(id="f3", title="Missing Anti-CSRF Protection on POST Form", severity="MEDIUM", cvss_score=5.0, endpoint="http://localhost/linkedin/", verified=False, response_evidence=""),
        SimpleNamespace(id="f4", title="Missing Content Security Policy (CSP)", severity="LOW", cvss_score=4.3, endpoint="http://localhost/DVWA/", verified=False, response_evidence="Missing CSP"),
    ]
    dedup = deduplicate_findings(findings)
    assert dedup["raw_count"] == 4
    assert dedup["unique_count"] == 3
    assert dedup["duplicate_map"]["f2"] == "f1"

    scan = SimpleNamespace(
        id="scan_bench_1",
        target_url="http://localhost/DVWA/vulnerabilities/xss_s/",
        config_json="{}",
        recon_json='{"subdomains":[{"subdomain":"example.com"}]}',
    )
    review = build_integrity_review(scan, findings, http_txns=[], evidence_files=[])
    assert review["out_of_scope_subdomains_count"] == 1
    posture = review["posture_reconciliation"]
    # Only f4 (LOW, -3) is IN_SCOPE & unique; f1/f2/f3 are OUT_OF_SCOPE or DUPLICATE
    assert posture["eligible_unique_findings"] == 1
    assert posture["final_score"] == 97
    assert posture["duplicate_exclusions"] == 1
    assert posture["out_of_scope_exclusions"] == 2


def test_cvss_consistency_flags_mismatched_severity():
    f_mismatch = SimpleNamespace(id="m1", severity="LOW", cvss_score=5.0)
    res = normalize_cvss_consistency(f_mismatch)
    assert res["cvss_severity"] == "MEDIUM"
    assert res["contextual_risk_rating"] == "LOW"
    assert res["severity_consistent"] is False
    assert cvss_v3_severity(None) == "UNAVAILABLE"


def test_controlled_benchmark_accuracy_metrics():
    """Evaluate scope + duplicate classifier against labeled ground-truth fixtures."""
    target = "http://localhost/DVWA/vulnerabilities/xss_s/"
    labeled_urls = [
        ("http://localhost/DVWA/index.php", "IN_SCOPE"),
        ("http://localhost/DVWA/vulnerabilities/sqli/", "IN_SCOPE"),
        ("http://localhost/linkedin/", "OUT_OF_SCOPE"),
        ("http://localhost/linkedin/login.php", "OUT_OF_SCOPE"),
        ("http://localhost/phpmyadmin", "OUT_OF_SCOPE"),
        ("http://example.com", "OUT_OF_SCOPE"),
        ("http://www.example.com", "OUT_OF_SCOPE"),
        ("http://localhost/server-status", "OUT_OF_SCOPE"),
    ]
    tp = tn = fp = fn = 0
    for url, expected in labeled_urls:
        pred = classify_scope(target, url)["scope_status"]
        if expected == "IN_SCOPE" and pred == "IN_SCOPE":
            tp += 1
        elif expected != "IN_SCOPE" and pred != "IN_SCOPE":
            tn += 1
        elif expected != "IN_SCOPE" and pred == "IN_SCOPE":
            fp += 1
        else:
            fn += 1

    precision = tp / (tp + fp)
    recall = tp / (tp + fn)
    f1 = 2 * precision * recall / (precision + recall)
    assert precision == 1.0
    assert recall == 1.0
    assert f1 == 1.0


def test_analyst_review_and_db_integrity_isolated(tmp_path: Path):
    iso_db = Database(str(tmp_path / "iso_v78.db"))
    with iso_db.get_connection() as conn:
        integrity = audit_database_integrity(conn)
        assert integrity["healthy"] is True
        rec = record_analyst_review(
            conn=conn,
            scan_id="scan_test_1",
            finding_id="f_test_1",
            reviewer="qa_analyst",
            original_status="NEEDS_REVIEW",
            updated_status="FALSE_POSITIVE",
            justification="Confirmed out-of-scope / false positive in controlled review.",
            evidence_reference="ev_001",
        )
        assert rec["updated_status"] == "FALSE_POSITIVE"


def test_v78_api_and_health_center_integration():
    from web.server import app
    from core.health_center_v74.registry import build_default_registry

    reg = build_default_registry()
    assert reg.get_check("integrity.db_relations") is not None
    assert reg.get_check("integrity.scope_dedup") is not None

    client = TestClient(app)
    r_db = client.get("/api/v1/integrity/database")
    assert r_db.status_code == 200
    assert r_db.json()["sqlite_integrity"] == "ok"

    # Seed a disposable assessment in the test DB and verify full integrity + PDF endpoints
    from core.database import db
    from core.models import ScanConfig, ScanJob, VulnerabilityFinding, Severity

    job = ScanJob(
        id="scan_v78_api_test",
        target_url="http://localhost/DVWA/vulnerabilities/xss_s/",
        profile="standard",
        config=ScanConfig(target_url="http://localhost/DVWA/vulnerabilities/xss_s/"),
    )
    db.save_scan(job)
    db.save_finding(VulnerabilityFinding(
        id="f_v78_1",
        scan_id="scan_v78_api_test",
        title="Apache Server-Status Exposure",
        severity=Severity.MEDIUM,
        cvss_score=5.0,
        endpoint="http://localhost/server-status",
        description="Exposed /server-status",
    ))
    db.save_finding(VulnerabilityFinding(
        id="f_v78_2",
        scan_id="scan_v78_api_test",
        title="Exposed Asset Confirmed: Apache Server Status (/server-status)",
        severity=Severity.MEDIUM,
        cvss_score=5.3,
        endpoint="http://localhost/server-status",
        description="Exposed /server-status",
    ))

    r_int = client.get("/api/v1/assessments/scan_v78_api_test/integrity")
    assert r_int.status_code == 200
    data = r_int.json()
    assert data["raw_findings_count"] == 2
    assert data["unique_findings_count"] == 1

    r_pdf = client.get("/api/v1/assessments/scan_v78_api_test/integrity-review.pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF")
