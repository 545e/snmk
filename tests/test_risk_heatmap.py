"""Tests for the documented likelihood x impact risk heatmap."""

from fastapi.testclient import TestClient

from core.risk_heatmap import (
    build_heatmap,
    business_risk,
    classify_impact,
    classify_likelihood,
)
from web.server import app


def _finding(**overrides):
    base = {
        "id": "FIND-1",
        "title": "Example",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "verified": False,
        "poc_verification_state": "",
        "response_evidence": "",
        "request_evidence": "",
        "poc_curl": "",
        "epss_score": None,
    }
    base.update(overrides)
    return base


def test_impact_from_cvss_and_severity():
    assert classify_impact(_finding(cvss_score=9.8)) == "High"
    assert classify_impact(_finding(cvss_score=5.0, severity="LOW")) == "Medium"
    assert classify_impact(_finding(cvss_score=2.0, severity="INFO")) == "Low"
    assert classify_impact(_finding(severity="MEDIUM", cvss_score=0)) == "Medium"
    assert classify_impact({"id": "x", "title": "y"}) is None


def test_likelihood_from_evidence_not_severity():
    assert classify_likelihood(_finding(poc_verification_state="POC VERIFIED")) == "High"
    assert classify_likelihood(_finding(response_evidence="HTTP/1.1 200")) == "Medium"
    assert classify_likelihood(_finding()) == "Low"
    # Severity alone never raises likelihood.
    assert classify_likelihood(_finding(severity="CRITICAL", cvss_score=10.0)) == "Low"


def test_epss_raises_likelihood():
    assert classify_likelihood(_finding(epss_score=0.55)) == "Medium"
    assert classify_likelihood(_finding(epss_score=0.95)) == "High"


def test_documented_matrix():
    assert business_risk("High", "High") == "Critical"
    assert business_risk("High", "Medium") == "High"
    assert business_risk("Medium", "High") == "High"
    assert business_risk("Low", "High") == "Medium"
    assert business_risk("Medium", "Low") == "Low"
    assert business_risk("Low", "Low") == "Low"


def test_heatmap_groups_and_keeps_unclassified_separate():
    findings = [
        _finding(id="F-1", cvss_score=9.8, poc_verification_state="POC VERIFIED"),
        _finding(id="F-2", cvss_score=5.0, severity="MEDIUM"),
        {"id": "F-3", "title": "No data at all"},
    ]
    heat = build_heatmap(findings)
    assert heat["total_findings"] == 3
    assert heat["classified"] == 2
    assert heat["unclassified_count"] == 1
    assert heat["risk_counts"]["Critical"] == 1
    assert sum(len(cell["findings"]) for cell in heat["cells"]) == 2
    assert heat["ranked_cells"][0]["risk"] == "Critical"


def test_heatmap_api(monkeypatch):
    class _FakeDB:
        def list_findings(self, scan_id=None, limit=None):
            return [_finding(id="F-API", cvss_score=9.8, poc_verification_state="POC VERIFIED")]

    import web.risk_api as risk_api

    monkeypatch.setattr(risk_api, "db", _FakeDB())
    client = TestClient(app)

    heat = client.get("/api/reports/risk-heatmap?scan_id=scan_x")
    assert heat.status_code == 200
    assert heat.json()["risk_counts"]["Critical"] == 1

    summary = client.get("/api/reports/risk-summary?scan_id=scan_x")
    assert summary.status_code == 200
    body = summary.json()
    assert body["technical_severity"]["HIGH"] == 1
    assert body["business_risk"]["Critical"] == 1
