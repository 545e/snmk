"""Compliance API tests (isolated store, synthetic findings)."""
import pytest
from fastapi.testclient import TestClient

from core.compliance_store import ComplianceStore
from core.database import Database
from web import compliance_api
from web.server import app

client = TestClient(app)

FINDINGS = [
    {"id": "f1", "title": "SQL Injection", "severity": "HIGH", "cwe_id": "CWE-89",
     "owasp_category": "A03:2021-Injection", "lifecycle_status": "NEW", "remediation_status": "OPEN"},
    {"id": "f2", "title": "Reflected XSS", "severity": "MEDIUM", "cwe_id": "CWE-79",
     "owasp_category": "A03:2021-Injection", "lifecycle_status": "RESOLVED_VERIFIED", "remediation_status": "RESOLVED"},
]


class _FakeDb:
    def list_findings(self):
        return FINDINGS


@pytest.fixture()
def compliance(tmp_path, monkeypatch):
    store = ComplianceStore(database=Database(str(tmp_path / "compliance.db")))
    monkeypatch.setattr(compliance_api, "compliance_store", store)
    monkeypatch.setattr(compliance_api, "db", _FakeDb())
    return store


def test_overview_reports_frameworks(compliance):
    resp = client.get("/api/v1/compliance/overview")
    assert resp.status_code == 200
    data = resp.json()
    assert "OWASP_WEB_2021" in data["frameworks"]
    assert data["totals"]["findings"] == 2
    assert data["totals"]["open_findings"] == 1
    a03 = next(c for c in data["frameworks"]["OWASP_WEB_2021"]["controls"] if c["control_id"] == "A03")
    assert a03["status"] == "PARTIALLY_ADDRESSED"


def test_custom_control_crud(compliance):
    created = client.post("/api/v1/compliance/controls", json={
        "control_id": "CUST-1", "title": "No SQLi in payments", "match_cwe": "CWE-89"})
    assert created.status_code == 201
    listed = client.get("/api/v1/compliance/controls").json()
    assert listed["total"] == 1
    overview = client.get("/api/v1/compliance/overview").json()
    assert "CUSTOM" in overview["frameworks"]
    deleted = client.delete("/api/v1/compliance/controls/CUST-1")
    assert deleted.status_code == 200
    repeated = client.delete("/api/v1/compliance/controls/CUST-1")
    assert repeated.status_code == 404


def test_assess_persists_mappings(compliance):
    resp = client.post("/api/v1/compliance/assess")
    assert resp.status_code == 200
    assert resp.json()["persisted_mappings"] > 0
    mappings = client.get("/api/v1/compliance/findings/f1").json()["mappings"]
    assert mappings
    assert all(m["finding_id"] == "f1" for m in mappings)


def test_unknown_framework_is_404(compliance):
    assert client.get("/api/v1/compliance/frameworks/NOPE/controls").status_code == 404


def test_export_json_and_csv(compliance):
    json_resp = client.get("/api/v1/compliance/export?fmt=json")
    assert json_resp.status_code == 200
    assert "attachment" in json_resp.headers["content-disposition"]
    csv_resp = client.get("/api/v1/compliance/export?fmt=csv")
    assert csv_resp.status_code == 200
    assert csv_resp.text.splitlines()[0].startswith("framework,control_id,title,status")
    assert client.get("/api/v1/compliance/export?fmt=xml").status_code == 422


def test_evidence_endpoint(compliance):
    compliance.save_evidence("f1", "CUST-1", "scan:wsec_123")
    data = client.get("/api/v1/compliance/evidence?finding_id=f1").json()
    assert data["total"] == 1
    assert data["items"][0]["evidence_ref"] == "scan:wsec_123"
