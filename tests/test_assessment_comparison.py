"""Tests for assessment comparison (stable fingerprints, coverage honesty)."""

from fastapi.testclient import TestClient

from core.assessment_comparison import compare_assessments, finding_fingerprint
from web.server import app


def _finding(**overrides):
    base = {
        "id": "F-1",
        "title": "Reflected XSS",
        "severity": "HIGH",
        "endpoint": "http://127.0.0.1:8000/search",
        "cwe_id": "CWE-79",
        "verified": False,
        "remediation_status": "OPEN",
        "lifecycle_status": "NEW",
    }
    base.update(overrides)
    return base


BASE = {"id": "scan_A", "target_url": "http://127.0.0.1:8000", "status": "COMPLETED", "profile": "standard"}
COMPARE = {"id": "scan_B", "target_url": "http://127.0.0.1:8000", "status": "COMPLETED", "profile": "standard"}


def test_fingerprint_is_stable_and_ignores_title_case():
    assert finding_fingerprint(_finding()) == finding_fingerprint(_finding(title="reflected   XSS"))
    assert finding_fingerprint(_finding()) != finding_fingerprint(_finding(endpoint="http://127.0.0.1:8000/other"))


def test_fingerprint_separates_parameter_method_and_asset():
    base = _finding()
    # Same finding -> same identity.
    assert finding_fingerprint(base) == finding_fingerprint(_finding())
    # Same title/CWE/endpoint but a different parameter is a different issue.
    assert finding_fingerprint(_finding(parameter="q")) != finding_fingerprint(_finding(parameter="id"))
    assert finding_fingerprint(base) != finding_fingerprint(_finding(parameter="q"))
    # Different HTTP method -> distinct.
    assert finding_fingerprint(base) != finding_fingerprint(_finding(method="POST"))
    # Different affected asset -> distinct.
    assert finding_fingerprint(base) != finding_fingerprint(_finding(affected_asset="api.other.test"))


def test_comparison_classifies_changes():
    base_findings = [
        _finding(id="F-1"),
        _finding(id="F-2", title="SQL Injection", endpoint="/login", cwe_id="CWE-89", severity="HIGH"),
    ]
    compare_findings = [
        _finding(id="F-1b", verified=True, remediation_status="FIXED_PENDING_RETEST"),
        _finding(id="F-2b", title="SQL Injection", endpoint="/login", cwe_id="CWE-89", severity="LOW"),
        _finding(id="F-3", title="CSRF", endpoint="/transfer", cwe_id="CWE-352", severity="MEDIUM"),
    ]
    result = compare_assessments(BASE, COMPARE, base_findings, compare_findings)

    assert result["compatible"] is True
    assert result["coverage"]["compare_scan_complete"] is True
    summary = result["summary"]
    assert summary["new"] == 1
    assert summary["recurring"] == 2
    assert summary["resolved"] == 0
    assert summary["severity_changed"] == 1
    assert summary["verification_changed"] == 1
    assert summary["remediation_changed"] == 1
    assert result["new_findings"][0]["title"] == "CSRF"


def test_resolved_requires_a_complete_newer_scan():
    base_findings = [_finding(id="F-1")]
    incomplete = dict(COMPARE, status="RUNNING")
    result = compare_assessments(BASE, incomplete, base_findings, [])

    assert result["coverage"]["compare_scan_complete"] is False
    assert result["summary"]["resolved"] == 0
    assert result["summary"]["unconfirmed"] == 1
    assert any("UNCONFIRMED" in note for note in result["compatibility_notes"])


def test_incompatible_targets_are_flagged():
    result = compare_assessments(
        BASE, dict(COMPARE, target_url="http://other-host:8000"), [], []
    )
    assert result["compatible"] is False
    assert result["compatibility_notes"]


def test_http_status_changes_are_reported():
    base_txns = [{"endpoint_path": "/admin", "http_status_code": 200}]
    compare_txns = [{"endpoint_path": "/admin", "http_status_code": 403}]
    result = compare_assessments(BASE, COMPARE, [], [], base_txns, compare_txns)
    assert result["http_status_changes"] == [{"endpoint": "/admin", "from": 200, "to": 403}]


class _FakeDB:
    def __init__(self):
        self.scans = {
            "scan_A": {"id": "scan_A", "target_url": "http://x", "status": "COMPLETED"},
            "scan_B": {"id": "scan_B", "target_url": "http://x", "status": "COMPLETED"},
        }

    def get_scan(self, scan_id):
        return self.scans.get(scan_id)

    def list_findings(self, scan_id):
        return [_finding(id=f"F-{scan_id}")] if scan_id == "scan_A" else []

    def list_http_transactions(self, scan_id=None, limit=100):
        return []


class _FakeStore:
    def __init__(self):
        self.saved = {}

    def record_result(self, scan_id, result_type, data):
        self.saved.setdefault(scan_id, {})[result_type] = data

    def get_results(self, scan_id):
        import json

        return [
            {"result_type": k, "result_data": json.dumps(v)}
            for k, v in self.saved.get(scan_id, {}).items()
        ]


def test_comparison_api_roundtrip(monkeypatch):
    import web.comparison_api as comparison_api

    monkeypatch.setattr(comparison_api, "db", _FakeDB())
    monkeypatch.setattr(comparison_api, "persistent_store", _FakeStore())
    client = TestClient(app)

    response = client.post(
        "/api/assessments/compare",
        json={"base_scan_id": "scan_A", "compare_scan_id": "scan_B"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["persisted"] is True
    assert body["summary"]["resolved"] == 1

    listed = client.get("/api/assessments/scan_B/comparisons")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1

    missing = client.post(
        "/api/assessments/compare",
        json={"base_scan_id": "scan_A", "compare_scan_id": "scan_missing"},
    )
    assert missing.status_code == 404
