"""Tests for evidence collection, redaction, integrity and the Explorer API."""

from fastapi.testclient import TestClient

from core.database import Database
from core.evidence_store import (
    MAX_CONTENT_CHARS,
    build_evidence_from_finding,
    sha256_text,
    verify_integrity,
)
from web.server import app

FINDING = {
    "id": "FIND-EV-1",
    "scan_id": "scan_ev",
    "endpoint": "http://127.0.0.1:8000/api/login",
    "method": "POST",
    "http_status": 401,
    "affected_asset": "127.0.0.1:8000",
    "request_evidence": "POST /api/login\nAuthorization: Bearer abc123supersecret\nX-Custom: ok",
    "response_evidence": "HTTP/1.1 401 Unauthorized\nSet-Cookie: session=deadbeef",
    "poc_curl": "curl -i -H 'Authorization: Bearer abc123supersecret' http://127.0.0.1:8000/api/login",
}


def test_evidence_is_redacted_before_storage():
    records = build_evidence_from_finding(FINDING)
    assert {r.evidence_type for r in records} == {"REQUEST", "RESPONSE", "POC"}
    for record in records:
        assert "abc123supersecret" not in record.content
        assert "deadbeef" not in record.content
        assert record.content_sha256 == sha256_text(record.content)
        assert verify_integrity(record.model_dump()) is True


def test_tampered_content_fails_integrity():
    record = build_evidence_from_finding(FINDING)[0].model_dump()
    record["content"] = record["content"] + " injected"
    assert verify_integrity(record) is False


def test_oversized_evidence_is_truncated_and_labelled():
    finding = dict(FINDING, response_evidence="A" * (MAX_CONTENT_CHARS + 50))
    record = next(r for r in build_evidence_from_finding(finding) if r.evidence_type == "RESPONSE")
    assert len(record.content) == MAX_CONTENT_CHARS
    assert record.collection_status == "REDACTED"


def test_finding_without_evidence_gets_an_honest_empty_record():
    records = build_evidence_from_finding({"id": "FIND-EMPTY"})
    assert len(records) == 1
    assert records[0].collection_status == "EMPTY"
    assert records[0].content == ""


def test_database_roundtrip_and_filters(tmp_path):
    db = Database(str(tmp_path / "evidence.db"))
    records = build_evidence_from_finding(FINDING)
    for record in records:
        db.save_evidence(record.model_dump())

    all_rows = db.list_evidence(finding_id="FIND-EV-1")
    assert len(all_rows) == 3

    responses = db.list_evidence(finding_id="FIND-EV-1", evidence_type="RESPONSE")
    assert len(responses) == 1
    assert verify_integrity(responses[0]) is True

    by_status = db.list_evidence(finding_id="FIND-EV-1", http_status_code=401)
    assert len(by_status) == 3

    one = db.get_evidence(records[0].id)
    assert one is not None
    assert one["content_sha256"] == records[0].content_sha256


class _FakeDb:
    def __init__(self):
        self.saved = {}

    def get_finding(self, finding_id):
        return dict(FINDING) if finding_id == "FIND-EV-1" else None

    def save_evidence(self, record):
        self.saved[record["id"]] = record
        return True

    def list_evidence(self, **kwargs):
        return list(self.saved.values())

    def get_evidence(self, evidence_id):
        return self.saved.get(evidence_id)


def test_explorer_api(monkeypatch):
    import web.evidence_api as evidence_api

    fake = _FakeDb()
    monkeypatch.setattr(evidence_api, "db", fake)
    client = TestClient(app)

    collected = client.get("/api/findings/FIND-EV-1/evidence")
    assert collected.status_code == 200
    body = collected.json()
    assert body["total"] == 3
    assert all(item["persisted"] for item in body["evidence"])
    assert all(item["integrity_verified"] for item in body["evidence"])

    evidence_id = body["evidence"][0]["id"]
    single = client.get(f"/api/evidence/{evidence_id}")
    assert single.status_code == 200
    assert single.json()["integrity_verified"] is True

    listing = client.get("/api/evidence")
    assert listing.status_code == 200
    assert listing.json()["total"] == 3

    assert client.get("/api/findings/FIND-MISSING/evidence").status_code == 404
    assert client.get("/api/evidence/ev_missing").status_code == 404
