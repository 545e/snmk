"""Tests for the SNMK V4 MAP / case-evidence API.

The pytest root conftest points SNMK_DB_PATH at a disposable database.
This module additionally isolates the evidence root in tmp_path.
"""
from __future__ import annotations

import hashlib
import io
import time
import uuid
import zipfile
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.database import db
from web import map_v4_api as api


@pytest.fixture()
def evidence_root(tmp_path, monkeypatch):
    root = tmp_path / "evidence"
    root.mkdir()
    monkeypatch.setenv("SWA_EVIDENCE_ROOT", str(root))
    monkeypatch.setenv("SNMK_MAX_UPLOAD_MB", "25")
    monkeypatch.delenv("SNMK_VT_ENABLED", raising=False)
    monkeypatch.delenv("SNMK_VT_API_KEY", raising=False)
    monkeypatch.delenv("SNMK_AI_ENABLED", raising=False)
    return root


@pytest.fixture()
def client(evidence_root, monkeypatch):
    app = FastAPI()
    app.include_router(api.map_router)
    app.include_router(api.case_router)
    monkeypatch.setattr("core.app_security.is_auth_required", lambda: False)
    with TestClient(app, headers={"X-SNMK-Map": "1"}) as c:
        yield c


@pytest.fixture()
def case_id():
    value = "TEST-CASE-001"
    if db.get_forensic_case(value) is None:
        db.save_forensic_case(
            {
                "id": value,
                "case_name": "pytest synthetic case",
                "examiner": "pytest",
                "assessment_id": "TEST",
                "description": "synthetic",
                "source_reference": "pytest",
                "source_sha256": "",
                "status": "open",
                "ingest_status": "manual",
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
            }
        )
    return value


def upload(client, case_id, content: bytes, name="sample.txt", key=None):
    return client.post(
        "/api/map/files",
        files={"file": (name, content, "application/octet-stream")},
        data={"case_id": case_id},
        headers={"Idempotency-Key": key or ("pytest-" + uuid.uuid4().hex)},
    )


def wait_job(client, job_id, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = client.get(f"/api/map/jobs/{job_id}").json()
        if job["status"] in ("completed", "failed", "cancelled"):
            return job
        time.sleep(0.1)
    raise AssertionError("job did not finish")


# ---------------------------------------------------------------------------
# Pure validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [
        ("12.9716, 77.5946", (12.9716, 77.5946)),
        ("0, 0", (0.0, 0.0)),
        ("12.5   -77.25", (12.5, -77.25)),
        ("12.5 ; -77.25", (12.5, -77.25)),
        ("-33.8688, 151.2093", (-33.8688, 151.2093)),
        ("12\u00b058'17.8\"N 77\u00b035'40.6\"E", (12.97161111111111, 77.5946111111111)),
    ],
)
def test_coordinates_accepted(text, expected):
    assert api.parse_coordinates(text) == pytest.approx(expected)


@pytest.mark.parametrize(
    "text", ["91, 0", "0, 181", "abc", "-91, 0", "0, -181", "", "0" * 301, "0" + " " * 298 + "x"]
)
def test_coordinates_rejected(text):
    assert api.parse_coordinates(text) is None


@pytest.mark.parametrize(
    "address,kind",
    [
        ("10.0.0.1", "private"),
        ("8.8.8.8", "public"),
        ("192.0.2.10", "documentation"),
        ("127.0.0.1", "loopback"),
        ("169.254.1.1", "link-local"),
        ("::1", "loopback"),
        ("2001:db8::1", "documentation"),
        ("fe80::1", "link-local"),
    ],
)
def test_ip_classification(address, kind):
    assert api.classify_ip(address)["classification"] == kind


def test_private_ip_never_calls_geoip(monkeypatch):
    def boom(address):
        raise AssertionError("GeoIP must not be called for special-use addresses")

    monkeypatch.setattr(api, "_geoip_lookup", boom)
    assert api.classify_ip("10.1.2.3")["geo"]["state"] == "NOT_APPLICABLE"
    assert api.classify_ip("192.0.2.1")["geo"]["state"] == "NOT_APPLICABLE"


def test_public_ip_geoip_unavailable_without_dataset(monkeypatch):
    monkeypatch.delenv("SNMK_GEOIP_DB_PATH", raising=False)
    geo = api.classify_ip("8.8.8.8")["geo"]
    assert geo["state"] == "UNAVAILABLE"
    assert geo["reason_code"] == "NOT_CONFIGURED"


def test_geoip_available_with_fake_reader(monkeypatch, tmp_path):
    import sys
    import types

    dataset = tmp_path / "geo.mmdb"
    dataset.write_bytes(b"not a real database")

    class Reader:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def get(self, address):
            return {
                "country": {"iso_code": "US", "names": {"en": "United States"}},
                "subdivisions": [{"names": {"en": "California"}}],
                "location": {"timezone": "America/Los_Angeles", "accuracy_radius": 50, "latitude": 37.0, "longitude": -122.0},
            }

    fake = types.SimpleNamespace(open_database=lambda path: Reader())
    monkeypatch.setitem(sys.modules, "maxminddb", fake)
    monkeypatch.setenv("SNMK_GEOIP_DB_PATH", str(dataset))
    geo = api.classify_ip("8.8.8.8")["geo"]
    assert geo["state"] == "AVAILABLE"
    assert geo["country_code"] == "US"
    assert geo["timezone"] == "America/Los_Angeles"
    assert geo["approx_latitude"] == 37.0


def test_geoip_missing_dataset_is_explicit(monkeypatch, tmp_path):
    monkeypatch.setenv("SNMK_GEOIP_DB_PATH", str(tmp_path / "absent.mmdb"))
    geo = api.classify_ip("8.8.8.8")["geo"]
    assert geo["state"] == "UNAVAILABLE"
    assert geo["reason_code"] == "DATASET_MISSING"


def test_ip_special_ranges_are_not_geolocatable():
    for address in ("10.0.0.1", "192.0.2.1", "127.0.0.1", "::1"):
        result = api.classify_ip(address)
        assert result["geolocatable"] is False
        assert result["geo"]["state"] in ("NOT_APPLICABLE", "UNAVAILABLE")


# ---------------------------------------------------------------------------
# Workspace endpoints
# ---------------------------------------------------------------------------


def test_capabilities_never_leak_secrets(client, monkeypatch):
    monkeypatch.setenv("SNMK_VT_API_KEY", "super-secret-value")
    monkeypatch.setenv("SNMK_VT_ENABLED", "true")
    response = client.get("/api/map/capabilities")
    assert response.status_code == 200
    assert "super-secret-value" not in response.text
    assert response.headers["cache-control"].startswith("private")
    body = response.json()
    assert body["max_upload_mb"] >= 1
    assert any(p["name"] == "VirusTotal hash reports" for p in body["providers"])


def test_phone_validate_masks_and_validates(client):
    ok = client.post("/api/map/phone/validate", json={"number": "+91 98765 43210", "region": "IN"})
    assert ok.status_code == 200, ok.text
    assert "9876543210" not in ok.text
    assert ok.json()["data"]["country"] == "India"
    bad = client.post("/api/map/phone/validate", json={"number": "1", "region": "IN"})
    assert bad.status_code == 422


def test_v4_router_does_not_duplicate_existing_paths(client):
    # Email validation is served by the existing compatibility route; the V4
    # router must not register the same method+path twice.
    seen = set()
    for route in client.app.routes:
        for method in getattr(route, "methods", []) or []:
            key = (method, getattr(route, "path", ""))
            assert key not in seen, f"duplicate route {key}"
            seen.add(key)


def test_ip_endpoint_returns_no_pin_for_private(client):
    body = client.post("/api/map/ip/inspect", json={"address": "192.168.10.4"}).json()
    assert body["data"]["classification"] == "private"
    assert body["data"]["geolocatable"] is False


def test_location_geocoder_disabled_without_configuration(client):
    body = client.post("/api/map/locations/resolve", json={"query": "Some address"}).json()
    assert body["data"]["state"] == "DISABLED"
    coordinates = client.post("/api/map/locations/resolve", json={"query": "-12.5, 130.8"}).json()
    assert coordinates["data"]["kind"] == "coordinates"


def test_write_endpoints_require_workspace_header(client):
    response = client.post(
        "/api/map/files",
        files={"file": ("a.txt", b"data", "text/plain")},
        headers={"Idempotency-Key": "no-header-key", "X-SNMK-Map": ""},
    )
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# File intake
# ---------------------------------------------------------------------------


def test_file_intake_hash_and_original_preserved(client, case_id, evidence_root):
    content = b"forensic fixture line one\nline two\n"
    response = upload(client, case_id, content)
    assert response.status_code == 202, response.text
    job_id = response.json()["job_id"]
    job = wait_job(client, job_id)
    assert job["status"] == "completed", job
    result = job["result"]
    assert result["data"]["sha256"] == hashlib.sha256(content).hexdigest()
    assert result["data"]["preserved_original"] is True
    stored = [p for p in (evidence_root / "originals").iterdir() if p.is_file()]
    assert len(stored) == 1
    assert stored[0].read_bytes() == content


def test_file_intake_is_idempotent(client, case_id):
    first = upload(client, case_id, b"same content", key="idempotent-key-123")
    second = upload(client, case_id, b"same content", key="idempotent-key-123")
    assert first.json()["job_id"] == second.json()["job_id"]
    assert second.json()["duplicate"] is True


def test_file_intake_rejects_oversized(client, case_id, monkeypatch):
    monkeypatch.setenv("SNMK_MAX_UPLOAD_MB", "1")
    response = upload(client, case_id, b"x" * (1024 * 1024 + 10), key="oversize-key-123")
    assert response.status_code == 413


def test_zip_path_traversal_is_reported_not_extracted(client, case_id):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../escape.txt", "bad")
        archive.writestr("safe/ok.txt", "good")
    job = wait_job(client, upload(client, case_id, buffer.getvalue(), name="archive.zip").json()["job_id"])
    metadata = job["result"]["data"]["metadata"]
    assert "../escape.txt" in metadata["path_traversal_entries"]


def test_media_metadata_with_ffprobe(client, case_id):
    import wave

    if not api._ffprobe_path():
        pytest.skip("ffprobe is not installed")
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(8000)
        wav.writeframes(b"\x00\x00" * 8000)
    job = wait_job(client, upload(client, case_id, buffer.getvalue(), name="tone.wav").json()["job_id"])
    metadata = job["result"]["data"]["metadata"]
    assert metadata["parser"] == "ffprobe"
    assert float(metadata["duration_seconds"]) == pytest.approx(1.0, abs=0.1)
    assert metadata["streams"][0]["codec_type"] == "audio"


def test_media_metadata_partial_without_ffprobe(client, case_id, monkeypatch):
    monkeypatch.setattr(api, "_ffprobe_path", lambda: "")
    job = wait_job(client, upload(client, case_id, b"RIFF\x00\x00\x00\x00WAVEfmt ", name="tone.wav").json()["job_id"])
    metadata = job["result"]["data"]["metadata"]
    assert metadata["supported"] is False
    assert "ffprobe" in metadata["partial_reason"]


def test_cancel_completed_job_is_a_no_op(client, case_id):
    job_id = upload(client, case_id, b"cancel me", key="cancel-key-12345").json()["job_id"]
    wait_job(client, job_id)
    out = client.post(f"/api/map/jobs/{job_id}/cancel", json={}).json()
    assert out["cancelled"] is False


def test_unknown_job_is_404(client):
    assert client.get("/api/map/jobs/job-does-not-exist").status_code == 404


# ---------------------------------------------------------------------------
# Reputation / AI honesty
# ---------------------------------------------------------------------------


def test_reputation_disabled_without_provider(client):
    body = client.post("/api/map/reputation/hash", json={"sha256": "a" * 64, "consent": False}).json()
    assert body["data"]["state"] == "DISABLED"


def test_reputation_requires_consent_when_enabled(client, monkeypatch):
    monkeypatch.setenv("SNMK_VT_ENABLED", "true")
    monkeypatch.setenv("SNMK_VT_API_KEY", "test-key-not-real")
    response = client.post("/api/map/reputation/hash", json={"sha256": "a" * 64, "consent": False})
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "CONSENT_REQUIRED"


def test_reputation_only_requests_canonical_provider_url(client, monkeypatch):
    monkeypatch.setenv("SNMK_VT_ENABLED", "true")
    monkeypatch.setenv("SNMK_VT_API_KEY", "test-key-not-real")
    requests = []

    class FakeClient:
        def __init__(self, **kwargs):
            assert kwargs["follow_redirects"] is False

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, **kwargs):
            requests.append(str(url))
            return api.httpx.Response(404)

    monkeypatch.setattr(api.httpx, "AsyncClient", FakeClient)
    digest = "ab" * 32
    result = client.post("/api/map/reputation/hash", json={"sha256": digest, "consent": True})
    assert result.status_code == 200
    assert result.json()["data"]["state"] == "EMPTY"
    assert requests == ["https://www.virustotal.com/api/v3/files/" + digest]
    bad = client.post("/api/map/reputation/hash", json={"sha256": "../" + "a" * 61, "consent": True})
    assert bad.status_code == 422
    assert len(requests) == 1


def test_ai_summary_disabled_is_explicit(client, case_id):
    body = client.post(f"/api/cases/{case_id}/ai/summary", json={"evidence_ids": ["ev-x"], "task": "summarize"}).json()
    assert body["state"] == "DISABLED"
    assert body["reason_code"] == "AI_NOT_CONFIGURED"


# ---------------------------------------------------------------------------
# Evidence registry
# ---------------------------------------------------------------------------


def _save(client, case_id, content, name="item.txt"):
    job_id = upload(client, case_id, content, name=name).json()["job_id"]
    wait_job(client, job_id)
    response = client.post(f"/api/cases/{case_id}/evidence", json={"job_id": job_id, "note": "test"})
    assert response.status_code == 200, response.text
    return response.json()["evidence_id"], job_id


def test_evidence_save_is_duplicate_safe(client, case_id):
    evidence_id, _ = _save(client, case_id, b"evidence one")
    listed = client.get(f"/api/cases/{case_id}/evidence").json()["evidence"]
    original = next(item for item in listed if item["id"] == evidence_id)
    # Re-saving the same original returns the same evidence id.
    response = client.post(f"/api/cases/{case_id}/evidence", json={"job_id": original["original_id"], "note": ""})
    assert response.json()["duplicate"] is True
    assert response.json()["evidence_id"] == evidence_id


def test_evidence_verify_custody_and_export(client, case_id):
    evidence_id, _ = _save(client, case_id, b"verify me")
    verified = client.post(f"/api/cases/{case_id}/verify", json={"evidence_id": evidence_id}).json()
    assert verified["state"] == "VERIFIED"

    custody = client.get(f"/api/cases/{case_id}/custody/{evidence_id}").json()
    assert custody["chain_verified"] is True
    assert [event["action"] for event in custody["events"]] == ["acquired", "integrity_check"]

    for fmt in ("json", "csv", "pdf"):
        export = client.post(f"/api/cases/{case_id}/exports", json={"format": fmt, "evidence_ids": [evidence_id]})
        assert export.status_code == 200, export.text
        body = export.json()
        assert len(body["sha256"]) == 64
        download = client.get(body["download_path"])
        assert download.status_code == 200
        assert hashlib.sha256(download.content).hexdigest() == body["sha256"]


def test_evidence_cross_case_is_rejected(client, case_id, monkeypatch):
    evidence_id, _ = _save(client, case_id, b"cross case")
    other = "TEST-CASE-002"
    if db.get_forensic_case(other) is None:
        db.save_forensic_case(
            {
                "id": other,
                "case_name": "second case",
                "examiner": "pytest",
                "assessment_id": "TEST",
                "description": "synthetic",
                "source_reference": "pytest",
                "source_sha256": "",
                "status": "open",
                "ingest_status": "manual",
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
            }
        )
    response = client.post(f"/api/cases/{other}/verify", json={"evidence_id": evidence_id})
    assert response.status_code == 404
    response = client.post(f"/api/cases/{other}/exports", json={"format": "json", "evidence_ids": [evidence_id]})
    assert response.status_code == 403


def test_evidence_unknown_case_is_404(client):
    assert client.get("/api/cases/NOPE/evidence").status_code == 404


def test_csv_export_neutralises_formula_injection(client, case_id):
    _save(client, case_id, b"formula fixture", name="=cmd|calc.csv")
    export = client.post(f"/api/cases/{case_id}/exports", json={"format": "csv"}).json()
    content = client.get(export["download_path"]).text
    assert "'=cmd|calc.csv" in content
    assert ",=cmd" not in content


def test_tamper_is_detected(client, case_id, evidence_root):
    evidence_id, _ = _save(client, case_id, b"tamper me")
    with api._connection() as conn:
        row = conn.execute("SELECT stored_path FROM v4_evidence WHERE id = ?", (evidence_id,)).fetchone()
    Path(row["stored_path"]).write_bytes(b"changed bytes")
    result = client.post(f"/api/cases/{case_id}/verify", json={"evidence_id": evidence_id}).json()
    assert result["state"] == "FAILED"
