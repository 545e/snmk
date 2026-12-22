"""Tests for forensic case management and Autopsy-compatible result import."""

import json

import piexif
import pyvips
from fastapi.testclient import TestClient

from core.database import db
from core.forensic_cases import build_case_report, create_case, detect_autopsy, import_recovered_files
from web.server import app

client = TestClient(app)


def make_jpeg(with_gps: bool = True) -> bytes:
    image = pyvips.Image.black(48, 32, bands=3)
    groups = {"0th": {271: b"SNMKCam", 272: b"Model X", 305: b"SNMK Test Software",
                      315: b"Test Artist", 33432: b"(c) SNMK"}}
    if with_gps:
        groups["GPS"] = {1: b"N", 2: ((12, 1), (30, 1), (30, 1)),
                         3: b"E", 4: ((77, 1), (35, 1), (0, 1)),
                         5: 0, 6: (920, 1), 29: b"2026:12:08"}
    from io import BytesIO
    buffer = BytesIO()
    piexif.insert(piexif.dump(groups), image.jpegsave_buffer(), buffer)
    return buffer.getvalue()


def test_detect_autopsy_reports_not_installed_for_bad_path(tmp_path):
    result = detect_autopsy(str(tmp_path / "missing.exe"))
    assert result["installed"] is False
    assert result["error"] == "AUTOPSY_NOT_INSTALLED"
    assert "AUTOPSY_EXECUTABLE_PATH" in result["message"]


def test_detect_autopsy_accepts_configured_executable(tmp_path):
    executable = tmp_path / "autopsy64.exe"
    executable.write_bytes(b"stub")
    result = detect_autopsy(str(executable))
    assert result["installed"] is True
    assert result["source"] == "configured"


def test_import_hashes_validates_and_analyzes(tmp_path):
    case = create_case("Evidence import test", examiner="Examiner A")
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    (uploads / "photo.jpg").write_bytes(make_jpeg())
    (uploads / "notes.txt").write_bytes(b"hello")

    result = import_recovered_files(case["id"], uploads, [
        {"filename": "photo.jpg", "original_path": "/DCIM/photo.jpg", "recovery_type": "Carved File"},
        {"filename": "notes.txt", "original_path": "/home/notes.txt", "recovery_type": "Deleted File Recovered"},
    ])
    assert result["imported"] == 2
    files = {entry["filename"]: entry for entry in result["files"]}
    assert files["photo.jpg"]["exif_status"] == "AVAILABLE"
    assert files["photo.jpg"]["gps_status"] == "FOUND"
    assert files["photo.jpg"]["recovery_status"] == "VALIDATED"
    assert files["notes.txt"]["exif_status"] == "NOT_IMAGE"

    report = build_case_report(case["id"])
    assert report["summary"]["recovered_files"] == 2
    assert report["summary"]["images_with_gps"] == 1
    assert report["autopsy"]["installed"] in (True, False)  # truthful, never assumed


def test_provided_hash_is_compared_not_trusted(tmp_path):
    case = create_case("Hash check")
    uploads = tmp_path / "u"
    uploads.mkdir()
    (uploads / "x.jpg").write_bytes(make_jpeg(with_gps=False))
    import_recovered_files(case["id"], uploads, [{"filename": "x.jpg", "provided_sha256": "0" * 64}])

    record = db.list_recovered_files(case_id=case["id"]).pop()
    assert record["hash_match"] == 0
    assert record["sha256"] != record["provided_sha256"]


def test_manifest_cannot_escape_import_dir(tmp_path):
    case = create_case("Traversal")
    uploads = tmp_path / "u"
    uploads.mkdir()
    (uploads / "ok.jpg").write_bytes(make_jpeg())
    result = import_recovered_files(case["id"], uploads, [{"filename": "../outside.jpg"}])
    assert result["imported"] == 0
    assert result["errors"]


def test_api_health_cases_import_and_report():
    health = client.get("/api/forensics/health")
    assert health.status_code == 200
    body = health.json()
    assert "autopsy" in body and "installed" in body["autopsy"]

    created = client.post("/api/forensics/cases", json={"case_name": "API case", "examiner": "API Tester"})
    assert created.status_code == 200
    case_id = created.json()["id"]

    manifest = json.dumps({"files": [{"filename": "api.jpg", "recovery_type": "Existing File"}]})
    imported = client.post(
        f"/api/forensics/cases/{case_id}/import",
        data={"manifest": manifest},
        files=[("files", ("api.jpg", make_jpeg(), "image/jpeg"))],
    )
    assert imported.status_code == 200, imported.text
    assert imported.json()["imported"] == 1

    listed = client.get(f"/api/forensics/cases/{case_id}/recovered-files")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1

    file_id = listed.json()["files"][0]["id"]
    analyzed = client.post(f"/api/forensics/recovered-files/{file_id}/analyze")
    assert analyzed.status_code == 200
    assert analyzed.json()["gps"]["valid"] is True

    report = client.get(f"/api/forensics/cases/{case_id}/report?format=html")
    assert report.status_code == 200
    assert "SNMK Forensic Metadata Report" in report.text

    audit = client.get(f"/api/forensics/cases/{case_id}/audit")
    assert audit.status_code == 200
    assert audit.json()["total"] >= 2  # CASE_CREATED + FILE_IMPORTED

    assert client.get("/api/forensics/cases/fc_missing").status_code == 404
