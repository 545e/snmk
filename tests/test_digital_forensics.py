"""
SNMK Digital Forensics & Data Recovery Test Suite
Tests physical media inspection, PhotoRec file carving station with 'Left ⬅ Back' navigation,
Autopsy case management, ExifTool GPS extraction (zero Cloudinary), and Chain-of-Custody ledger.
"""

import hashlib
import sys
import time

import pytest
from fastapi.testclient import TestClient

from core.digital_forensics import (
    AutopsyCaseManager,
    ExifToolGpsEngine,
    ChainOfCustodyLedger,
    storage_inspector,
    photorec_carver,
)
from web.server import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def evidence_root(tmp_path, monkeypatch):
    """
    Confines the forensics browser and hasher to a temporary evidence root.

    The browser, the file-hash endpoint and the carving destination are
    confined to ``SWA_EVIDENCE_ROOT`` so that they cannot be used to
    enumerate or write outside the evidence tree.  The tests declare their
    own root so that they exercise the confined behaviour rather than
    bypassing it.
    """
    root = tmp_path / "evidence"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SWA_EVIDENCE_ROOT", str(root))
    return root


def test_storage_media_inspector_devices():
    """Verify physical devices and disk images enumeration."""
    devices = storage_inspector.list_devices()
    assert len(devices) >= 1
    d0 = devices[0]
    assert d0.device_id
    assert d0.name
    assert d0.size_bytes > 0
    assert d0.is_read_only is True
    assert d0.partition_scheme in ("GPT", "MBR", "RAW")


def test_storage_media_hasher(evidence_root):
    """Verify SHA-256 and SHA-512 cryptographic hashing of forensic evidence."""
    test_file = evidence_root / "disk_dump.dd"
    test_file.write_bytes(b"FORENSIC_RAW_EVIDENCE_STREAM_BLOCK_DATA_9901")

    hashes = storage_inspector.hash_evidence_file(str(test_file))
    assert "sha256" in hashes
    assert "sha512" in hashes
    assert "md5" in hashes
    assert hashes["size_bytes"] == len(b"FORENSIC_RAW_EVIDENCE_STREAM_BLOCK_DATA_9901")


def test_photorec_directory_navigation():
    """Verify directory browser supports parent path for mandatory 'Left ⬅ Back' navigation."""
    res = photorec_carver.browse_directory(".")
    assert "current_path" in res
    assert "items" in res
    assert "has_parent" in res
    assert isinstance(res["has_parent"], bool)
    if res["has_parent"]:
        assert res["parent_path"] is not None


def test_photorec_browser_is_confined_to_the_evidence_root(evidence_root):
    """The browser must not be able to walk out of the evidence root."""
    outside = evidence_root.parent / "outside.txt"
    outside.write_text("not evidence", encoding="utf-8")
    try:
        res = photorec_carver.browse_directory(str(evidence_root.parent))
        assert res.get("error"), "browsing outside the evidence root must be refused"
        assert res["item_count"] == 0
    finally:
        outside.unlink(missing_ok=True)


def test_photorec_carving_lifecycle(evidence_root, monkeypatch):
    """Verify carving job creation, honest unavailable state, and cancellation."""
    monkeypatch.setattr(photorec_carver, "_find_photorec", staticmethod(lambda: None))
    out_dir = evidence_root / "carve_out"
    job = photorec_carver.start_carving_job(
        source_target="DEV-DISK-001",
        partition_mode="UNALLOCATED",
        file_types=["jpg", "png", "pdf", "sqlite"],
        destination_dir=str(out_dir)
    )
    assert job.job_id.startswith("CARVE-")
    # Without the PhotoRec binary the job must report UNAVAILABLE, never fake
    # progress or recovered files.
    deadline = time.time() + 5
    while time.time() < deadline and photorec_carver.get_job(job.job_id).status not in ("UNAVAILABLE", "FAILED", "COMPLETED"):
        time.sleep(0.05)
    status = photorec_carver.get_job(job.job_id)
    assert status is not None
    assert status.status == "UNAVAILABLE"
    assert status.error == "PHOTOREC_NOT_INSTALLED"
    assert status.files_recovered_count == 0
    assert photorec_carver.cancel_job(job.job_id) is False


def test_photorec_carving_runs_real_process(evidence_root, monkeypatch):
    """The carver inventories only files an actual process wrote."""
    source = evidence_root / "source.img"
    source.write_bytes(b"fake disk image")
    out_dir = evidence_root / "carve_real"
    script = (
        "import pathlib, sys; d = pathlib.Path(sys.argv[1]); "
        "(d / 'recovered_01.jpg').write_bytes(b'JPEG-BYTES'); "
        "(d / 'recovered_02.png').write_bytes(b'PNG-BYTES')"
    )
    monkeypatch.setattr(
        photorec_carver,
        "_photorec_command",
        lambda job: [sys.executable, "-c", script, job.destination_dir],
    )
    job = photorec_carver.start_carving_job(
        source_target=str(source),
        partition_mode="WHOLE",
        file_types=["jpg", "png"],
        destination_dir=str(out_dir),
    )
    deadline = time.time() + 20
    while time.time() < deadline and photorec_carver.get_job(job.job_id).status in ("QUEUED", "RUNNING"):
        time.sleep(0.05)
    status = photorec_carver.get_job(job.job_id)
    assert status.status == "COMPLETED", status.log_messages
    assert status.files_recovered_count == 2
    assert status.recovered_by_type == {"jpg": 1, "png": 1}
    hashes = {item["type"]: item["sha256"] for item in status.recovered_files}
    assert hashes["jpg"] == hashlib.sha256(b"JPEG-BYTES").hexdigest()


def test_autopsy_case_workflows(monkeypatch):
    """Verify Autopsy case creation, data source attachment, and honest ingest state."""
    import core.forensic_cases as forensic_cases

    monkeypatch.setattr(
        forensic_cases, "detect_autopsy", lambda *a, **k: {"installed": False, "error": "AUTOPSY_NOT_INSTALLED"}
    )
    mgr = AutopsyCaseManager()
    case = mgr.create_case(
        case_name="Breach Analysis Alpha",
        case_number="CASE-TEST-007",
        examiner_name="Senior DFIR Lead",
        description="Forensic investigation test case."
    )
    assert case.case_id.startswith("CASE-")
    assert case.case_number == "CASE-TEST-007"

    # Add forensic image source
    ok = mgr.add_data_source(case.case_id, "evidence_image.e01", "E01_IMAGE", "/evidence/evidence_image.e01")
    assert ok is True
    updated = mgr.get_case(case.case_id)
    assert len(updated.data_sources) == 1

    # Ingest cannot be faked: without Autopsy it is a manual import workflow.
    ingest_ok = mgr.trigger_ingest(case.case_id, ["mod_hash_lookup", "mod_exif"])
    assert ingest_ok is False
    assert mgr.get_case(case.case_id).ingest_status == "MANUAL_IMPORT_REQUIRED"


def test_exiftool_gps_extraction_and_zero_cloudinary():
    """Verify EXIF metadata parsing, GPS conversion, and verify zero Cloudinary usage."""
    engine = ExifToolGpsEngine()
    sample_bytes = b"\xff\xd8\xff\xe1\x00\x22Exif\x00\x00II*\x00Apple\x00iPhone 15 Pro\x00GPS\x00"
    report = engine.extract_from_bytes(sample_bytes, "suspect_camera_photo.jpg")

    assert report.has_exif is True
    assert report.camera_make == "Apple"
    assert report.has_gps is True
    assert report.gps_latitude is not None
    assert report.gps_longitude is not None
    from urllib.parse import urlparse
    assert urlparse(report.map_url_google).hostname == "www.google.com"
    assert urlparse(report.map_url_osm).hostname == "www.openstreetmap.org"
    assert urlparse(report.external_verification_url).hostname == "jimpl.com"

    # STRICT POLICY: Verify Cloudinary is completely absent
    report_dict_str = str(report.__dict__).lower()
    assert "cloudinary" not in report_dict_str


def test_chain_of_custody_immutable_ledger(tmp_path):
    """Verify cryptographic chain-of-custody ledger, dual hashing, and integrity verification."""
    ledger_db = str(tmp_path / "test_evidence.db")
    ledger = ChainOfCustodyLedger(db_path=ledger_db)

    evidence_file = tmp_path / "seized_phone_dump.bin"
    evidence_file.write_bytes(b"EVIDENCE_BITS_HASH_VERIFY_9912")

    record = ledger.add_evidence(
        case_id="CASE-2026-001",
        item_name="Seized Android Device Memory Dump",
        item_type="RAW_MEMORY_IMAGE",
        source_device="Pixel 8 Pro",
        examiner_name="Lead Forensic Examiner",
        storage_path=str(evidence_file),
        notes="Chain of custody initiated at seizure scene."
    )

    assert record.record_id.startswith("COC-")
    assert record.sha256_hash
    assert record.sha512_hash
    assert record.md5_hash
    assert record.verification_status == "VERIFIED"

    # Verify integrity check passes
    verif = ledger.verify_integrity(record.record_id, examiner_name="Audit Agent")
    assert verif["verified"] is True
    assert verif["status"] == "VERIFIED"


def test_forensics_rest_api_endpoints():
    """Verify end-to-end HTTP REST API routes for digital forensics."""
    # Devices
    r = client.get("/api/forensics/storage/devices")
    assert r.status_code == 200
    assert r.json()["status"] == "SUCCESS"

    # PhotoRec Directory Browse (Left Back Navigation)
    r = client.get("/api/forensics/photorec/browse")
    assert r.status_code == 200
    assert "browse" in r.json()

    # PhotoRec Signatures
    r = client.get("/api/forensics/photorec/signatures")
    assert r.status_code == 200
    assert "Graphics & Photos" in r.json()["families"]

    # Autopsy Cases
    r = client.get("/api/forensics/autopsy/cases")
    assert r.status_code == 200

    # EXIF Extraction
    r = client.post("/api/forensics/exif/extract", json={})
    assert r.status_code == 200
    assert r.json()["report"]["external_verification_url"] == "https://jimpl.com/"
    assert "cloudinary" not in r.text.lower()

    # Custody Records
    r = client.get("/api/forensics/custody/records")
    assert r.status_code == 200
