"""SNMK V4.5 Digital Forensics plugin registry & safe analyzer tests (synthetic fixtures only)."""

from __future__ import annotations

import io
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.forensics import plugins_v45
from web.forensics_api import forensics_router


@pytest.fixture()
def client():
    app = FastAPI()
    app.include_router(forensics_router)
    with TestClient(app) as tc:
        yield tc


def test_plugin_registry_reports_builtin_ready_and_missing_honestly():
    plugins = plugins_v45.list_plugins(probe_versions=False)
    by_id = {p["plugin_id"]: p for p in plugins}
    assert by_id["hash_analyzer"]["status"] == "READY"
    assert by_id["binary_inspector"]["status"] == "READY"
    assert by_id["damaged_file"]["status"] == "READY"
    assert by_id["archive_inspector"]["status"] == "READY"
    assert by_id["document_analyzer"]["status"] == "READY"
    assert by_id["strings_analyzer"]["status"] == "READY"
    assert by_id["ip_geolocation"]["api_required"] is True


def test_hashes_and_entropy(tmp_path):
    f = tmp_path / "sample.bin"
    f.write_bytes(b"SNMK_V45_FORENSICS_SYNTHETIC_SAMPLE" * 10)
    h = plugins_v45.compute_hashes(f)
    assert len(h["sha256"]) == 64
    assert len(h["sha512"]) == 128
    assert len(h["sha3_256"]) == 64
    assert len(h["md5_legacy"]) == 32
    assert len(h["sha1_legacy"]) == 40
    assert plugins_v45.shannon_entropy(b"\x00" * 100) == 0.0
    assert plugins_v45.shannon_entropy(bytes(range(256))) == 8.0


def test_signature_extension_mismatch_and_damaged_detection(tmp_path):
    # PNG magic saved as .jpg -> extension mismatch + truncated (no IEND)
    fake_jpg = tmp_path / "fake.jpg"
    fake_jpg.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRtruncated")
    sig = plugins_v45.detect_signature(fake_jpg.read_bytes(), "fake.jpg")
    assert sig["detected_mime"] == "image/png"
    assert sig["extension_mismatch"] is True
    dmg = plugins_v45.inspect_damaged(fake_jpg, sig)
    assert dmg["status"] == "DAMAGED_OR_SUSPECT"
    assert any("mismatch" in i.lower() for i in dmg["issues"])
    assert any("iend" in i.lower() for i in dmg["issues"])

    # Zero-byte file
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    dmg_empty = plugins_v45.inspect_damaged(empty, plugins_v45.detect_signature(b"", "empty.txt"))
    assert dmg_empty["status"] == "DAMAGED_OR_SUSPECT"


def test_strings_extractor_masks_secrets(tmp_path):
    f = tmp_path / "notes.txt"
    f.write_text(
        "normal text line\n"
        "password=SuperSecretPassword123\n"
        "contact=alice@example.com\n"
        "token=ghp_1234567890abcdefghijklmnop\n",
        encoding="utf-8",
    )
    res = plugins_v45.extract_strings(f, min_len=5)
    joined = " ".join(s["value"] for s in res["strings"])
    assert "SuperSecretPassword123" not in joined
    assert "alice@example.com" not in joined
    assert "ghp_1234567890abcdefghijklmnop" not in joined
    assert "[REDACTED" in joined


def test_archive_inspector_flags_traversal_without_extracting(tmp_path):
    zpath = tmp_path / "sample.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("safe/hello.txt", "hello")
        zf.writestr("../escape.txt", "nope")
    arc = plugins_v45.inspect_archive(zpath)
    assert arc is not None
    assert arc["extracted"] is False
    assert "../escape.txt" in arc["path_traversal_entries"]


def test_document_inspector_flags_pdf_active_content(tmp_path):
    pdf = tmp_path / "active.pdf"
    pdf.write_bytes(b"%PDF-1.4\n1 0 obj << /OpenAction << /JavaScript (app.alert(1)) >> >>\n%%EOF")
    sig = plugins_v45.detect_signature(pdf.read_bytes(), "active.pdf")
    doc = plugins_v45.inspect_document(pdf, sig)
    assert doc is not None
    assert doc["active_content_detected"] is True
    assert "/JavaScript" in doc["active_content_markers"]
    assert "/OpenAction" in doc["active_content_markers"]


def test_forensics_api_endpoints_and_upload_analysis(client):
    st = client.get("/api/forensics/status")
    assert st.status_code == 200
    assert st.json()["ready_plugins"] >= 6

    lst = client.get("/api/forensics/plugins")
    assert lst.status_code == 200
    assert lst.json()["total"] == 16

    one = client.get("/api/forensics/plugins/hash_analyzer")
    assert one.status_code == 200
    assert one.json()["plugin"]["status"] == "READY"

    health = client.post("/api/forensics/plugins/exiftool/health")
    assert health.status_code == 200
    assert health.json()["checked"] is True

    missing = client.get("/api/forensics/plugins/does_not_exist")
    assert missing.status_code == 404

    payload = io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"A" * 32 + b"IEND")
    up = client.post(
        "/api/forensics/analyze/upload",
        files={"file": ("synthetic.png", payload, "image/png")},
    )
    assert up.status_code == 200
    a = up.json()["analysis"]
    assert a["signature"]["detected_mime"] == "image/png"
    assert len(a["hashes"]["sha256"]) == 64
    assert a["integrity_status"] == "OK"
