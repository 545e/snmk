"""Tests for the Metadata Intelligence engine and API."""

import hashlib

import pytest
import piexif
import pyvips
from fastapi.testclient import TestClient

from core.metadata_engine import (
    MetadataError,
    engine_info,
    extract_metadata,
    remove_metadata,
    validate_image,
    verify_removal,
)
from web.server import app

client = TestClient(app)


def make_jpeg(with_gps: bool = True) -> bytes:
    """Creates a real JPEG carrying EXIF camera data and (optionally) GPS."""
    image = pyvips.Image.black(64, 48, bands=3)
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


@pytest.fixture()
def jpeg_file(tmp_path):
    path = tmp_path / "photo.jpg"
    path.write_bytes(make_jpeg())
    return str(path)


def test_engine_info_is_truthful():
    info = engine_info()
    assert info["available"] is True
    assert info["engine"] in ("exiftool", "libvips")
    assert info["version"]
    assert isinstance(info["limitations"], list)


def test_validate_image_rejects_non_images(tmp_path):
    bad = tmp_path / "not_an_image.jpg"
    bad.write_bytes(b"this is not an image")
    with pytest.raises(MetadataError) as exc:
        validate_image(str(bad))
    assert exc.value.code == "METADATA_INVALID_FILE"


def test_validate_image_reads_real_content(jpeg_file):
    info = validate_image(jpeg_file)
    assert info["format"] == "JPEG"
    assert info["width"] == 64 and info["height"] == 48
    assert info["mime_type"] == "image/jpeg"


def test_extraction_categorizes_and_converts_gps(jpeg_file):
    metadata = extract_metadata(jpeg_file)
    tags = {(e["category"], e["tag"]) for e in metadata["entries"]}
    assert ("Camera", "Make") in tags
    assert ("Camera", "Model") in tags
    assert ("Software & Editing", "Software") in tags
    assert ("Copyright", "Artist") in tags

    gps = metadata["gps"]
    assert gps["valid"] is True
    assert gps["latitude"] == pytest.approx(12.5083333, abs=1e-6)
    assert gps["longitude"] == pytest.approx(77.5833333, abs=1e-6)
    assert "N" in gps["latitude_dms"] and "E" in gps["longitude_dms"]
    assert gps["altitude"] is not None


def test_missing_gps_is_reported_not_invented(tmp_path):
    path = tmp_path / "nogps.jpg"
    path.write_bytes(make_jpeg(with_gps=False))
    gps = extract_metadata(str(path))["gps"]
    assert gps["found"] is False
    assert gps["valid"] is False
    assert gps.get("latitude") is None and gps.get("longitude") is None


def test_removal_is_verified_and_original_preserved(jpeg_file, tmp_path):
    with open(jpeg_file, "rb") as fh:
        original_bytes = fh.read()
    original_hash = hashlib.sha256(original_bytes).hexdigest()
    cleaned = tmp_path / "cleaned.jpg"

    remove_metadata(jpeg_file, str(cleaned), strategy="all")
    verification = verify_removal(extract_metadata(jpeg_file), str(cleaned))

    assert verification["verification_status"] == "REMOVAL VERIFIED"
    assert verification["gps_remaining"] is False
    assert verification["sensitive_remaining"] == []
    assert verification["removed_count"] > 0

    # The source is untouched.
    with open(jpeg_file, "rb") as fh:
        current_hash = hashlib.sha256(fh.read()).hexdigest()
    assert current_hash == original_hash
    assert pyvips.Image.new_from_file(str(cleaned), fail_on="error").avg() >= 0


def test_gps_only_removal_keeps_camera_data(jpeg_file, tmp_path):
    cleaned = tmp_path / "nogps.jpg"
    remove_metadata(jpeg_file, str(cleaned), strategy="gps")

    after = extract_metadata(str(cleaned))
    assert after["gps"].get("valid") is not True
    assert any(e["tag"] == "Make" for e in after["entries"]), "camera make must be preserved"


def test_removal_refuses_to_overwrite_original(jpeg_file):
    with pytest.raises(MetadataError):
        remove_metadata(jpeg_file, jpeg_file, strategy="all")


def test_unknown_strategy_is_rejected(jpeg_file, tmp_path):
    with pytest.raises(MetadataError):
        remove_metadata(jpeg_file, str(tmp_path / "out.jpg"), strategy="everything-please")


def test_url_import_is_disabled_without_an_allowlist(monkeypatch):
    import web.metadata_api as metadata_api

    monkeypatch.setattr(metadata_api, "ALLOWED_IMPORT_HOSTS", [])
    response = client.post("/api/metadata/import-url", json={"url": "https://example.com/image.jpg"})
    assert response.status_code == 400
    assert "disabled" in str(response.json()["detail"]).lower()


def test_url_import_host_allowlist(monkeypatch):
    import web.metadata_api as metadata_api

    monkeypatch.setattr(metadata_api, "ALLOWED_IMPORT_HOSTS", ["images.example.com"])
    assert metadata_api._import_host_allowed("images.example.com")[0] is True
    # Exact match only: a subdomain must be allowlisted explicitly, because the
    # fetched host is taken verbatim from the allowlist entry.
    assert metadata_api._import_host_allowed("cdn.images.example.com")[0] is False
    blocked, reason = metadata_api._import_host_allowed("evil.example.org")
    assert blocked is False
    assert "not in" in reason


def test_url_import_rebuilds_url_from_allowlist(monkeypatch):
    from fastapi import HTTPException

    import web.metadata_api as metadata_api

    monkeypatch.setattr(metadata_api, "ALLOWED_IMPORT_HOSTS", ["images.example.com"])
    # Scheme forced to https; embedded userinfo and the port are dropped.
    assert metadata_api._canonical_import_url(
        "http://evil.example.org@images.example.com:8443/a/b.jpg?x=1"
    ) == "https://images.example.com/a/b.jpg?x=1"
    assert metadata_api._canonical_import_url(
        "https://images.example.com/img.png"
    ) == "https://images.example.com/img.png"
    with pytest.raises(HTTPException) as excinfo:
        metadata_api._canonical_import_url("https://evil.example.org/x.png")
    assert excinfo.value.status_code == 400


def test_url_import_blocks_loopback_and_metadata_addresses():
    for url in ("http://127.0.0.1:8000/", "http://169.254.169.254/latest/meta-data/"):
        response = client.post("/api/metadata/import-url", json={"url": url})
        assert response.status_code == 400, url


def test_full_api_workflow():
    upload = client.post(
        "/api/metadata/upload",
        files={"file": ("photo.jpg", make_jpeg(), "image/jpeg")},
    )
    assert upload.status_code == 200
    analysis_id = upload.json()["analysis_id"]

    try:
        analyze = client.post(f"/api/metadata/analyze/{analysis_id}")
        assert analyze.status_code == 200
        assert analyze.json()["gps"]["valid"] is True

        gps = client.get(f"/api/metadata/{analysis_id}/gps")
        assert gps.status_code == 200
        assert gps.json()["gps"]["valid"] is True
        assert "authorized" in gps.json()["privacy_notice"].lower()

        remove = client.post(f"/api/metadata/{analysis_id}/remove", json={"strategy": "all"})
        assert remove.status_code == 200
        assert remove.json()["verification"]["verification_status"] == "REMOVAL VERIFIED"

        compare = client.get(f"/api/metadata/{analysis_id}/compare")
        assert compare.status_code == 200
        assert compare.json()["comparison"]["summary"]["Removed"] > 0

        download = client.get(f"/api/metadata/{analysis_id}/download")
        assert download.status_code == 200
        assert "image_metadata_removed" in download.headers.get("content-disposition", "")
        assert pyvips.Image.new_from_buffer(download.content, "", fail_on="error").avg() >= 0

        assert client.get(f"/api/metadata/{analysis_id}/export/json").status_code == 200
        assert client.get(f"/api/metadata/{analysis_id}/export/csv").status_code == 200
        assert client.get(f"/api/metadata/{analysis_id}/export/html").status_code == 200

        # GPS separation: the analysis must not create scans/findings/assets.
        from core.database import db

        scans_before = len(db.list_scans(limit=500))
        client.post(f"/api/metadata/{analysis_id}/save", json={"include_gps": False})
        assert len(db.list_scans(limit=500)) == scans_before
    finally:
        deleted = client.delete(f"/api/metadata/{analysis_id}")
        assert deleted.status_code == 200

    assert client.get(f"/api/metadata/{analysis_id}").status_code == 404


def test_analysis_survives_a_server_restart():
    """An analysis id stays usable after the in-memory registry is lost."""
    import web.metadata_api as metadata_api

    upload = client.post("/api/metadata/upload", files={"file": ("photo.jpg", make_jpeg(), "image/jpeg")})
    analysis_id = upload.json()["analysis_id"]
    try:
        metadata_api._ANALYSES.clear()  # simulate a process restart
        restored = client.get(f"/api/metadata/{analysis_id}")
        assert restored.status_code == 200
        assert restored.json()["analysis_id"] == analysis_id
        analyze = client.post(f"/api/metadata/analyze/{analysis_id}")
        assert analyze.status_code == 200
        assert analyze.json()["gps"]["valid"] is True
    finally:
        client.delete(f"/api/metadata/{analysis_id}")


def test_unknown_analysis_is_404():
    assert client.get("/api/metadata/meta_000000000000").status_code == 404


def test_remove_before_analyze_is_rejected():
    upload = client.post(
        "/api/metadata/upload",
        files={"file": ("photo.jpg", make_jpeg(), "image/jpeg")},
    )
    analysis_id = upload.json()["analysis_id"]
    try:
        response = client.post(f"/api/metadata/{analysis_id}/remove", json={"strategy": "all"})
        assert response.status_code == 409
    finally:
        client.delete(f"/api/metadata/{analysis_id}")
