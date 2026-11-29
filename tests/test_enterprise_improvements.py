"""
Regression Tests for SNMK Enterprise Database, Time Management, File Formats, Branding, and OpenAPI Uniqueness.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import warnings
import xml.etree.ElementTree as ET
from pathlib import Path

from fastapi.openapi.utils import _get_api_route_for_openapi
from fastapi.routing import APIRoute, iter_route_contexts
from fastapi.testclient import TestClient

from core.database import Database
from core.models import ReconResult, ScanConfig, ScanJob, ScanProfile, ScanStatus, Severity, VulnerabilityFinding
from core.time_utils import (
    elapsed_seconds,
    format_display_time,
    format_dual_timestamp,
    parse_utc,
    resolve_timezone,
    utc_iso,
    utc_now,
)
from reports.generator import ReportGenerator
from web.server import app


def test_database_backup_validate_restore_and_schema_version():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "test_snmk.db"
        backup_path = Path(tmp) / "backup_snmk.db"
        test_db = Database(db_path=str(db_path))

        schema_info = test_db.get_schema_version()
        assert schema_info["latest_version"] >= 1

        job = ScanJob(
            id="scan_db_test_001",
            target_url="https://example.com",
            profile=ScanProfile.STANDARD,
            config=ScanConfig(target_url="https://example.com"),
            status=ScanStatus.COMPLETED,
        )
        test_db.save_scan(job)
        assert test_db.get_scan("scan_db_test_001") is not None

        saved_backup = test_db.backup_database(str(backup_path))
        validation = test_db.validate_backup(saved_backup)
        assert validation["valid"] is True
        assert validation["integrity"] == "ok"
        assert validation["scans_count"] == 1

        # Mutate live database, then restore from verified backup
        with test_db.get_connection() as conn:
            conn.execute("DELETE FROM scans WHERE id = 'scan_db_test_001'")
            conn.commit()
        assert test_db.get_scan("scan_db_test_001") is None

        restore_res = test_db.restore_database(saved_backup, create_safety_backup=True)
        assert restore_res["restored"] is True
        assert restore_res["health"]["status"] == "healthy"
        assert test_db.get_scan("scan_db_test_001") is not None

        # Close thread-local connection cleanly so TemporaryDirectory cleanup succeeds on Windows
        cached = getattr(test_db._local, "conn", None)
        if cached is not None:
            cached.close()
            test_db._local.conn = None


def test_time_utils_utc_and_asia_kolkata():
    now = utc_now()
    assert now.tzinfo is not None
    iso = utc_iso(now)
    assert iso.endswith("+00:00")
    parsed = parse_utc("2026-11-29 03:30:00 UTC")
    assert parsed is not None and parsed.tzinfo is not None

    ist_tz = resolve_timezone("Asia/Kolkata")
    assert ist_tz is not None
    ist_str = format_display_time("2026-11-29T00:00:00Z", "Asia/Kolkata")
    assert "05:30:00" in ist_str
    assert "+05:30" in ist_str

    dual = format_dual_timestamp("2026-11-29T00:00:00Z")
    assert "UTC" in dual["utc"]
    assert "05:30:00" in dual["local"]
    assert dual["timezone"] == "Asia/Kolkata"

    t0 = time.monotonic()
    assert elapsed_seconds(t0) >= 0.0


def test_all_seven_report_formats_and_branding():
    job = ScanJob(
        id="scan_fmt_001",
        target_url="https://example.org",
        profile=ScanProfile.QUICK,
        config=ScanConfig(target_url="https://example.org"),
        status=ScanStatus.COMPLETED,
        recon_data=ReconResult(target="https://example.org", open_ports=[{"port": 80, "protocol": "tcp", "state": "open", "service": "http"}]),
    )
    finding = VulnerabilityFinding(
        id="fnd_001",
        scan_id="scan_fmt_001",
        title="Missing Content-Security-Policy Header",
        severity=Severity.MEDIUM,
        cvss_score=5.3,
        cwe_id="CWE-693",
        owasp_category="A05:2021",
        endpoint="https://example.org/",
        method="GET",
        description="CSP header absent.",
        remediation_advice="Add strict CSP.",
    )
    gen = ReportGenerator(job, [finding])

    parsed_json = json.loads(gen.generate_json())
    assert parsed_json["snmk_version"]
    assert "+05:30" in parsed_json["generated_at"]["local"]

    csv_text = gen.generate_csv()
    assert "Missing Content-Security-Policy Header" in csv_text

    sarif = json.loads(gen.generate_sarif())
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "SNMK Autonomous Security Auditor"

    xml_root = ET.fromstring(gen.generate_xml())
    assert xml_root.tag == "snmk_report"
    assert xml_root.find(".//finding") is not None

    md = gen.generate_markdown()
    assert "# SNMK" in md

    html = gen.generate_html()
    assert "SNMK" in html
    assert "#3478F6" in html  # Exact original SNMK Shield SVG stroke preserved

    pdf = gen.generate_pdf()
    assert pdf.startswith(b"%PDF")


def test_favicon_manifest_and_openapi_have_no_duplicates():
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        schema = app.openapi()
        dup_op_warnings = [str(w.message) for w in caught if "Duplicate Operation ID" in str(w.message)]
    assert dup_op_warnings == [], f"Duplicate OpenAPI operation IDs remain: {dup_op_warnings}"
    assert len(schema.get("paths", {})) > 100

    seen: set[tuple[str, str]] = set()
    for ctx in iter_route_contexts(app.routes):
        r = _get_api_route_for_openapi(ctx)
        if r is not None and r.methods:
            for m in r.methods:
                key = (m, r.path)
                assert key not in seen, f"Duplicate route registered: {key}"
                seen.add(key)

    client = TestClient(app)
    for ep in ("/favicon.ico", "/static/favicon.ico", "/static/favicon.svg"):
        res = client.get(ep)
        assert res.status_code == 200
        assert "#3478F6" in res.text
    man = client.get("/static/manifest.json")
    assert man.status_code == 200
    assert man.json()["short_name"] == "SNMK"
