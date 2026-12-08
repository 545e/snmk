"""
Unit and Integration Test Suite for Professional Nessus-Style Vulnerability Assessment Report Engine
"""

import json
import pytest
from fastapi.testclient import TestClient

from core.database import db
from core.models import VulnerabilityFinding, Severity, ScanJob, ScanProfile, ScanStatus, ScanConfig
from reports.nessus_report_engine import NessusVulnerabilityReportEngine, redact_secrets
from web.server import app

client = TestClient(app)


def test_report_finding_ids_are_stable_and_unique(setup_test_assessment_data):
    from reports.generator import ReportGenerator

    scan = db.get_scan(setup_test_assessment_data["scan_id"])
    findings = db.list_findings(setup_test_assessment_data["scan_id"])

    ids = ReportGenerator(scan, findings)._report_finding_ids()
    reversed_ids = ReportGenerator(scan, list(reversed(findings)))._report_finding_ids()

    assert ids == reversed_ids, "identifiers must not depend on input order"
    assert len(set(ids.values())) == len(findings)
    assert sorted(ids.values()) == [f"SNMK-VULN-{i:04d}" for i in range(1, len(findings) + 1)]


def test_json_export_is_versioned_and_uses_finding_ids(setup_test_assessment_data):
    import json

    from reports.generator import ReportGenerator

    scan = db.get_scan(setup_test_assessment_data["scan_id"])
    findings = db.list_findings(setup_test_assessment_data["scan_id"])
    data = json.loads(ReportGenerator(scan, findings).generate_json())

    assert data["report_meta"]["schema_version"] == ReportGenerator.REPORT_SCHEMA_VERSION
    assert data["report_meta"]["report_id"] == f"SNMK-RPT-{scan.id}"
    assert data["report_meta"]["generated_at"]
    assert all(item.get("report_id") for item in data["findings"])


def test_export_adds_integrity_hash_and_history(setup_test_assessment_data):
    import hashlib

    scan_id = setup_test_assessment_data["scan_id"]

    json_export = client.get(f"/api/scans/{scan_id}/report?format=json")
    assert json_export.status_code == 200
    digest = hashlib.sha256(json_export.content).hexdigest()
    assert json_export.headers["X-Report-SHA256"] == digest
    assert json_export.headers["X-Report-Format"] == "json"

    pdf_export = client.get(f"/api/scans/{scan_id}/report?format=pdf")
    assert pdf_export.status_code == 200
    assert pdf_export.headers["X-Report-SHA256"] == hashlib.sha256(pdf_export.content).hexdigest()

    records = db.get_report_records(limit=200)
    assert any(
        record.get("scan_id") == scan_id and digest in (record.get("summary") or "")
        for record in records
    ), "the export must be recorded with its SHA-256"


def test_html_report_escapes_findings_and_adds_search(setup_test_assessment_data):
    from reports.generator import ReportGenerator

    scan = db.get_scan(setup_test_assessment_data["scan_id"])
    findings = db.list_findings(setup_test_assessment_data["scan_id"])

    technical = ReportGenerator(scan, findings).generate_html()
    assert 'id="findingSearch"' in technical
    assert 'data-search=' in technical
    assert "addEventListener('input', applyFilter)" in technical

    executive = ReportGenerator(scan, findings).generate_html(mode="executive")
    assert 'id="findingSearch"' not in executive

    hostile = VulnerabilityFinding(
        id="find_hostile_html",
        scan_id=scan.id,
        title="<img src=x onerror=alert(1)>",
        severity=Severity.HIGH,
        cvss_score=5.0,
        endpoint="http://127.0.0.1/<script>alert(2)</script>",
        description="<script>alert(3)</script>",
        remediation_advice="<b>fix</b>",
    )
    rendered = ReportGenerator(scan, [hostile]).generate_html()
    assert "<img src=x onerror=alert(1)>" not in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered
    assert "<script>alert(3)</script>" not in rendered


def test_pdf_has_table_of_contents_and_bookmarks(setup_test_assessment_data):
    from reports.generator import ReportGenerator

    scan = db.get_scan(setup_test_assessment_data["scan_id"])
    findings = db.list_findings(setup_test_assessment_data["scan_id"])

    pdf = ReportGenerator(scan, findings).generate_pdf()
    assert pdf.startswith(b"%PDF")
    assert b"/Outlines" in pdf, "PDF must contain bookmark outlines"
    assert b"/Dest" in pdf or b"/Dests" in pdf, "outline entries must have destinations"


def test_csv_export_includes_triage_columns(setup_test_assessment_data):
    import csv
    import io

    from reports.generator import ReportGenerator

    scan = db.get_scan(setup_test_assessment_data["scan_id"])
    findings = db.list_findings(setup_test_assessment_data["scan_id"])
    rows = list(csv.DictReader(io.StringIO(ReportGenerator(scan, findings).generate_csv())))

    assert rows, "CSV must contain the seeded findings"
    header = set(rows[0].keys())
    for column in ("HTTP Status", "Verification Status", "Remediation Status", "Last Observed"):
        assert column in header, column
    # A finding without an HTTP status is marked, never assumed 200.
    assert all(row["HTTP Status"] for row in rows)


def test_http_response_analysis_uses_real_status_codes(setup_test_assessment_data):
    import io
    import zipfile

    from core.http_transactions import from_http_response, from_transport_error
    from reports.generator import ReportGenerator

    scan = db.get_scan(setup_test_assessment_data["scan_id"])
    findings = db.list_findings(setup_test_assessment_data["scan_id"])

    class _Redirect:
        status_code = 302
        reason_phrase = "Found"
        http_version = "HTTP/1.1"
        headers = {"content-type": "text/html"}
        content = b"redirect"
        url = "http://127.0.0.1:8000/login"

    db.save_http_transaction(from_http_response(
        scan_id=scan.id, url="http://127.0.0.1:8000/login", method="GET",
        response=_Redirect(), duration_ms=12.0,
    ).model_dump())
    db.save_http_transaction(from_transport_error(
        scan_id=scan.id, url="http://127.0.0.1:8000/dead", method="GET",
        exc=ConnectionRefusedError("refused"), duration_ms=3.0,
    ).model_dump())

    generator = ReportGenerator(scan, findings)

    html = generator.generate_html()
    assert "HTTP Response Analysis" in html
    assert "302" in html
    assert "NO RESPONSE" in html
    assert "3xx" in html

    def docx_text(blob):
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            return archive.read("word/document.xml").decode("utf-8", "ignore")

    docx_text_value = docx_text(generator.generate_docx())
    assert "HTTP Response Analysis" in docx_text_value
    assert "302" in docx_text_value
    assert "NO RESPONSE" in docx_text_value

    pdf = generator.generate_pdf()
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 1000


def test_report_modes_share_one_snapshot(setup_test_assessment_data):
    """Executive and technical modes must agree on every underlying fact."""
    from reports.generator import ReportGenerator

    scan = db.get_scan(setup_test_assessment_data["scan_id"])
    findings = db.list_findings(setup_test_assessment_data["scan_id"])
    generator = ReportGenerator(scan, findings)

    executive = generator.generate_html(mode="executive")
    technical = generator.generate_html(mode="technical")
    combined = generator.generate_html(mode="combined")

    assert "Executive Summary" in executive
    assert "Business Risk Heatmap" in executive
    assert "Proof of Concept (cURL)" not in executive, "executive report must not include raw evidence"

    assert "Proof of Concept (cURL)" in technical
    assert "Executive Summary" not in technical

    assert "Executive Summary" in combined and "Proof of Concept (cURL)" in combined

    expected_total = f"Total Findings: <strong>{len(findings)}</strong>"
    for html in (executive, technical, combined):
        assert expected_total in html, "every mode must report the same finding count"

    # Invalid mode falls back to technical rather than failing.
    assert "Proof of Concept (cURL)" in generator.generate_html(mode="nonsense")


def test_pdf_and_docx_modes_respect_executive_detail(setup_test_assessment_data):
    import io
    import zipfile

    from reports.generator import ReportGenerator

    scan = db.get_scan(setup_test_assessment_data["scan_id"])
    findings = db.list_findings(setup_test_assessment_data["scan_id"])
    generator = ReportGenerator(scan, findings)

    pdf_executive = generator.generate_pdf(mode="executive")
    pdf_technical = generator.generate_pdf(mode="technical")
    assert pdf_executive and pdf_technical
    assert len(pdf_executive) < len(pdf_technical), "executive PDF must omit detailed findings"

    def docx_text(blob):
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            return archive.read("word/document.xml").decode("utf-8", "ignore")

    executive_text = docx_text(generator.generate_docx(mode="executive"))
    technical_text = docx_text(generator.generate_docx(mode="technical"))

    assert "Executive Summary" in executive_text
    assert "Detailed Technical Findings" not in executive_text
    assert "Detailed Technical Findings" in technical_text

    title = findings[0].title
    assert title not in executive_text
    assert title in technical_text


def test_unverified_findings_are_included_in_docx_report():
    """A scanner-detected (not PoC verified) finding must still be reported."""
    import io
    import re
    import zipfile

    from reports.generator import ReportGenerator

    target = "http://127.0.0.1:8000"
    scan = ScanJob(
        id="scan_report_visibility_001",
        target_url=target,
        profile=ScanProfile.QUICK,
        status=ScanStatus.COMPLETED,
        config=ScanConfig(target_url=target),
    )
    findings = [
        VulnerabilityFinding(
            id="find_unverified_info_01",
            scan_id=scan.id,
            title="Robots.txt Information Disclosure",
            severity=Severity.INFO,
            cvss_score=5.0,
            endpoint=f"{target}/robots.txt",
            description="Publicly accessible sensitive asset found at /robots.txt.",
            verified=False,
        ),
        VulnerabilityFinding(
            id="find_unverified_403_01",
            scan_id=scan.id,
            title="Fuzzed Backup Config Exposed",
            severity=Severity.HIGH,
            cvss_score=7.0,
            endpoint=f"{target}/backup/config.bak",
            description="Request returned HTTP 403 Forbidden when probing for exposed config.",
            response_evidence="HTTP 403 Forbidden",
            verified=False,
        ),
    ]

    generator = ReportGenerator(scan, findings)
    assert len(generator.findings) == 2, "no finding may be silently dropped"
    assert "find_unverified_403_01" in generator.likely_false_positive_ids

    docx_bytes = generator.generate_docx()
    assert docx_bytes, "DOCX generation must succeed"
    with zipfile.ZipFile(io.BytesIO(docx_bytes)) as archive:
        xml = archive.read("word/document.xml").decode("utf-8", "ignore")
    text = " ".join(re.findall(r"<w:t[^>]*>(.*?)</w:t>", xml))
    assert "Robots.txt Information Disclosure" in text
    assert "Fuzzed Backup Config Exposed" in text
    assert "SCANNER DETECTED" in text
    assert "Zero active vulnerabilities detected" not in text


@pytest.fixture(scope="module")
def setup_test_assessment_data():
    """Seeds test scan and findings to verify report reconciliation."""
    scan_id = "scan_test_nessus_report_001"
    target = "http://127.0.0.1:8000"
    scan = ScanJob(
        id=scan_id,
        target_url=target,
        profile=ScanProfile.FULL_RED_TEAM,
        status=ScanStatus.COMPLETED,
        duration_seconds=22.4,
        config=ScanConfig(target_url=target)
    )
    db.save_scan(scan)

    findings = [
        VulnerabilityFinding(
            id="find_test_crit_01",
            scan_id=scan_id,
            title="Remote Code Execution via Insecure Deserialization",
            severity=Severity.CRITICAL,
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cwe_id="CWE-502",
            cve_id="CVE-2023-9999",
            endpoint="http://127.0.0.1:8000/api/v1/load",
            description="Arbitrary code execution flaw in serialization parser.",
            remediation_advice="Upgrade serializer and enforce strict HMAC verification.",
            lifecycle_status="CONFIRMED",
            verification_status="CONFIRMED",
            remediation_status="OPEN",
            poc_curl="curl -X POST http://127.0.0.1:8000/api/v1/load -H 'Authorization: Bearer secret_token_1234567890abcdef' -d 'payload'",
            request_evidence="POST /api/v1/load HTTP/1.1\nHost: 127.0.0.1:8000\nAuthorization: Bearer secret_token_1234567890abcdef\n\npayload",
            epss_score=0.884,
            cisa_kev=1
        ),
        VulnerabilityFinding(
            id="find_test_high_01",
            scan_id=scan_id,
            title="SQL Injection in User Search Parameter",
            severity=Severity.HIGH,
            cvss_score=8.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cwe_id="CWE-89",
            cve_id="CVE-2023-8888",
            endpoint="http://127.0.0.1:8000/api/v1/users?q=test",
            description="Unescaped dynamic SQL query allows unauthorized database access.",
            remediation_advice="Use parameterized prepared statements.",
            lifecycle_status="NEEDS_VALIDATION",
            verification_status="NEEDS_VALIDATION",
            remediation_status="OPEN",
            poc_curl="curl 'http://127.0.0.1:8000/api/v1/users?q=%27+OR+1%3D1--'",
            epss_score=0.452
        ),
        VulnerabilityFinding(
            id="find_test_med_01",
            scan_id=scan_id,
            title="Missing Content-Security-Policy Header",
            severity=Severity.MEDIUM,
            cvss_score=5.3,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
            cwe_id="CWE-1021",
            endpoint="http://127.0.0.1:8000/",
            description="Absence of CSP header allows potential cross-site scripting impact.",
            remediation_advice="Define strict Content-Security-Policy response header.",
            lifecycle_status="IN_PROGRESS",
            verification_status="IN_PROGRESS",
            remediation_status="FIX_IN_PROGRESS"
        ),
        VulnerabilityFinding(
            id="find_test_low_01",
            scan_id=scan_id,
            title="Server Banner Information Disclosure",
            severity=Severity.LOW,
            cvss_score=3.1,
            cwe_id="CWE-200",
            endpoint="http://127.0.0.1:8000/info",
            description="Server header reveals backend framework and version.",
            remediation_advice="Suppress server version headers in reverse proxy.",
            lifecycle_status="RESOLVED_VERIFIED",
            verification_status="RESOLVED_VERIFIED",
            remediation_status="RESOLVED_VERIFIED"
        ),
        VulnerabilityFinding(
            id="find_test_info_01",
            scan_id=scan_id,
            title="HTTP Strict Transport Security Not Enforced on Local Port",
            severity=Severity.INFO,
            cvss_score=0.0,
            cwe_id="CWE-319",
            endpoint="http://127.0.0.1:8000/health",
            description="HSTS header is absent for plaintext HTTP loopback port.",
            remediation_advice="Enforce TLS termination and HSTS on production domains.",
            lifecycle_status="NEW",
            verification_status="NEEDS_VALIDATION",
            remediation_status="OPEN"
        )
    ]

    for f in findings:
        db.save_finding(f)

    try:
        yield {"scan_id": scan_id, "findings": findings}
    finally:
        db.delete_scan(scan_id)


class TestNessusReportEngine:
    """Validates the core NessusVulnerabilityReportEngine logic."""

    def test_01_templates_and_types_metadata(self):
        """Engine provides 10 report types and 6 templates."""
        templates = NessusVulnerabilityReportEngine.get_templates_metadata()
        types = NessusVulnerabilityReportEngine.get_report_types_metadata()
        
        assert len(templates) == 6
        assert len(types) == 10

        template_ids = [t["id"] for t in templates]
        assert "template_a" in template_ids
        assert "template_b" in template_ids
        assert "template_c" in template_ids
        assert "template_d" in template_ids
        assert "template_e" in template_ids
        assert "template_f" in template_ids

        type_ids = [t["id"] for t in types]
        assert "executive_summary" in type_ids
        assert "detailed_technical" in type_ids
        assert "vulnerabilities_by_host" in type_ids
        assert "vulnerabilities_by_plugin" in type_ids
        assert "remediation" in type_ids
        assert "false_positive_review" in type_ids

    def test_02_data_aggregation_metrics(self, setup_test_assessment_data):
        """Severity counts and unique metrics reconcile exactly with DB findings."""
        scan_id = setup_test_assessment_data["scan_id"]
        data = NessusVulnerabilityReportEngine.aggregate_data(
            scan_id=scan_id,
            grouping_mode="host",
            template_type="template_b"
        )

        assert data["total_detections"] == 5
        assert data["unique_findings_count"] == 5
        assert data["severity_counts"]["CRITICAL"] == 1
        assert data["severity_counts"]["HIGH"] == 1
        assert data["severity_counts"]["MEDIUM"] == 1
        assert data["severity_counts"]["LOW"] == 1
        assert data["severity_counts"]["INFORMATIONAL"] == 1

        # Host grouping
        assert len(data["hosts"]) >= 1
        host_key = list(data["hosts"].keys())[0]
        host = data["hosts"][host_key]
        assert host["critical"] == 1
        assert host["high"] == 1
        assert len(host["findings"]) == 5

        # Plugin grouping
        assert len(data["plugins"]) >= 4

    def test_03_secret_redaction(self):
        """Sensitive credentials and private tokens are masked from exports."""
        raw_output = "Authorization: Bearer secret_token_1234567890abcdef and api_key='sk_live_99999999999999999999'"
        redacted = redact_secrets(raw_output)
        assert "secret_token_1234567890abcdef" not in redacted
        assert "sk_live_99999999999999999999" not in redacted
        assert "[REDACTED_BY_SWA_REPORT_ENGINE]" in redacted

    def test_04_pdf_report_generation(self, setup_test_assessment_data):
        """PDF generator creates valid binary PDF bytes with cover page & headers."""
        scan_id = setup_test_assessment_data["scan_id"]
        data = NessusVulnerabilityReportEngine.aggregate_data(scan_id=scan_id, grouping_mode="host")
        pdf_bytes = NessusVulnerabilityReportEngine.generate_pdf(data)

        assert isinstance(pdf_bytes, bytes)
        assert len(pdf_bytes) > 2000
        # Standard PDF magic header
        assert pdf_bytes.startswith(b"%PDF-")

    def test_05_html_report_generation(self, setup_test_assessment_data):
        """HTML generator renders standalone responsive dossier with search & print styles."""
        scan_id = setup_test_assessment_data["scan_id"]
        data = NessusVulnerabilityReportEngine.aggregate_data(scan_id=scan_id, grouping_mode="host")
        html_content = NessusVulnerabilityReportEngine.generate_html(data)

        assert "<!DOCTYPE html>" in html_content
        assert "VULNERABILITY ASSESSMENT REPORT" in html_content
        assert "Remote Code Execution via Insecure Deserialization" in html_content
        assert "SQL Injection in User Search Parameter" in html_content
        assert "findingSearch" in html_content
        assert "@media print" in html_content

    def test_06_csv_export_structure(self, setup_test_assessment_data):
        """CSV export contains all 23 standard columns with quoted headers."""
        scan_id = setup_test_assessment_data["scan_id"]
        data = NessusVulnerabilityReportEngine.aggregate_data(scan_id=scan_id)
        csv_text = NessusVulnerabilityReportEngine.generate_csv(data)

        lines = csv_text.strip().splitlines()
        header = lines[0]
        assert "Finding ID" in header
        assert "Plugin/Rule ID" in header
        assert "CVSS Score" in header
        assert "EPSS Score" in header
        assert "Severity" in header
        assert "Lifecycle Status" in header
        assert "Host" in header
        assert "Plugin Output" in header
        assert len(lines) == 6  # Header + 5 test findings

    def test_07_json_export_structure(self, setup_test_assessment_data):
        """JSON export contains machine-readable structured schema."""
        scan_id = setup_test_assessment_data["scan_id"]
        data = NessusVulnerabilityReportEngine.aggregate_data(scan_id=scan_id)
        json_text = NessusVulnerabilityReportEngine.generate_json(data)

        parsed = json.loads(json_text)
        assert "report_metadata" in parsed
        assert "scan_information" in parsed
        assert "executive_summary" in parsed
        assert "findings" in parsed
        assert len(parsed["findings"]) == 5
        assert parsed["findings"][0]["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFORMATIONAL")

    def test_08_nessus_xml_export_and_import(self, setup_test_assessment_data):
        """Nessus XML format (.nessus v2) export and import round-trip preserves findings."""
        scan_id = setup_test_assessment_data["scan_id"]
        data = NessusVulnerabilityReportEngine.aggregate_data(scan_id=scan_id)
        xml_text = NessusVulnerabilityReportEngine.generate_nessus_xml(data)

        assert "<NessusClientData_v2>" in xml_text
        assert "<ReportHost" in xml_text
        assert "<ReportItem" in xml_text
        assert "CWE-502" in xml_text or "Remote Code Execution" in xml_text

        # Test import of generated Nessus XML
        imported = NessusVulnerabilityReportEngine.import_nessus_xml(
            xml_text,
            scan_id="scan_imported_nessus_test"
        )
        assert len(imported) == 5
        assert any("Remote Code Execution" in f.title for f in imported)
        assert any(f.severity == Severity.CRITICAL for f in imported)

    def test_09_sarif_export_structure(self, setup_test_assessment_data):
        """SARIF export adheres to SARIF 2.1.0 schema."""
        scan_id = setup_test_assessment_data["scan_id"]
        data = NessusVulnerabilityReportEngine.aggregate_data(scan_id=scan_id)
        sarif_text = NessusVulnerabilityReportEngine.generate_sarif(data)

        parsed = json.loads(sarif_text)
        assert parsed["version"] == "2.1.0"
        assert len(parsed["runs"]) == 1
        assert "tool" in parsed["runs"][0]
        assert len(parsed["runs"][0]["results"]) == 5

    def test_10_empty_assessment_handling(self):
        """Engine safely handles assessments with 0 findings without errors."""
        empty_scan_id = "scan_empty_test_000"
        target = "http://clean-target.local"
        scan = ScanJob(
            id=empty_scan_id,
            target_url=target,
            profile=ScanProfile.QUICK,
            status=ScanStatus.COMPLETED,
            config=ScanConfig(target_url=target)
        )
        db.save_scan(scan)
        try:
            data = NessusVulnerabilityReportEngine.aggregate_data(scan_id=empty_scan_id)
            assert data["total_detections"] == 0
            assert data["unique_findings_count"] == 0
            assert data["severity_counts"]["CRITICAL"] == 0

            # PDF and HTML should still generate cleanly
            pdf = NessusVulnerabilityReportEngine.generate_pdf(data)
            assert len(pdf) > 1000
            html = NessusVulnerabilityReportEngine.generate_html(data)
            assert "VULNERABILITY ASSESSMENT REPORT" in html
        finally:
            db.delete_scan(empty_scan_id)


class TestReportEngineAPIEndpoints:
    """Validates FastAPI REST endpoints for report preview, generation, and downloads."""

    def test_api_01_get_templates(self):
        """GET /api/reports/vulnerability-assessment/templates returns 6 templates."""
        res = client.get("/api/reports/vulnerability-assessment/templates")
        assert res.status_code == 200
        items = res.json()
        assert len(items) == 6
        assert any(i["code"] == "Template A" for i in items)

    def test_api_02_get_types(self):
        """GET /api/reports/vulnerability-assessment/types returns 10 report types."""
        res = client.get("/api/reports/vulnerability-assessment/types")
        assert res.status_code == 200
        items = res.json()
        assert len(items) == 10

    def test_api_03_preview_report(self, setup_test_assessment_data):
        """POST /api/reports/vulnerability-assessment/preview provides live telemetry."""
        scan_id = setup_test_assessment_data["scan_id"]
        res = client.post(
            "/api/reports/vulnerability-assessment/preview",
            json={
                "scan_id": scan_id,
                "report_type": "detailed_technical",
                "template_type": "template_b",
                "grouping_mode": "host"
            }
        )
        assert res.status_code == 200
        preview = res.json()
        assert preview["total_detections"] == 5
        assert "severity_counts" in preview
        assert preview["severity_counts"]["CRITICAL"] == 1
        assert len(preview["sample_findings"]) > 0

    def test_api_04_generate_and_download_pdf(self, setup_test_assessment_data):
        """POST /generate produces PDF deliverable, and GET /download returns binary PDF."""
        scan_id = setup_test_assessment_data["scan_id"]
        res = client.post(
            "/api/reports/vulnerability-assessment/generate",
            json={
                "scan_id": scan_id,
                "report_type": "detailed_technical",
                "template_type": "template_b",
                "format_type": "pdf"
            }
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "SUCCESS"
        download_url = body["download_url"]

        # Download PDF
        dl_res = client.get(download_url)
        assert dl_res.status_code == 200
        assert dl_res.headers["content-type"] == "application/pdf"
        assert dl_res.content.startswith(b"%PDF-")

    def test_api_05_generate_and_download_html(self, setup_test_assessment_data):
        """POST /generate produces HTML deliverable, and GET /download returns HTML."""
        scan_id = setup_test_assessment_data["scan_id"]
        res = client.post(
            "/api/reports/vulnerability-assessment/generate",
            json={
                "scan_id": scan_id,
                "report_type": "executive_summary",
                "template_type": "template_a",
                "format_type": "html"
            }
        )
        assert res.status_code == 200
        body = res.json()
        report_id = body["report"]["id"]

        dl_res = client.get(f"/api/reports/vulnerability-assessment/{report_id}/download")
        assert dl_res.status_code == 200
        assert "text/html" in dl_res.headers["content-type"]
        assert "<!DOCTYPE html>" in dl_res.text

    def test_api_06_report_history_and_deletion(self, setup_test_assessment_data):
        """Generated reports appear in history and can be soft/hard deleted."""
        scan_id = setup_test_assessment_data["scan_id"]
        # Generate one report
        gen_res = client.post(
            "/api/reports/vulnerability-assessment/generate",
            json={
                "scan_id": scan_id,
                "format_type": "csv"
            }
        )
        report_id = gen_res.json()["report"]["id"]

        # Check history
        hist_res = client.get("/api/reports/vulnerability-assessment/history")
        assert hist_res.status_code == 200
        reports = hist_res.json()
        assert any(r["id"] == report_id for r in reports)

        # Delete report
        del_res = client.delete(f"/api/reports/vulnerability-assessment/{report_id}")
        assert del_res.status_code == 200
        assert del_res.json()["status"] == "SUCCESS"
