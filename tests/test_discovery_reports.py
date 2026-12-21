"""Offline regression tests for assessment discovery exports."""

from io import BytesIO
from zipfile import ZipFile

import pytest

from core.models import ReconResult, ScanConfig, ScanJob, ScanProfile, ScanStatus
from reports.discovery import discovery_tables
from reports.generator import ReportGenerator


def sample_scan():
    target = "https://example.invalid"
    return ScanJob(
        id="scan_report_fixture", target_url=target, profile=ScanProfile.STANDARD,
        config=ScanConfig(target_url=target), status=ScanStatus.COMPLETED,
        recon_data=ReconResult(
            target=target,
            subdomains=[
                {"subdomain": f"host-{i}.example.invalid", "ip": "192.0.2.1",
                 "dns_confirmed": True, "status": "403"} for i in range(17)
            ],
            fuzzing_results=[
                {"path": "/private?token=hiddenValue", "status": 401, "content_length": 0},
                {"path": "/missing", "status_code": 404},
                {"path": "/broken", "status": 503},
                {"path": "/<b>markup</b>", "status": 302, "title": "hiddenValue"},
                {"path": "/incomplete", "status": None},
            ],
            fuzzed_parameters=[
                {"url": "https://user:hiddenValue@example.invalid/search?q=hiddenValue#secret",
                 "parameter": "q", "status": 200, "length": 183},
            ],
        ),
    )


def test_discovery_is_observational_and_scoped():
    scan = sample_scan()
    generator = ReportGenerator(scan, [])
    before = scan.model_dump()
    hosts, paths, params = discovery_tables(scan.recon_data)
    assert len(hosts.rows) == 17
    assert paths.rows[0] == ("/private", "401", "0")
    assert paths.rows[-1] == ("/incomplete", "-", "-")
    assert params.rows == [("/search", "q", "200", "183")]
    assert generator.findings == []
    without_records = scan.model_copy(update={"recon_data": None})
    assert generator._compute_posture() == ReportGenerator(without_records, [])._compute_posture()
    assert scan.model_dump() == before


def word_xml(generator, mode):
    with ZipFile(BytesIO(generator.generate_docx(mode))) as archive:
        return archive.read("word/document.xml").decode()


def test_detail_formats_share_records_and_executive_only_has_counts():
    scan = sample_scan()
    scan.target_url = "https://user:hiddenValue@example.invalid/test?token=hiddenValue"
    generator = ReportGenerator(scan, [])
    for text in (generator.generate_html(), generator.generate_markdown(), word_xml(generator, "combined")):
        for value in ("host-16.example.invalid", "/private", "/missing", "/broken", "503", "/search", "183"):
            assert value in text
        assert "hiddenValue" not in text
        assert "<b>markup</b>" not in text
    for text in (generator.generate_html(mode="executive"), word_xml(generator, "executive"),
                 generator.generate_markdown(mode="executive")):
        assert "Subdomains: 17" in text and "Path fuzzing: 5" in text and "Parameter fuzzing: 1" in text
        assert "host-16" not in text and "/private" not in text and "/search" not in text


def test_missing_snapshot_differs_from_empty_snapshot():
    scan = sample_scan()
    scan.recon_data = None
    assert "Coverage is unknown" in ReportGenerator(scan, []).generate_html()
    scan.recon_data = ReconResult(target=scan.target_url)
    assert "Subdomains: 0" in ReportGenerator(scan, []).generate_markdown()


@pytest.fixture
def saved_reports():
    from core.database import db
    from fastapi.testclient import TestClient
    from web.server import app

    scan = sample_scan()
    scan.recon_data.fuzzing_results.extend(
        {"path": f"/record-{i}", "status": 403} for i in range(205)
    )
    other = sample_scan()
    other.id = "scan_report_other"
    other.recon_data.subdomains = [{"subdomain": "other.example.invalid"}]
    db.save_scan(other)
    db.save_scan(scan)
    try:
        yield TestClient(app), scan.id
    finally:
        db.delete_scan(scan.id)
        db.delete_scan(other.id)


def test_report_routes_respect_selected_mode(saved_reports):
    client, sid = saved_reports
    for url in (f"/api/scans/{sid}/report?format=", f"/api/reports/export?scan_id={sid}&format="):
        pdf = client.get(url + "pdf")
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
        assert b"Discovery observations" in pdf.content
        executive = client.get(url + "pdf&mode=executive")
        assert executive.status_code == 200 and b"Discovery observations" not in executive.content
        md = client.get(url + "markdown&mode=executive")
        assert "Path fuzzing: 210" in md.text and "/record-" not in md.text
        docx = client.get(url + "docx&mode=executive")
        with ZipFile(BytesIO(docx.content)) as archive:
            xml = archive.read("word/document.xml")
            assert b"Path fuzzing: 210" in xml and b"/record-" not in xml


def test_pdf_from_saved_assessment_includes_every_page_and_no_other_scan(saved_reports, monkeypatch):
    # Inspect the final ReportLab layout pass even without an optional PDF reader.
    from reportlab.pdfgen.canvas import Canvas

    rendered = []
    show_page = Canvas.showPage

    def capture(canvas):
        if canvas.getPageNumber() == 1:
            rendered.clear()
        content = canvas.getCurrentPageContent()
        rendered.append(content.replace(r"\(", "(").replace(r"\)", ")"))
        return show_page(canvas)

    monkeypatch.setattr(Canvas, "showPage", capture)

    def checked_pages(response):
        assert response.status_code == 200
        assert response.content.startswith(b"%PDF") and response.content.rstrip().endswith(b"%%EOF")
        assert rendered
        try:
            from pypdf import PdfReader
        except ImportError:
            return list(rendered)
        return [page.extract_text() for page in PdfReader(BytesIO(response.content)).pages]

    client, sid = saved_reports
    url = f"/api/scans/{sid}/report?format=pdf"
    pdf = client.get(url + "&mode=combined")
    pages = checked_pages(pdf)
    text = "\n".join(pages)
    assert "Path fuzzing (210)" in text and "/record-204" in text
    assert "host-16.example.invalid" in text and "/search" in text
    assert "other.example.invalid" not in text and "hiddenValue" not in text
    assert all("HTTP" in page and "Bytes" in page for page in pages if "/record-" in page)
    executive = client.get(url + "&mode=executive")
    summary = checked_pages(executive)[0]
    assert "210" in summary and "Path fuzzing" in summary and "/record-" not in summary
