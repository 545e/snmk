# SNMK Formats and Reporting Audit

**Date:** 2026-11-29  
**Modules:** `reports/generator.py`, `reports/nessus_report_engine.py`, `web/server.py`, `web/api/reports.py`, `web/api/scans.py`  
**Verification Status:** VERIFIED (All 7 export formats generated, parsed, and verified via API + unit tests)

---

## 1. Formats Audited & Verified

| Format | Endpoint / Generator | MIME Type | Verification |
|---|---|---|---|
| JSON | `ReportGenerator.generate_json`, `/api/reports/export?format=json` | `application/json` | `200`, parsed with `json.loads`, includes `generated_at` UTC+IST |
| CSV | `ReportGenerator.generate_csv`, `/api/reports/export?format=csv` | `text/csv` | `200`, RFC 4180 quoted rows |
| XML | `ReportGenerator.generate_xml`, `/api/scans/{id}/report?format=xml`, `/api/reports/export?format=xml` | `application/xml` | `200`, UTF-8 XML parsed via `ET.fromstring`, `<snmk_report>` schema |
| HTML | `ReportGenerator.generate_html`, `/api/reports/export?format=html` | `text/html` | `200`, escaped target/ID inputs, SNMK shield SVG header |
| PDF | `ReportGenerator.generate_pdf`, `/api/reports/export?format=pdf` | `application/pdf` | `200`, ReportLab binary verified (`b"%PDF"`) |
| Markdown | `ReportGenerator.generate_markdown`, `/api/reports/export?format=markdown` | `text/markdown` | `200`, verified `# SNMK` structure & dual timestamp |
| SARIF 2.1.0 | `ReportGenerator.generate_sarif`, `/api/reports/export?format=sarif` | `application/sarif+json` | `200`, schema `2.1.0`, driver `"SNMK Autonomous Security Auditor"` |

---

## 2. Root Cause Fixed

- Previously `GET /api/reports/export` in `web/server.py` rejected `sarif`, `xml`, `html`, `pdf`, `docx`, and `markdown` with HTTP `400 Unsupported report format`. Both `web/server.py` and `web/api/reports.py` now dispatch all formats consistently with safe `Content-Disposition` filenames.

---

## 3. Tests Executed & Results

- Live API export check across all 7 formats on `/api/reports/export`: **all returned HTTP 200**.
- `tests/test_enterprise_improvements.py::test_all_seven_report_formats_and_branding`: **PASS**.
- `tests/test_report_engine.py`: **16 passed** (including Nessus XML import/export and secret redaction).
