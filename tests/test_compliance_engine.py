"""Compliance mapping engine tests (pure functions, synthetic findings)."""
from core.compliance_engine import assess_all, assess_framework


def finding(fid, *, severity="HIGH", cwe="CWE-89", owasp=None, lifecycle="NEW", remediation="OPEN", title="SQL Injection"):
    return {
        "id": fid, "title": title, "severity": severity, "cwe_id": cwe,
        "owasp_category": owasp, "lifecycle_status": lifecycle, "remediation_status": remediation,
        "description": title,
    }


def test_owasp_category_mapping():
    result = assess_framework("OWASP_WEB_2021", [finding("f1", owasp="A03:2021-Injection")])
    a03 = next(c for c in result["controls"] if c["control_id"] == "A03")
    assert a03["status"] == "OPEN_ISSUES"
    assert "f1" in a03["related_findings"]
    a01 = next(c for c in result["controls"] if c["control_id"] == "A01")
    assert a01["status"] == "NOT_ASSESSED"


def test_cwe_derives_owasp_category():
    result = assess_framework("OWASP_WEB_2021", [finding("f1", cwe="CWE-79", title="Reflected XSS")])
    a03 = next(c for c in result["controls"] if c["control_id"] == "A03")
    assert a03["related_count"] == 1


def test_unknown_cwe_is_not_forced_into_owasp():
    result = assess_framework("OWASP_WEB_2021", [finding("f1", cwe="CWE-999999")])
    assert all(c["status"] == "NOT_ASSESSED" for c in result["controls"])


def test_cwe_framework_is_dynamic_from_observed_weaknesses():
    result = assess_framework("CWE", [finding("f1", cwe="CWE-89"), finding("f2", cwe="CWE-79")])
    ids = {c["control_id"] for c in result["controls"]}
    assert ids == {"CWE-79", "CWE-89"}


def test_status_open_closed_and_partial():
    open_result = assess_framework("PCI_DSS_4", [finding("f1")])
    control = next(c for c in open_result["controls"] if c["control_id"] == "6.2.4")
    assert control["status"] == "OPEN_ISSUES"

    closed = [finding("f1", lifecycle="RESOLVED_VERIFIED", remediation="RESOLVED")]
    closed_result = assess_framework("PCI_DSS_4", closed)
    control = next(c for c in closed_result["controls"] if c["control_id"] == "6.2.4")
    assert control["status"] == "ADDRESSED"
    assert closed_result["controls_addressed"] >= 1

    mixed = [finding("f1"), finding("f2", lifecycle="RESOLVED_VERIFIED")]
    mixed_result = assess_framework("PCI_DSS_4", mixed)
    control = next(c for c in mixed_result["controls"] if c["control_id"] == "6.2.4")
    assert control["status"] == "PARTIALLY_ADDRESSED"


def test_accepted_risk_and_false_positive_count_as_closed():
    result = assess_framework("SOC2", [finding("f1", lifecycle="ACCEPTED_RISK"),
                                       finding("f2", lifecycle="FALSE_POSITIVE")])
    cc71 = next(c for c in result["controls"] if c["control_id"] == "CC7.1")
    assert cc71["status"] == "ADDRESSED"


def test_no_findings_means_not_assessed_never_compliant():
    result = assess_all([])
    for fw in result["frameworks"].values():
        for control in fw["controls"]:
            assert control["status"] == "NOT_ASSESSED"
        assert fw["remediation_pct"] == 0.0


def test_cvss_buckets_are_exact():
    result = assess_framework("CVSS", [finding("f1", severity="CRITICAL")])
    buckets = {c["control_id"]: c["status"] for c in result["controls"]}
    assert buckets["CRITICAL_9+"] == "OPEN_ISSUES"
    assert buckets["HIGH_7-8.9"] == "NOT_ASSESSED"
    assert buckets["MEDIUM_4-6.9"] == "NOT_ASSESSED"


def test_coverage_vs_remediation_percentage():
    findings = [finding("f1", lifecycle="RESOLVED_VERIFIED")]
    result = assess_framework("NIST_CSF_2", findings)
    assert result["controls_assessed"] >= 1
    assert result["coverage_pct"] > 0
    assert result["remediation_pct"] == 100.0


def test_custom_controls_with_and_without_matcher():
    custom = {
        "CUST-1": {"title": "No SQLi in payments", "description": "x", "match_cwe": "CWE-89"},
        "CUST-2": {"title": "Manual review only", "description": "y"},
    }
    result = assess_all([finding("f1")], custom)
    controls = {c["control_id"]: c for c in result["frameworks"]["CUSTOM"]["controls"]}
    assert controls["CUST-1"]["status"] == "OPEN_ISSUES"
    assert controls["CUST-2"]["status"] == "NOT_ASSESSED"


def test_honesty_note_and_disclaimer():
    result = assess_all([finding("f1")])
    assert "not an audit" in result["disclaimer"].lower()
    for fw in result["frameworks"].values():
        assert "not an audit conclusion" in fw["note"]


def test_owasp_api_mapping_from_text():
    f = finding("f1", cwe=None, title="API1:2023 BOLA on order endpoint")
    result = assess_framework("OWASP_API_2023", [f])
    api1 = next(c for c in result["controls"] if c["control_id"] == "API1")
    assert api1["status"] == "OPEN_ISSUES"


def test_total_open_findings_counts_lifecycle():
    findings = [finding("f1"), finding("f2", lifecycle="RESOLVED_VERIFIED"), finding("f3", lifecycle="DUPLICATE")]
    result = assess_all(findings)
    assert result["totals"]["findings"] == 3
    assert result["totals"]["open_findings"] == 1
