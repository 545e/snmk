"""Security-header analysis tests (pure functions, no network)."""
from core.web_security.headers_analyzer import analyze_csp, analyze_headers, parse_csp

GOOD_HEADERS = {
    "strict-transport-security": ["max-age=31536000; includeSubDomains"],
    "content-security-policy": ["default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"],
    "x-frame-options": ["DENY"],
    "x-content-type-options": ["nosniff"],
    "referrer-policy": ["strict-origin-when-cross-origin"],
    "permissions-policy": ["camera=(), microphone=(), geolocation=()"],
    "cross-origin-opener-policy": ["same-origin"],
    "cross-origin-resource-policy": ["same-origin"],
    "cross-origin-embedder-policy": ["require-corp"],
    "cache-control": ["no-store"],
    "content-type": ["text/html; charset=utf-8"],
}


def _analyze(headers, cookies=None, url="https://app.example.com/"):
    return analyze_headers({k.lower(): v for k, v in headers.items()}, cookies or [], url, 200)


def _titles(result):
    return {f["title"] for f in result["findings"]}


def test_good_headers_score_high():
    result = _analyze(GOOD_HEADERS)
    assert result["score"] >= 90
    assert result["grade"] == "A"
    assert result["severity_counts"]["High"] == 0
    assert result["severity_counts"]["Critical"] == 0


def test_missing_headers_are_all_reported():
    result = _analyze({}, url="https://app.example.com/")
    titles = _titles(result)
    assert "Missing Strict-Transport-Security" in titles
    assert "Missing Content-Security-Policy" in titles
    assert "No clickjacking protection" in titles
    assert "Missing X-Content-Type-Options" in titles
    assert "Missing Referrer-Policy" in titles
    assert "Missing Permissions-Policy" in titles
    assert result["score"] < 40
    assert result["grade"] == "F"


def test_plain_http_target_is_high():
    result = _analyze({}, url="http://app.example.com/")
    assert "Target is served over plain HTTP" in _titles(result)
    hsts = next(o for o in result["observations"] if o["header"] == "Strict-Transport-Security")
    assert hsts["status"] == "not applicable"


def test_weak_hsts_is_medium():
    result = _analyze({**GOOD_HEADERS, "strict-transport-security": ["max-age=600"]})
    assert "Weak HSTS max-age" in _titles(result)


def test_zero_hsts_disables_protection():
    result = _analyze({**GOOD_HEADERS, "strict-transport-security": ["max-age=0"]})
    assert "HSTS disabled (max-age=0)" in _titles(result)


def test_malformed_hsts():
    result = _analyze({**GOOD_HEADERS, "strict-transport-security": ["includeSubDomains"]})
    assert "Malformed HSTS header" in _titles(result)


def test_duplicate_hsts_header_is_reported():
    result = _analyze({**GOOD_HEADERS, "strict-transport-security": ["max-age=31536000", "max-age=600"]})
    assert "Duplicate HSTS headers" in _titles(result)


def test_csp_unsafe_directives():
    csp = "default-src * 'unsafe-inline' 'unsafe-eval' data:; object-src 'self'"
    result = _analyze({**GOOD_HEADERS, "content-security-policy": [csp]})
    titles = _titles(result)
    assert "CSP allows 'unsafe-inline' scripts" in titles
    assert "CSP allows 'unsafe-eval'" in titles
    assert "CSP allows scripts from any host" in titles
    assert "CSP allows data: scripts" in titles
    assert "CSP object-src is not 'none'" in titles
    assert "CSP has no base-uri restriction" in titles


def test_multiple_csp_headers_are_analyzed_and_noted():
    csp1 = "default-src 'self'; frame-ancestors 'none'"
    csp2 = "script-src 'unsafe-inline'"
    result = _analyze({**GOOD_HEADERS, "content-security-policy": [csp1, csp2]})
    assert "Multiple CSP headers" in _titles(result)
    assert result["csp"]["policies"] == 2


def test_csp_report_only_is_medium():
    headers = {k: v for k, v in GOOD_HEADERS.items() if k != "content-security-policy"}
    headers["content-security-policy-report-only"] = ["default-src 'self'"]
    result = _analyze(headers)
    assert "CSP is report-only" in _titles(result)
    assert "Missing Content-Security-Policy" in _titles(result)


def test_parse_csp_handles_duplicate_directives():
    parsed = parse_csp("script-src 'self'; SCRIPT-SRC 'unsafe-inline'; img-src data:")
    assert parsed["script-src"] == ["'self'", "'unsafe-inline'"]
    assert parsed["img-src"] == ["data:"]


def test_analyze_csp_returns_details():
    info = analyze_csp(["default-src 'self'"], [])
    assert info["present"] is True
    assert info["details"][0]["has_default_src"] is True


def test_invalid_xfo_value():
    result = _analyze({**GOOD_HEADERS, "x-frame-options": ["ALLOW-FROM https://evil.example"]})
    assert "Invalid or obsolete X-Frame-Options" in _titles(result)


def test_duplicate_xfo():
    result = _analyze({**GOOD_HEADERS, "x-frame-options": ["DENY", "SAMEORIGIN"]})
    assert "Duplicate X-Frame-Options" in _titles(result)


def test_frame_ancestors_alone_counts_as_framing_protection():
    headers = {k: v for k, v in GOOD_HEADERS.items() if k != "x-frame-options"}
    result = _analyze(headers)
    assert "No clickjacking protection" not in _titles(result)


def test_malformed_x_content_type_options():
    result = _analyze({**GOOD_HEADERS, "x-content-type-options": ["sniff"]})
    assert "Malformed X-Content-Type-Options" in _titles(result)


def test_weak_referrer_policy():
    result = _analyze({**GOOD_HEADERS, "referrer-policy": ["unsafe-url"]})
    assert "Weak Referrer-Policy" in _titles(result)


def test_cookie_attribute_analysis_and_no_values():
    cookies = [
        "session=SECRETVALUE; Path=/",
        "badpref=SECRET2; Path=/; HttpOnly; SameSite=None",
        "ok=SECRET3; Secure; HttpOnly; SameSite=Lax",
    ]
    result = _analyze(GOOD_HEADERS, cookies=cookies)
    titles = _titles(result)
    assert "Cookie 'session' without Secure" in titles
    assert "Cookie 'session' without HttpOnly" in titles
    assert "Cookie 'session' without SameSite" in titles
    assert "Cookie 'badpref' is SameSite=None without Secure" in titles
    assert not any("SECRET" in str(c) for c in result["cookies"])
    assert not any("SECRET" in str(f) for f in result["findings"])


def test_cors_wildcard_with_credentials_is_high():
    result = _analyze({**GOOD_HEADERS, "access-control-allow-origin": ["*"],
                       "access-control-allow-credentials": ["true"]})
    assert "CORS wildcard with credentials" in _titles(result)
    finding = next(f for f in result["findings"] if f["title"] == "CORS wildcard with credentials")
    assert finding["verification"] == "Needs manual verification"


def test_cors_specific_origin_is_not_a_finding():
    result = _analyze({**GOOD_HEADERS, "access-control-allow-origin": ["https://trusted.example"]})
    assert "CORS wildcard" not in _titles(result)
    assert "CORS wildcard with credentials" not in _titles(result)


def test_technology_disclosure_is_informational():
    result = _analyze({**GOOD_HEADERS, "server": ["nginx/1.18.0"], "x-powered-by": ["Express"]})
    assert result["technology_disclosure"]["server"] == "nginx/1.18.0"
    disclosure = [f for f in result["findings"] if f["severity"] == "Informational"]
    assert len(disclosure) >= 2


def test_score_explanation_and_limitations_are_present():
    result = _analyze({})
    assert "does not prove" in result["score_explanation"]
    assert "Needs manual verification" in result["limitations"]


def test_findings_have_stable_ids_and_required_fields():
    result = _analyze({})
    first = result["findings"][0]
    for key in ("finding_id", "title", "severity", "description", "evidence", "remediation", "confidence", "verification"):
        assert key in first
    again = _analyze({})
    assert {f["finding_id"] for f in result["findings"]} == {f["finding_id"] for f in again["findings"]}


def test_expect_ct_is_reported_as_obsolete():
    result = _analyze({**GOOD_HEADERS, "expect-ct": ["max-age=86400, enforce"]})
    obs = next(o for o in result["observations"] if o["header"] == "Expect-CT")
    assert "obsolete" in obs["impact"].lower()


def test_clear_site_data_is_not_applicable_on_a_page():
    result = _analyze(GOOD_HEADERS)
    obs = next(o for o in result["observations"] if o["header"] == "Clear-Site-Data")
    assert obs["verification"] == "Not applicable"
