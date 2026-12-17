"""Clickjacking assessment tests (passive header analysis, no rendering)."""
from core.web_security.clickjacking import assess_clickjacking


def _assess(headers, cookies=None):
    return assess_clickjacking(
        {k.lower(): (v if isinstance(v, list) else [v]) for k, v in headers.items()},
        cookies or [], "https://app.example.com/", "https://app.example.com/", 200,
    )


def test_missing_protection_is_frameable_by_headers_but_not_confirmed():
    result = _assess({})
    assert result["verdict"] == "FRAMEABLE_BY_HEADERS"
    assert result["header_protection"] == "none"
    assert result["exploitability"] == "not_confirmed"
    assert result["browser_rendering_verified"] is False


def test_xfo_deny_is_protected_by_headers():
    result = _assess({"X-Frame-Options": "DENY"})
    assert result["verdict"] == "PROTECTED_BY_HEADERS"
    assert result["header_protection"] == "legacy"
    assert result["exploitability"] == "not_tested"
    assert result["browser_rendering_verified"] is False


def test_xfo_sameorigin_is_protected_by_headers():
    result = _assess({"X-Frame-Options": "SAMEORIGIN"})
    assert result["header_protection"] == "legacy"
    assert result["x_frame_options_valid"] is True
    assert "same origin" in result["sameorigin_behavior"].lower()


def test_frame_ancestors_none_is_modern():
    result = _assess({"Content-Security-Policy": "frame-ancestors 'none'"})
    assert result["header_protection"] == "modern"
    assert result["verdict"] == "PROTECTED_BY_HEADERS"


def test_frame_ancestors_wildcard_is_no_protection():
    result = _assess({"Content-Security-Policy": "frame-ancestors *"})
    assert result["header_protection"] == "none"
    assert result["verdict"] == "FRAMEABLE_BY_HEADERS"


def test_frame_ancestors_external_origin_is_partial():
    result = _assess({"Content-Security-Policy": "frame-ancestors https://partner.example"})
    assert result["header_protection"] == "restricted_external"
    assert result["verdict"] == "PARTIALLY_PROTECTED"


def test_conflicting_policies_are_detected():
    result = _assess({"X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors https://x.example"})
    assert result["conflicting_policies"] is True


def test_invalid_xfo_needs_manual_verification():
    result = _assess({"X-Frame-Options": "ALLOW-FROM https://x.example"})
    assert result["header_protection"] == "invalid"
    assert result["verdict"] == "NEEDS_MANUAL_VERIFICATION"


def test_report_only_is_not_enforced():
    result = _assess({"Content-Security-Policy-Report-Only": "frame-ancestors 'none'"})
    assert result["header_protection"] == "none"


def test_limitations_always_state_rendering_was_not_attempted():
    for headers in ({}, {"X-Frame-Options": "DENY"}):
        result = _assess(headers)
        assert "NOT confirmed" in result["limitations"] or "not confirmed" in result["limitations"].lower()
        assert result["browser_rendering_verified"] is False
