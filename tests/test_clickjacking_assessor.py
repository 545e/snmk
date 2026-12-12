"""
Tests for the defensive clickjacking assessor (pure header analysis).
"""

from core.clickjacking_assessor import ClickjackingAssessor


def _evaluate(headers, cookies=None):
    return ClickjackingAssessor.evaluate_response(
        target_url="https://app.example.com/",
        final_url="https://app.example.com/",
        status_code=200,
        headers=headers,
        cookie_headers=cookies or [],
    )


def test_missing_protection_is_high():
    result = _evaluate({})
    assert result["verdict"] == "VULNERABLE"
    titles = [f["title"] for f in result["findings"]]
    assert "No clickjacking protection" in titles
    assert result["summary"]["high"] == 1


def test_legacy_xfo_only_is_flagged():
    result = _evaluate({"X-Frame-Options": "DENY"})
    assert result["verdict"] == "PARTIALLY PROTECTED"
    assert any(f["title"] == "Legacy framing protection only" for f in result["findings"])


def test_full_protection_passes():
    result = _evaluate({
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    })
    assert result["verdict"] == "PROTECTED"
    assert result["findings"] == []


def test_wildcard_frame_ancestors_is_high():
    result = _evaluate({"Content-Security-Policy": "frame-ancestors *"})
    assert result["verdict"] == "VULNERABLE"
    assert any("any origin" in f["title"] for f in result["findings"])


def test_conflicting_policies_are_reported():
    result = _evaluate({
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "frame-ancestors 'self'",
    })
    assert any(f["severity"] == "INFO" and f["title"] == "Conflicting framing policies" for f in result["findings"])


def test_report_only_policy_is_not_enforced():
    result = _evaluate({
        "X-Frame-Options": "SAMEORIGIN",
        "Content-Security-Policy-Report-Only": "frame-ancestors 'none'",
    })
    assert any(f["title"] == "Framing policy is report-only" for f in result["findings"])


def test_cookie_attributes_are_checked_without_exposing_values():
    result = _evaluate(
        {"X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors 'none'"},
        cookies=[
            "session=SUPERSECRETVALUE; Path=/; HttpOnly",
            "tracking=SECRET2; Path=/; SameSite=None",
        ],
    )
    serialized = str(result)
    assert "SUPERSECRETVALUE" not in serialized
    assert "SECRET2" not in serialized
    assert any("no SameSite" in f["title"] for f in result["findings"])
    assert any("SameSite=None without Secure" in f["title"] for f in result["findings"])
    assert result["summary"]["medium"] == 1
