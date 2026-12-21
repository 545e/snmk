"""Local single-mailbox syntax validation. Synthetic addresses only."""
from core.email_validation import validate_email_syntax


def test_valid_address_preserves_case_dots_and_plus_tag():
    result = validate_email_syntax("User.Name+tag@Example.COM")
    assert result["syntax_valid"] is True
    assert result["plus_tag_present"] is True
    assert result["local_part_case_preserved"] is True
    assert result["normalized_domain"] == "example.com"
    assert result["ascii_domain"] == "example.com"
    assert result["internationalized_mailbox_required"] is False


def test_internationalized_domain_reports_ascii_form():
    result = validate_email_syntax("user@b\u00fccher.example")
    assert result["syntax_valid"] is True
    assert result["normalized_domain"] == "b\u00fccher.example"
    assert result["ascii_domain"] == "xn--bcher-kva.example"
    assert result["internationalized_mailbox_required"] is True


def test_result_is_masked_and_never_echoes_the_local_part():
    result = validate_email_syntax("secret.person@example.com")
    assert "secret.person" not in result["masked_email"]
    assert result["masked_email"].endswith("@example.com")


def test_deliverability_is_never_claimed():
    result = validate_email_syntax("user@example.com")
    assert "mailbox existence" in result["not_checked"]
    assert "deliverability" in result["not_checked"]
    assert "ownership" in result["not_checked"]


def test_rejects_multiple_addresses_and_display_names():
    assert validate_email_syntax("a@b.com, c@d.com")["syntax_valid"] is False
    assert validate_email_syntax("Name <a@b.com>")["syntax_valid"] is False


def test_rejects_control_characters_and_header_injection():
    assert validate_email_syntax("a@b.com\nBcc: x@y.com")["syntax_valid"] is False
    assert validate_email_syntax("a\x00@b.com")["syntax_valid"] is False


def test_rejects_oversized_and_empty_input():
    assert validate_email_syntax("")["syntax_valid"] is False
    assert validate_email_syntax("a" * 250 + "@example.com")["syntax_valid"] is False
