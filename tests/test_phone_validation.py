"""Local phone validation tests (libphonenumber). Synthetic numbers only."""
import pytest

from core.phone.validation import mask_number, validate_number


def test_indian_mobile_number():
    result = validate_number("+91 98765 43210")
    assert result["valid"] is True
    assert result["iso_country"] == "IN"
    assert result["country_name"] == "India"
    assert result["country_code"] == 91
    assert result["e164"] == "+919876543210"
    assert result["international"] == "+91 98765 43210"
    assert result["national"] == "098765 43210"
    assert result["number_type"] == "mobile"
    assert result["is_mobile"] is True
    assert result["timezones"]


def test_indian_number_without_country_code_uses_default_region():
    result = validate_number("9876543210", region="IN")
    assert result["valid"] is True
    assert result["e164"] == "+919876543210"


def test_international_number_region_independent():
    result = validate_number("+1 202 555 0143")
    assert result["valid"] is True
    assert result["iso_country"] == "US"


@pytest.mark.parametrize("bad", ["", "abc", "12", "+999999999999999999999", "<script>alert(1)</script>", "++91--987"])
def test_invalid_inputs_are_rejected_without_raising(bad):
    result = validate_number(bad)
    assert result["valid"] is False
    assert result["error"]


def test_too_long_input_rejected():
    result = validate_number("9" * 30)
    assert result["valid"] is False
    assert "too long" in result["error"].lower()


def test_number_type_classifications():
    toll_free = validate_number("+1 800 555 0199")
    assert toll_free["valid"] is True
    assert toll_free["is_toll_free"] is True


def test_formatting_normalization_is_reported():
    result = validate_number("+91-98765-43210")
    assert result["valid"] is True
    assert any("normalized" in note.lower() for note in result["formatting_notes"])


def test_mask_hides_all_but_last_three_digits():
    assert mask_number("+919876543210") == "+*********210"
    assert mask_number(None) == "Unavailable"
    assert mask_number("+123") == "***"
