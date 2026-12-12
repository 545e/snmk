"""Regression tests for DNS zone membership in the Amass engine."""

from agents.amass_engine import is_in_zone


class TestIsInZone:
    def test_apex_and_subdomains(self):
        assert is_in_zone("example.com", "example.com")
        assert is_in_zone("api.example.com", "example.com")
        assert is_in_zone("deep.sub.example.com", "example.com")
        assert is_in_zone("API.Example.COM.", "example.com")

    def test_lookalike_suffix_is_rejected(self):
        # The classic bug: "notexample.com".endswith("example.com") is True.
        assert not is_in_zone("notexample.com", "example.com")
        assert not is_in_zone("evilexample.com", "example.com")

    def test_other_zone_is_rejected(self):
        assert not is_in_zone("example.com.evil.net", "example.com")
        assert not is_in_zone("example.org", "example.com")

    def test_empty_inputs(self):
        assert not is_in_zone("", "example.com")
        assert not is_in_zone("example.com", "")
