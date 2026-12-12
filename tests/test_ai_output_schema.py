"""Tests for the AI output schemas (guardrails on untrusted model output)."""

import pytest
from pydantic import ValidationError

from core.ai_output_schema import PocAnalysis, RemediationSuggestion


class TestPocAnalysis:
    def test_defaults_are_not_verified(self):
        assert PocAnalysis().verified is False
        assert PocAnalysis().evidence_observed is False

    def test_verified_accepts_only_real_booleans(self):
        assert PocAnalysis(verified=True).verified is True
        for sloppy in ("yes", "true", 1, "1"):
            with pytest.raises(ValidationError):
                PocAnalysis(verified=sloppy)

    def test_cvss_score_is_bounded(self):
        assert PocAnalysis(cvss_score="8.5").cvss_score == 8.5  # numeric string is fine
        for bad in (-0.1, 10.1, 999):
            with pytest.raises(ValidationError):
                PocAnalysis(cvss_score=bad)

    def test_cvss_vector_must_be_cvss_shaped(self):
        assert PocAnalysis(cvss_vector="CVSS:3.1/AV:N/AC:L").cvss_vector.startswith("CVSS:")
        with pytest.raises(ValidationError):
            PocAnalysis(cvss_vector="high")

    def test_unknown_fields_are_ignored(self):
        out = PocAnalysis(verified=False, magic_confidence=99)
        assert "magic_confidence" not in out.model_dump()

    def test_non_dict_payload_is_rejected(self):
        with pytest.raises(ValidationError):
            PocAnalysis.model_validate(["not", "a", "dict"])


class TestRemediationSuggestion:
    def test_advice_is_required(self):
        with pytest.raises(ValidationError):
            RemediationSuggestion(patch="x")

    def test_patch_is_optional(self):
        out = RemediationSuggestion(advice="Parameterize queries.")
        assert out.patch is None
        assert out.model_dump()["advice"] == "Parameterize queries."
