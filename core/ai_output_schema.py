"""Validated schemas for AI-generated output.

AI output is untrusted input: it is parsed JSON produced by a model. Every
consumer therefore validates it against one of these models before use, and
an invalid payload falls back to the deterministic heuristic path - it can
never be promoted to a confirmed finding.

Design rules mirroring the platform's honesty requirements:

* ``verified`` is a StrictBool: only JSON ``true`` counts. Strings like
  ``"yes"`` or ``1`` are rejected instead of being coerced into confirmation.
* CVSS scores must be inside 0.0-10.0 and vectors must be CVSS-shaped.
* Unknown extra keys are ignored, never trusted.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

__all__ = ["PocAnalysis", "RemediationSuggestion"]


class PocAnalysis(BaseModel):
    """Schema of ``analyze_vulnerability_poc`` output."""

    model_config = ConfigDict(extra="ignore")

    verified: StrictBool = False
    source: str = "llm"          # "llm" | "heuristic" | "verified"
    provider: str | None = None
    model: str | None = None
    evidence_observed: StrictBool = False
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    owasp_category: str | None = None
    poc_curl: str | None = None
    explanation: str | None = None
    patch_suggestion: str | None = None

    @field_validator("cvss_vector")
    @classmethod
    def _vector_shape(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if not value.startswith("CVSS:"):
            raise ValueError("cvss_vector must start with 'CVSS:'")
        return value


class RemediationSuggestion(BaseModel):
    """Schema of ``generate_remediation`` output."""

    model_config = ConfigDict(extra="ignore")

    advice: str
    patch: str | None = None
