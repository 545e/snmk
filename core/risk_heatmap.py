"""
SNMK Risk Heatmap
=================
Business-risk view of findings: likelihood x impact.

Technical severity (CVSS) is only ONE input. The rules below are documented,
deterministic and testable:

IMPACT (from what was measured)
  * CVSS >= 7.0 or severity CRITICAL/HIGH       -> High
  * CVSS >= 4.0 or severity MEDIUM              -> Medium
  * CVSS > 0    or severity LOW/INFO            -> Low
  * no CVSS and no severity                    -> None (Unclassified)

LIKELIHOOD (from evidence, not from severity)
  * PoC verified (or verified flag true)                     -> High
  * stored request/response evidence present                 -> Medium
  * scanner detected only, no evidence                      -> Low
  * EPSS >= 0.50 raises one level, EPSS >= 0.90 raises two   (capped at High)

RISK MATRIX (likelihood x impact)
  High/High -> Critical   High/Medium -> High   Medium/High -> High
  High/Low  -> Medium     Medium/Medium -> Medium  Low/High -> Medium
  Medium/Low -> Low       Low/Medium -> Low     Low/Low -> Low

A finding without usable impact data is reported as Unclassified and is NOT
placed in a heatmap cell.
"""

from __future__ import annotations

from typing import Any

IMPACT_LEVELS = ("Low", "Medium", "High")
LIKELIHOOD_LEVELS = ("Low", "Medium", "High")
RISK_LEVELS = ("Critical", "High", "Medium", "Low")

RISK_MATRIX: dict[str, dict[str, str]] = {
    "High": {"High": "Critical", "Medium": "High", "Low": "Medium"},
    "Medium": {"High": "High", "Medium": "Medium", "Low": "Low"},
    "Low": {"High": "Medium", "Medium": "Low", "Low": "Low"},
}

_SEVERITY_IMPACT = {
    "CRITICAL": "High",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFO": "Low",
    "INFORMATIONAL": "Low",
    "NONE": "Low",
}


def _field(finding: Any, name: str, default: Any = None) -> Any:
    if isinstance(finding, dict):
        return finding.get(name, default)
    return getattr(finding, name, default)


def _severity(finding: Any) -> str:
    value = _field(finding, "severity")
    value = getattr(value, "value", value)
    return str(value or "").upper()


def classify_impact(finding: Any) -> str | None:
    """Impact from measured severity data; None when nothing is available."""
    try:
        cvss = float(_field(finding, "cvss_score") or 0)
    except (TypeError, ValueError):
        cvss = 0.0
    severity = _severity(finding)
    if cvss >= 7.0 or severity in ("CRITICAL", "HIGH"):
        return "High"
    if cvss >= 4.0 or severity == "MEDIUM":
        return "Medium"
    if cvss > 0 or severity in _SEVERITY_IMPACT:
        return "Low"
    return None


def classify_likelihood(finding: Any) -> str:
    """Likelihood from evidence and exploit intelligence, never from severity."""
    poc_state = str(_field(finding, "poc_verification_state") or "").upper()
    verified = bool(_field(finding, "verified") or False)
    has_evidence = bool(
        _field(finding, "response_evidence")
        or _field(finding, "request_evidence")
        or _field(finding, "poc_curl")
    )
    if verified or poc_state == "POC VERIFIED":
        level = 2
    elif has_evidence:
        level = 1
    else:
        level = 0

    try:
        epss = float(_field(finding, "epss_score") or 0)
    except (TypeError, ValueError):
        epss = 0.0
    if epss >= 0.90:
        level += 2
    elif epss >= 0.50:
        level += 1
    return LIKELIHOOD_LEVELS[min(level, 2)]


def business_risk(likelihood: str, impact: str) -> str:
    return RISK_MATRIX[likelihood][impact]


def build_heatmap(findings: list[Any]) -> dict[str, Any]:
    """Groups findings into the documented matrix and ranks remediation priority."""
    cells = {
        f"{likelihood}/{impact}": {"likelihood": likelihood, "impact": impact, "risk": business_risk(likelihood, impact), "findings": []}
        for likelihood in LIKELIHOOD_LEVELS
        for impact in IMPACT_LEVELS
    }
    unclassified: list[dict[str, Any]] = []
    risk_counts = {level: 0 for level in RISK_LEVELS}

    for finding in findings:
        impact = classify_impact(finding)
        likelihood = classify_likelihood(finding)
        entry = {
            "id": _field(finding, "id"),
            "title": _field(finding, "title"),
            "severity": _severity(finding),
            "cvss_score": _field(finding, "cvss_score"),
            "likelihood": likelihood,
            "impact": impact,
        }
        if impact is None:
            unclassified.append(entry)
            continue
        cell = cells[f"{likelihood}/{impact}"]
        cell["findings"].append(entry)
        risk_counts[cell["risk"]] += 1

    priority_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    ranked_cells = sorted(
        cells.values(),
        key=lambda c: (priority_order[c["risk"]], -len(c["findings"])),
    )
    return {
        "success": True,
        "matrix_rule": "likelihood x impact (see core/risk_heatmap.py)",
        "levels": {"impact": list(IMPACT_LEVELS), "likelihood": list(LIKELIHOOD_LEVELS)},
        "cells": list(cells.values()),
        "ranked_cells": ranked_cells,
        "risk_counts": risk_counts,
        "classified": sum(risk_counts.values()),
        "unclassified": unclassified,
        "unclassified_count": len(unclassified),
        "total_findings": len(findings),
    }
