"""
SWA AI - Canonical Security Posture Scoring & Finding Normalization

This module is the single source of truth for severity penalties and letter
grades. The REST API, report generator and dashboard all consume the same
formula so a scan can never show two different grades in two places.

Scoring model (transparent and additive):
    CRITICAL -30, HIGH -18, MEDIUM -8, LOW -3, INFO -1
    score = clamp(100 - sum(penalties), 0, 100)

Grade bands:
    A >= 90, B >= 75, C >= 60, D >= 40, F < 40
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlparse

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 30,
    "HIGH": 18,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 1,
}

GRADE_BANDS: list[tuple[int, str, str, str]] = [
    (90, "A", "#10b981", "LOW RISK - Strong Security Posture"),
    (75, "B", "#3b82f6", "MODERATE RISK - Standard Defenses Active"),
    (60, "C", "#eab308", "ELEVATED RISK - Remediation Recommended"),
    (40, "D", "#f97316", "HIGH RISK - Multiple Exposures Detected"),
    (0, "F", "#ef4444", "CRITICAL RISK - Immediate Triage Required"),
]

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _field(finding: Any, name: str, default: Any = None) -> Any:
    """Read a field from an object or a plain mapping row."""
    if isinstance(finding, Mapping):
        return finding.get(name, default)
    return getattr(finding, name, default)


def _severity_of(finding: Any) -> str:
    sev = _field(finding, "severity", finding)
    return str(getattr(sev, "value", sev) or "").strip().upper()


def severity_counts(findings: Iterable[Any]) -> dict[str, int]:
    """Count findings by canonical severity name."""
    counts = {sev: 0 for sev in _SEVERITIES}
    for finding in findings:
        sev = _severity_of(finding)
        if sev in counts:
            counts[sev] += 1
    counts["TOTAL"] = sum(counts[sev] for sev in _SEVERITIES)
    return counts


def compute_posture(findings: Iterable[Any] | None = None,
                    counts: dict[str, int] | None = None) -> dict[str, Any]:
    """Compute the canonical score/grade for a collection of findings or counts."""
    if counts is None:
        counts = severity_counts(findings or [])

    penalty = sum(int(counts.get(sev, 0) or 0) * weight for sev, weight in SEVERITY_WEIGHTS.items())
    score = max(0, min(100, 100 - penalty))

    band = GRADE_BANDS[-1]
    for threshold, grade, color, risk in GRADE_BANDS:
        if score >= threshold:
            band = (threshold, grade, color, risk)
            break
    _, grade, color, risk = band

    return {
        "score": score,
        "grade": grade,
        "grade_color": color,
        "risk": risk,
        "penalties": {sev: int(counts.get(sev, 0) or 0) * weight for sev, weight in SEVERITY_WEIGHTS.items()},
        "counts": {sev: int(counts.get(sev, 0) or 0) for sev in _SEVERITIES},
        "total": int(counts.get("TOTAL", sum(int(counts.get(s, 0) or 0) for s in _SEVERITIES))),
    }


def normalize_endpoint(endpoint: str | None) -> str:
    """Host + path, lower-cased, query/fragment stripped, for stable dedup keys."""
    raw = (endpoint or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw if "://" in raw else "//" + raw.lstrip("/"))
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "/").rstrip("/") or "/"
        return f"{host}{path}".lower()
    except Exception:
        return raw.lower()


def canonical_finding_key(finding: Any) -> tuple[str, str, str]:
    """Cross-source deduplication key: normalized title + endpoint + parameter."""
    title = _NON_ALNUM_RE.sub(" ", str(_field(finding, "title", "") or "").lower()).strip()
    parameter = str(_field(finding, "parameter", "") or "").lower().strip()
    return title, normalize_endpoint(_field(finding, "endpoint", "")), parameter


def finding_evidence_hash(finding: Any) -> str:
    material = "|".join([
        str(getattr(finding, "scan_id", "") or ""),
        str(getattr(finding, "title", "") or ""),
        str(getattr(finding, "endpoint", "") or ""),
        str(getattr(finding, "parameter", "") or ""),
        str(getattr(finding, "request_evidence", "") or "")[:500],
    ])
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]


def deduplicate_findings(findings: Iterable[Any]) -> list[Any]:
    """Keep the highest-confidence/first occurrence of each logical finding."""
    seen: dict[tuple[str, str, str], Any] = {}
    for finding in findings:
        # SQLite returns 0/1 for the boolean column; Pydantic models return bool.
        if _field(finding, "verified", True) in (False, 0):
            continue
        key = canonical_finding_key(finding)
        if key not in seen:
            seen[key] = finding
    return list(seen.values())


def severity_from_score(cvss: float) -> str:
    """Map a CVSS base score to a severity label (defensive fallback only)."""
    try:
        cvss = float(cvss)
    except (TypeError, ValueError):
        return "INFO"
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    if cvss > 0.0:
        return "LOW"
    return "INFO"
