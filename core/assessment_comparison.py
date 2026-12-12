"""
SNMK Assessment Comparison
==========================
Compares two assessments and classifies what changed.

Identity uses a stable fingerprint - normalized vulnerability type + affected
endpoint + CWE - never title similarity alone.  The comparison also reports
compatibility and coverage:

* a different target is flagged (results are still shown, but marked);
* if the newer scan is incomplete, a finding that disappeared is reported as
  UNCONFIRMED (it may simply not have been scanned), never as "resolved".
"""

from __future__ import annotations

import re
from typing import Any


def _field(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def _severity(item: Any) -> str:
    raw = _field(item, "severity")
    return str(getattr(raw, "value", raw) or "UNCLASSIFIED").upper()


def _normalize_endpoint(endpoint: str | None) -> str:
    text = str(endpoint or "").strip().lower()
    text = re.sub(r"^https?://", "", text)
    return text.split("?")[0].rstrip("/") or "unknown"


def finding_fingerprint(item: Any) -> str:
    """Stable finding identity (v2).

    Two findings are the same only when the vulnerability type, endpoint,
    CWE, HTTP method, parameter and affected asset all match. Title, CWE or
    endpoint alone are never enough to merge distinct vulnerabilities.
    """
    title = str(_field(item, "title") or "").lower()
    vuln_type = re.sub(r"[^a-z0-9]+", "-", title).strip("-") or str(_field(item, "id") or "unknown")
    cwe = str(_field(item, "cwe_id") or "").upper() or "CWE-UNKNOWN"
    method = str(_field(item, "method") or "GET").strip().upper()
    parameter = str(_field(item, "parameter") or "").strip().lower() or "no-param"
    asset = str(_field(item, "affected_asset") or "").strip().lower() or "same-asset"
    return (
        f"v2|{vuln_type}|{_normalize_endpoint(_field(item, 'endpoint'))}"
        f"|{cwe}|{method}|{parameter}|{asset}"
    )


def _summary_item(item: Any, fingerprint: str) -> dict[str, Any]:
    return {
        "fingerprint": fingerprint,
        "id": _field(item, "id"),
        "title": _field(item, "title"),
        "severity": _severity(item),
        "endpoint": _field(item, "endpoint"),
        "cwe_id": _field(item, "cwe_id"),
        "verified": bool(_field(item, "verified") or False),
        "remediation_status": _field(item, "remediation_status"),
        "lifecycle_status": _field(item, "lifecycle_status"),
    }


def _severity_counts(findings: list[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in findings:
        counts[_severity(item)] = counts.get(_severity(item), 0) + 1
    return counts


def compare_assessments(
    base: dict[str, Any],
    compare: dict[str, Any],
    base_findings: list[Any],
    compare_findings: list[Any],
    base_transactions: list[dict[str, Any]] | None = None,
    compare_transactions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Returns a structured, evidence-preserving comparison."""
    notes: list[str] = []
    base_target = str(base.get("target_url") or base.get("target") or "")
    compare_target = str(compare.get("target_url") or compare.get("target") or "")
    compatible = (not base_target or not compare_target or base_target == compare_target)
    if not compatible:
        notes.append(
            f"Different targets: '{base_target}' vs '{compare_target}'. Findings are matched by fingerprint only."
        )

    compare_complete = str(compare.get("status") or "").upper() in ("COMPLETED", "SUCCESS")
    if not compare_complete:
        notes.append(
            f"The newer assessment is {compare.get('status') or 'unknown'}; disappeared findings are UNCONFIRMED, not resolved."
        )
    if base.get("profile") and compare.get("profile") and base.get("profile") != compare.get("profile"):
        notes.append(f"Different scan profiles: {base.get('profile')} vs {compare.get('profile')}.")

    base_map = {finding_fingerprint(item): item for item in base_findings}
    compare_map = {finding_fingerprint(item): item for item in compare_findings}

    new_findings = []
    resolved = []
    unconfirmed = []
    recurring = []
    severity_changes = []
    verification_changes = []
    remediation_changes = []

    for fingerprint, item in compare_map.items():
        if fingerprint not in base_map:
            new_findings.append(_summary_item(item, fingerprint))
            continue
        previous = base_map[fingerprint]
        current = _summary_item(item, fingerprint)
        old = _summary_item(previous, fingerprint)
        recurring.append(current)
        if old["severity"] != current["severity"]:
            severity_changes.append({"fingerprint": fingerprint, "from": old["severity"], "to": current["severity"], "title": current["title"]})
        if old["verified"] != current["verified"]:
            verification_changes.append({"fingerprint": fingerprint, "from": old["verified"], "to": current["verified"], "title": current["title"]})
        if old["remediation_status"] != current["remediation_status"]:
            remediation_changes.append({"fingerprint": fingerprint, "from": old["remediation_status"], "to": current["remediation_status"], "title": current["title"]})

    for fingerprint, item in base_map.items():
        if fingerprint not in compare_map:
            entry = _summary_item(item, fingerprint)
            if compare_complete:
                resolved.append(entry)
            else:
                unconfirmed.append(entry)

    # HTTP response changes for endpoints observed in both assessments.
    def latest_status(transactions):
        latest: dict[str, Any] = {}
        for txn in transactions or []:
            endpoint = str(txn.get("endpoint_path") or "")
            if endpoint and endpoint not in latest:
                latest[endpoint] = txn.get("http_status_code")
        return latest

    old_status = latest_status(base_transactions)
    new_status = latest_status(compare_transactions)
    http_changes = [
        {"endpoint": endpoint, "from": old_status[endpoint], "to": new_status[endpoint]}
        for endpoint in sorted(set(old_status) & set(new_status))
        if old_status[endpoint] != new_status[endpoint]
    ]

    return {
        "success": True,
        "base_scan": base.get("id"),
        "compare_scan": compare.get("id"),
        "compatible": compatible,
        "compatibility_notes": notes,
        "coverage": {"compare_scan_complete": compare_complete},
        "summary": {
            "base_total": len(base_findings),
            "compare_total": len(compare_findings),
            "new": len(new_findings),
            "resolved": len(resolved),
            "unconfirmed": len(unconfirmed),
            "recurring": len(recurring),
            "severity_changed": len(severity_changes),
            "verification_changed": len(verification_changes),
            "remediation_changed": len(remediation_changes),
            "http_status_changed": len(http_changes),
        },
        "severity": {
            "base": _severity_counts(base_findings),
            "compare": _severity_counts(compare_findings),
        },
        "new_findings": new_findings,
        "resolved_findings": resolved,
        "unconfirmed_findings": unconfirmed,
        "recurring_findings": recurring,
        "severity_changes": severity_changes,
        "verification_changes": verification_changes,
        "remediation_changes": remediation_changes,
        "http_status_changes": http_changes,
    }
