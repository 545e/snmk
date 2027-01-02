"""SNMK V7.8 — Assessment Integrity, Scope Validation, Deduplication & Reconciliation Engine.

Provides centralized, deterministic, non-destructive analysis for:
1. Scope classification (IN_SCOPE, RELATED_INFRASTRUCTURE, OUT_OF_SCOPE, UNKNOWN_SCOPE)
2. Conservative finding deduplication (preserving all raw observations)
3. Evidence confidence classification (VERIFIED .. NOT_TESTED)
4. CVSS v3.1 severity consistency vs contextual risk rating
5. Reproducible security posture score breakdown & reconciliation
6. Truthful coverage matrix & authentication context
7. Immutable analyst review workflow (confirm, false positive, duplicate, out_of_scope, restore)
8. Database integrity & cross-workspace/project isolation checks
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from core.scoring import GRADE_BANDS, SEVERITY_WEIGHTS

def _score_to_grade(score: int) -> tuple[str, str, str]:
    for threshold, grade, color, risk in GRADE_BANDS:
        if score >= threshold:
            return grade, color, risk
    return "F", "#ef4444", "CRITICAL RISK - Immediate Triage Required"

UTC = getattr(datetime, "UTC", timezone.utc)
logger = logging.getLogger("snmk.assessment_integrity")

ALGO_VERSION = "V7.8-RECONCILED-1.0"

CONFIDENCE_STATES = frozenset({
    "VERIFIED",
    "OBSERVED",
    "NEEDS_REVIEW",
    "INCONCLUSIVE",
    "INSUFFICIENT_EVIDENCE",
    "OUT_OF_SCOPE",
    "DUPLICATE",
    "FALSE_POSITIVE",
    "NOT_TESTED",
})

SCOPE_STATES = frozenset({
    "IN_SCOPE",
    "RELATED_INFRASTRUCTURE",
    "OUT_OF_SCOPE",
    "UNKNOWN_SCOPE",
})

AUTH_CONTEXT_STATES = frozenset({
    "AUTHENTICATED",
    "UNAUTHENTICATED",
    "SESSION_EXPIRED",
    "UNKNOWN",
    "NOT_APPLICABLE",
})

EXECUTION_STATES = frozenset({
    "CREATED",
    "QUEUED",
    "RUNNING",
    "PAUSED",
    "COMPLETED",
    "COMPLETED_WITH_WARNINGS",
    "PARTIAL",
    "FAILED",
    "CANCELLED",
    "INSUFFICIENT_EVIDENCE",
})


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _get_val(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _sev_str(obj: Any) -> str:
    sev = _get_val(obj, "severity", "INFO")
    if hasattr(sev, "value"):
        sev = sev.value
    return str(sev or "INFO").upper()


def _extract_app_root(target_url: str) -> tuple[str, str, str]:
    """Return (scheme_netloc, app_root_path, hostname) from target_url."""
    parsed = urlparse((target_url or "").strip())
    host = (parsed.hostname or "").lower()
    netloc = (parsed.netloc or "").lower()
    path = parsed.path or "/"
    segments = [s for s in path.split("/") if s]
    # If target URL targets a specific application directory (e.g. /DVWA/vulnerabilities/xss_s/),
    # anchor the application scope root to its top-level application path (/DVWA/).
    app_root = f"/{segments[0]}/" if segments else "/"
    return f"{parsed.scheme.lower()}://{netloc}" if parsed.scheme and netloc else "", app_root, host


def classify_scope(
    target_url: str,
    resource_url: str,
    explicit_related_hosts: set[str] | None = None,
) -> dict[str, str]:
    """Classify an observed URL/resource against the authorized assessment target_url."""
    if not resource_url or not str(resource_url).strip():
        return {"scope_status": "UNKNOWN_SCOPE", "reason": "Resource URL not recorded."}

    t_origin, app_root, t_host = _extract_app_root(target_url)
    r_raw = str(resource_url).strip()
    r_parsed = urlparse(r_raw)
    r_host = (r_parsed.hostname or "").lower()
    r_netloc = (r_parsed.netloc or "").lower()
    r_origin = f"{r_parsed.scheme.lower()}://{r_netloc}" if r_parsed.scheme and r_netloc else ""

    if not r_host:
        return {"scope_status": "UNKNOWN_SCOPE", "reason": "Resource host could not be parsed."}

    # Check host match
    if r_host != t_host:
        if explicit_related_hosts and r_host in explicit_related_hosts:
            return {
                "scope_status": "RELATED_INFRASTRUCTURE",
                "reason": f"Host '{r_host}' is explicitly listed in related infrastructure.",
            }
        return {
            "scope_status": "OUT_OF_SCOPE",
            "reason": f"Host '{r_host}' does not match authorized target host '{t_host}'.",
        }

    # Same host: check path scope when target_url specifies an application path (e.g. /DVWA/)
    r_path = r_parsed.path or "/"
    if app_root != "/":
        norm_r_path = r_path if r_path.endswith("/") else f"{r_path}/"
        if norm_r_path.startswith(app_root) or r_path == app_root.rstrip("/"):
            return {
                "scope_status": "IN_SCOPE",
                "reason": f"Matches authorized application root '{app_root}' on '{t_host}'.",
            }
        # Host root (/) or port-level server banner/headers without a foreign app path
        if r_path in ("", "/"):
            return {
                "scope_status": "RELATED_INFRASTRUCTURE",
                "reason": f"Host-level observation on '{t_host}' outside specific application path '{app_root}'.",
            }
        return {
            "scope_status": "OUT_OF_SCOPE",
            "reason": f"Path '{r_path}' is outside authorized application root '{app_root}' on '{t_host}'.",
        }

    if t_origin and r_origin and r_origin != t_origin:
        return {
            "scope_status": "RELATED_INFRASTRUCTURE",
            "reason": f"Same host '{t_host}' on different scheme/port ({r_origin} vs {t_origin}).",
        }

    return {"scope_status": "IN_SCOPE", "reason": f"Matches authorized target origin '{t_origin}'."}


def cvss_v3_severity(score: float | None) -> str:
    """Standard CVSS v3.1 qualitative severity rating scale."""
    if score is None:
        return "UNAVAILABLE"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNAVAILABLE"
    if s <= 0.0:
        return "INFO"
    if s < 4.0:
        return "LOW"
    if s < 7.0:
        return "MEDIUM"
    if s < 9.0:
        return "HIGH"
    return "CRITICAL"


def normalize_cvss_consistency(finding: Any) -> dict[str, Any]:
    """Separate CVSS numeric/severity from contextual rating and flag mismatches."""
    raw_sev = _sev_str(finding)
    cvss_raw = _get_val(finding, "cvss_score", None)
    cvss_sev = cvss_v3_severity(cvss_raw)
    consistent = (cvss_sev == "UNAVAILABLE") or (raw_sev == cvss_sev)
    return {
        "cvss_version": "3.1" if cvss_raw is not None else "Not recorded",
        "cvss_vector": _get_val(finding, "cvss_vector", None) or "Not recorded",
        "cvss_numeric_score": cvss_raw,
        "cvss_severity": cvss_sev,
        "contextual_risk_rating": raw_sev,
        "severity_consistent": consistent,
        "rating_justification": (
            "Contextual rating matches CVSS v3.1 scale."
            if consistent
            else f"Contextual rating ({raw_sev}) differs from CVSS v3.1 scale ({cvss_sev} for score {cvss_raw}); review recommended."
        ),
    }


def _issue_signature(finding: Any) -> tuple[str, str]:
    """Conservative deduplication key: (normalized_endpoint, canonical_issue_family)."""
    endpoint = str(_get_val(finding, "endpoint", "") or "").strip().lower().rstrip("/")
    title = str(_get_val(finding, "title", "") or "").lower()
    cwe = str(_get_val(finding, "cwe_id", "") or "").upper()

    if "/server-status" in endpoint or "server-status" in title or "server status" in title:
        return (endpoint, "apache_server_status_exposure")
    if "phpmyadmin" in endpoint or "phpmyadmin" in title:
        return (endpoint, "phpmyadmin_exposure")
    if "anti-csrf" in title or "csrf" in title:
        return (endpoint, f"csrf_{cwe or 'CWE-352'}")
    if "rate-limit" in title or "rate limit" in title:
        return (endpoint, f"rate_limit_{cwe or 'CWE-307'}")
    if "http trace" in title or "xst" in title:
        return (endpoint, "http_trace_enabled")
    if "clickjacking" in title or "x-frame-options" in title:
        return (endpoint, "missing_x_frame_options")
    if "content security policy" in title or "(csp)" in title:
        return (endpoint, "missing_csp")
    if "x-content-type-options" in title:
        return (endpoint, "missing_x_content_type_options")
    if "referrer-policy" in title:
        return (endpoint, "missing_referrer_policy")
    if "permissions-policy" in title:
        return (endpoint, "missing_permissions_policy")
    if "banner disclosure" in title or "server exposures" in title:
        return (endpoint, "server_banner_disclosure")

    # Conservative fallback: exact normalized title + endpoint (never merge unrelated titles)
    norm_title = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", title)).strip()
    return (endpoint, norm_title)


def deduplicate_findings(findings: list[Any]) -> dict[str, Any]:
    """Group confirmed duplicate observations conservatively while preserving all rows."""
    groups: dict[tuple[str, str], list[Any]] = {}
    for f in findings:
        sig = _issue_signature(f)
        groups.setdefault(sig, []).append(f)

    duplicate_map: dict[str, str] = {}  # duplicate_finding_id -> primary_finding_id
    duplicate_groups: list[dict[str, Any]] = []

    for sig, items in groups.items():
        if len(items) <= 1:
            continue
        # Primary finding: prefer verified, then highest CVSS score, then richest evidence
        ordered = sorted(
            items,
            key=lambda x: (
                1 if _get_val(x, "verified", False) else 0,
                float(_get_val(x, "cvss_score", 0.0) or 0.0),
                len(str(_get_val(x, "response_evidence", "") or "")),
            ),
            reverse=True,
        )
        primary = ordered[0]
        pid = str(_get_val(primary, "id", ""))
        sup_ids = []
        for dup in ordered[1:]:
            did = str(_get_val(dup, "id", ""))
            duplicate_map[did] = pid
            sup_ids.append(did)
        duplicate_groups.append({
            "signature": f"{sig[0]} :: {sig[1]}",
            "primary_finding_id": pid,
            "primary_title": _get_val(primary, "title", ""),
            "supporting_finding_ids": sup_ids,
            "total_observations": len(items),
        })

    return {
        "duplicate_map": duplicate_map,
        "duplicate_groups": duplicate_groups,
        "unique_count": len(findings) - len(duplicate_map),
        "raw_count": len(findings),
    }


def classify_finding_confidence(
    finding: Any,
    scope_status: str,
    primary_duplicate_of: str | None = None,
    analyst_override: dict[str, Any] | None = None,
    has_http_txn: bool = False,
) -> dict[str, str]:
    """Assign an explicit evidence confidence state and justification."""
    if analyst_override and analyst_override.get("updated_status") in CONFIDENCE_STATES:
        st = analyst_override["updated_status"]
        return {
            "confidence_status": st,
            "justification": f"Analyst review ({analyst_override.get('reviewer', 'analyst')}): {analyst_override.get('justification', 'Manual override')}",
        }

    if primary_duplicate_of:
        return {
            "confidence_status": "DUPLICATE",
            "justification": f"Duplicate observation of primary finding {primary_duplicate_of}; retained as supporting evidence only.",
        }

    if scope_status == "OUT_OF_SCOPE":
        return {
            "confidence_status": "OUT_OF_SCOPE",
            "justification": "Observation falls outside the authorized target application scope; excluded from confirmed scoring.",
        }

    ev = str(_get_val(finding, "response_evidence", "") or "").strip()
    poc = str(_get_val(finding, "poc_curl", "") or "").strip()
    verified_flag = bool(_get_val(finding, "verified", False))
    state = str(_get_val(finding, "poc_verification_state", "") or "").upper()

    if state in CONFIDENCE_STATES:
        return {"confidence_status": state, "justification": "Explicitly recorded verification state."}

    if verified_flag and ev and poc:
        return {
            "confidence_status": "VERIFIED",
            "justification": "Backed by reproducible request/response evidence and verified PoC.",
        }

    if ev or has_http_txn:
        if scope_status == "RELATED_INFRASTRUCTURE":
            return {
                "confidence_status": "OBSERVED",
                "justification": "Observed on host infrastructure outside application path; requires scope/context confirmation.",
            }
        return {
            "confidence_status": "NEEDS_REVIEW",
            "justification": "Automated scanner observation with partial evidence; requires analyst verification (never auto-verified from HTTP 200 or missing header alone).",
        }

    return {
        "confidence_status": "INSUFFICIENT_EVIDENCE",
        "justification": "No captured HTTP transaction or response artifact supports this observation.",
    }


def compute_reconciled_posture(
    classified_findings: list[dict[str, Any]],
    has_sufficient_evidence: bool = True,
) -> dict[str, Any]:
    """Compute a reproducible, deduplicated, scope-aware security posture score."""
    if not has_sufficient_evidence and not classified_findings:
        return {
            "algorithm_version": ALGO_VERSION,
            "score_available": False,
            "message": "Security score unavailable — insufficient verified evidence.",
            "base_score": 100,
            "final_score": None,
            "grade": "N/A",
            "eligible_unique_findings": 0,
            "duplicate_exclusions": 0,
            "out_of_scope_exclusions": 0,
            "severity_deductions": {},
        }

    eligible: list[dict[str, Any]] = []
    dup_excluded = 0
    oos_excluded = 0
    fp_excluded = 0

    for item in classified_findings:
        conf = item["confidence_status"]
        scope = item["scope_status"]
        if conf == "DUPLICATE":
            dup_excluded += 1
            continue
        if conf in ("OUT_OF_SCOPE",) or scope == "OUT_OF_SCOPE":
            oos_excluded += 1
            continue
        if conf in ("FALSE_POSITIVE",):
            fp_excluded += 1
            continue
        eligible.append(item)

    deductions: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    total_deduction = 0

    for item in eligible:
        sev = item.get("severity", "INFO").upper()
        if sev == "INFORMATIONAL":
            sev = "INFO"
        w = SEVERITY_WEIGHTS.get(sev, 1)
        counts[sev] = counts.get(sev, 0) + 1
        deductions[sev] = deductions.get(sev, 0) + w
        total_deduction += w

    final_score = max(0, 100 - total_deduction) if eligible else 100
    grade, grade_color, risk = _score_to_grade(final_score)

    return {
        "algorithm_version": ALGO_VERSION,
        "score_available": True,
        "base_score": 100,
        "final_score": final_score,
        "grade": grade,
        "grade_color": grade_color,
        "risk": risk,
        "eligible_unique_findings": len(eligible),
        "severity_counts": counts,
        "severity_deductions": deductions,
        "total_deduction": total_deduction,
        "duplicate_exclusions": dup_excluded,
        "out_of_scope_exclusions": oos_excluded,
        "false_positive_exclusions": fp_excluded,
        "policy_note": "Out-of-scope, duplicate, and false-positive observations are excluded from score deductions.",
    }


def detect_auth_context(scan: Any, http_txns: list[dict[str, Any]]) -> dict[str, Any]:
    """Determine truthful authentication coverage state without assuming login = authenticated."""
    cfg_raw = _get_val(scan, "config_json", "{}") or "{}"
    try:
        cfg = json.loads(cfg_raw) if isinstance(cfg_raw, str) else dict(cfg_raw)
    except Exception:
        cfg = {}

    has_bearer = bool(cfg.get("auth_bearer_token"))
    headers = cfg.get("custom_headers") or {}
    has_auth_header = any(str(k).lower() in ("authorization", "cookie", "x-api-key") for k in headers)

    if has_bearer or has_auth_header:
        # Check if captured transactions show 401/403 expiry
        expired = any(int(t.get("http_status_code") or 0) == 401 for t in http_txns)
        if expired:
            return {"state": "SESSION_EXPIRED", "details": "Credentials were configured, but HTTP 401 responses were observed."}
        return {"state": "AUTHENTICATED", "details": "Explicit authentication header/token configured for assessment."}

    return {
        "state": "UNAUTHENTICATED",
        "details": "No authenticated session or bearer token was configured; assessment reflects unauthenticated reachability only.",
    }


def build_coverage_matrix(scan: Any, http_txns: list[dict[str, Any]], evidence_files: list[str]) -> list[dict[str, Any]]:
    """Build a truthful per-component coverage matrix."""
    cfg_raw = _get_val(scan, "config_json", "{}") or "{}"
    recon_raw = _get_val(scan, "recon_json", "{}") or "{}"
    try:
        cfg = json.loads(cfg_raw) if isinstance(cfg_raw, str) else dict(cfg_raw)
    except Exception:
        cfg = {}
    try:
        recon = json.loads(recon_raw) if isinstance(recon_raw, str) else dict(recon_raw)
    except Exception:
        recon = {}

    has_ports = bool(recon.get("open_ports"))
    has_fuzz = bool(recon.get("fuzzing_results"))
    has_subs = bool(recon.get("subdomains"))
    has_txns = len(http_txns) > 0
    has_nmap_xml = any(f.endswith(".xml") for f in evidence_files)

    return [
        {
            "component_name": "Port & Service Discovery",
            "component_id": "recon_ports",
            "version": "1.0",
            "selected": True,
            "applicable": True,
            "started": True,
            "completed": has_ports,
            "skipped": False,
            "blocked": False,
            "failed": False,
            "evidence_available": has_nmap_xml or has_ports,
            "reason": "TCP service discovery recorded." if has_ports else "No port observations recorded.",
        },
        {
            "component_name": "Subdomain Enumeration",
            "component_id": "amass_subdomains",
            "version": "1.0",
            "selected": bool(cfg.get("enable_subdomain_enum", True)),
            "applicable": not _extract_app_root(_get_val(scan, "target_url", ""))[2] in ("localhost", "127.0.0.1", "::1"),
            "started": bool(cfg.get("enable_subdomain_enum", True)),
            "completed": has_subs,
            "skipped": False,
            "blocked": False,
            "failed": False,
            "evidence_available": has_subs,
            "reason": "Not applicable to localhost/loopback targets." if _extract_app_root(_get_val(scan, "target_url", ""))[2] in ("localhost", "127.0.0.1", "::1") else "Subdomain discovery executed.",
        },
        {
            "component_name": "Path & Endpoint Fuzzing",
            "component_id": "fuzzer_agent",
            "version": "1.0",
            "selected": bool(cfg.get("enable_fuzzing", True)),
            "applicable": True,
            "started": bool(cfg.get("enable_fuzzing", True)),
            "completed": has_fuzz,
            "skipped": not bool(cfg.get("enable_fuzzing", True)),
            "blocked": False,
            "failed": False,
            "evidence_available": has_fuzz,
            "reason": f"{len(recon.get('fuzzing_results') or [])} path observations recorded." if has_fuzz else "No fuzzing observations saved.",
        },
        {
            "component_name": "HTTP Transaction Recorder",
            "component_id": "http_transactions",
            "version": "1.0",
            "selected": True,
            "applicable": True,
            "started": True,
            "completed": has_txns,
            "skipped": False,
            "blocked": False,
            "failed": not has_txns,
            "evidence_available": has_txns,
            "reason": f"{len(http_txns)} redacted HTTP transactions persisted." if has_txns else "No HTTP transaction records persisted for this assessment.",
        },
    ]


def ensure_review_table(conn: sqlite3.Connection) -> None:
    """Create immutable finding_review_history table if absent."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS finding_review_history (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            reviewer TEXT NOT NULL,
            original_status TEXT NOT NULL,
            updated_status TEXT NOT NULL,
            justification TEXT NOT NULL,
            evidence_reference TEXT,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_frh_scan_finding ON finding_review_history (scan_id, finding_id)")


def get_latest_reviews(conn: sqlite3.Connection, scan_id: str) -> dict[str, dict[str, Any]]:
    ensure_review_table(conn)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM finding_review_history WHERE scan_id = ? ORDER BY created_at ASC",
        (scan_id,),
    ).fetchall()
    latest: dict[str, dict[str, Any]] = {}
    for r in rows:
        latest[r["finding_id"]] = dict(r)
    return latest


def record_analyst_review(
    conn: sqlite3.Connection,
    scan_id: str,
    finding_id: str,
    reviewer: str,
    original_status: str,
    updated_status: str,
    justification: str,
    evidence_reference: str = "",
) -> dict[str, Any]:
    if updated_status not in CONFIDENCE_STATES:
        raise ValueError(f"Unsupported review status '{updated_status}'")
    ensure_review_table(conn)
    now = _utc_now()
    rid = "rev_" + hashlib.sha256(f"{scan_id}:{finding_id}:{now}".encode()).hexdigest()[:12]
    conn.execute(
        """INSERT INTO finding_review_history
           (id, scan_id, finding_id, reviewer, original_status, updated_status, justification, evidence_reference, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (rid, scan_id, finding_id, reviewer, original_status, updated_status, justification, evidence_reference, now),
    )
    conn.commit()
    return {
        "id": rid,
        "scan_id": scan_id,
        "finding_id": finding_id,
        "reviewer": reviewer,
        "original_status": original_status,
        "updated_status": updated_status,
        "justification": justification,
        "evidence_reference": evidence_reference,
        "created_at": now,
    }


def build_integrity_review(
    scan: Any,
    findings: list[Any],
    http_txns: list[dict[str, Any]] | None = None,
    evidence_files: list[str] | None = None,
    latest_reviews: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate the complete V7.8 integrity review & reconciliation object for an assessment."""
    http_txns = list(http_txns or [])
    evidence_files = list(evidence_files or [])
    latest_reviews = dict(latest_reviews or {})
    target_url = str(_get_val(scan, "target_url", "") or "")
    scan_id = str(_get_val(scan, "id", "") or "")

    # 1. Deduplicate findings conservatively
    dedup = deduplicate_findings(findings)
    dup_map = dedup["duplicate_map"]

    # 2. Classify each finding (scope, confidence, CVSS consistency)
    classified: list[dict[str, Any]] = []
    for f in findings:
        fid = str(_get_val(f, "id", ""))
        endpoint = str(_get_val(f, "endpoint", "") or "")
        scope_info = classify_scope(target_url, endpoint)
        conf_info = classify_finding_confidence(
            f,
            scope_status=scope_info["scope_status"],
            primary_duplicate_of=dup_map.get(fid),
            analyst_override=latest_reviews.get(fid),
            has_http_txn=bool(http_txns),
        )
        cvss_info = normalize_cvss_consistency(f)
        classified.append({
            "id": fid,
            "title": _get_val(f, "title", ""),
            "endpoint": endpoint,
            "severity": _sev_str(f),
            "scope_status": scope_info["scope_status"],
            "scope_reason": scope_info["reason"],
            "confidence_status": conf_info["confidence_status"],
            "confidence_justification": conf_info["justification"],
            "primary_duplicate_of": dup_map.get(fid),
            "cvss": cvss_info,
        })

    # 3. Discovery / subdomain scope review
    recon_raw = _get_val(scan, "recon_json", "{}") or "{}"
    try:
        recon = json.loads(recon_raw) if isinstance(recon_raw, str) else dict(recon_raw)
    except Exception:
        recon = {}
    raw_subdomains = recon.get("subdomains") or []
    subdomain_review = []
    for s in raw_subdomains:
        host = s.get("subdomain") if isinstance(s, dict) else str(s)
        sc = classify_scope(target_url, f"http://{host}")
        subdomain_review.append({"subdomain": host, "scope_status": sc["scope_status"], "reason": sc["reason"]})

    # 4. Reconciled score & coverage
    reconciled_posture = compute_reconciled_posture(classified, has_sufficient_evidence=bool(http_txns or evidence_files or findings))
    auth_context = detect_auth_context(scan, http_txns)
    coverage = build_coverage_matrix(scan, http_txns, evidence_files)

    return {
        "scan_id": scan_id,
        "target_url": target_url,
        "raw_findings_count": len(findings),
        "unique_findings_count": dedup["unique_count"],
        "duplicate_groups": dedup["duplicate_groups"],
        "classified_findings": classified,
        "subdomain_scope_review": subdomain_review,
        "out_of_scope_subdomains_count": sum(1 for x in subdomain_review if x["scope_status"] == "OUT_OF_SCOPE"),
        "posture_reconciliation": reconciled_posture,
        "authentication_context": auth_context,
        "coverage_matrix": coverage,
        "http_transactions_count": len(http_txns),
        "evidence_files_count": len(evidence_files),
    }


def audit_database_integrity(conn: sqlite3.Connection) -> dict[str, Any]:
    """Run read-only integrity checks on core assessment tables."""
    fk_check = conn.execute("PRAGMA integrity_check").fetchone()
    orphaned_findings = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE scan_id IS NULL OR scan_id NOT IN (SELECT id FROM scans)"
    ).fetchone()[0]
    missing_target = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE target_url IS NULL OR TRIM(target_url) = ''"
    ).fetchone()[0]
    return {
        "sqlite_integrity": fk_check[0] if fk_check else "unknown",
        "orphaned_findings": int(orphaned_findings),
        "scans_missing_target": int(missing_target),
        "healthy": (fk_check and fk_check[0] == "ok" and orphaned_findings == 0 and missing_target == 0),
    }
