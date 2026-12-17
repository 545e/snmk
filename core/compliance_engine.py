"""Compliance mapping engine for VAPT findings.

Maps findings (OWASP category, CWE, severity, text) to controls of several
frameworks and derives per-control status from the finding lifecycle.

Honesty rules
-------------
* A control with no related finding is ``NOT_ASSESSED`` - never "compliant".
* ``ADDRESSED`` only means "every mapped finding is closed/verified/accepted";
  it is not an audit conclusion and is labelled that way in the payload.
* Nothing is mapped by guesswork: only curated relations and explicit finding
  attributes (OWASP category, CWE) create a mapping.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

# Lifecycle states that count as closed for remediation coverage.
CLOSED_STATES = {"RESOLVED_VERIFIED", "FALSE_POSITIVE", "DUPLICATE", "ACCEPTED_RISK"}
CLOSED_REMEDIATION = {"RESOLVED", "RISK_ACCEPTED"}

# Curated CWE families -> OWASP Top 10 2021 category.
CWE_TO_OWASP: dict[str, str] = {
    "CWE-79": "A03",   # XSS
    "CWE-89": "A03",   # SQL injection
    "CWE-78": "A03",   # OS command injection
    "CWE-94": "A03",   # code injection
    "CWE-77": "A03",
    "CWE-611": "A05",  # XXE
    "CWE-22": "A01",   # path traversal
    "CWE-23": "A01",
    "CWE-352": "A01",  # CSRF
    "CWE-639": "A01",  # IDOR
    "CWE-918": "A10",  # SSRF
    "CWE-319": "A02",  # cleartext transmission
    "CWE-327": "A02",  # weak crypto
    "CWE-798": "A07",  # hardcoded credentials
    "CWE-287": "A07",  # improper authentication
    "CWE-384": "A07",  # session fixation
    "CWE-614": "A05",  # cookie without Secure
    "CWE-1004": "A05",  # cookie without HttpOnly
    "CWE-1275": "A05",  # SameSite
    "CWE-1021": "A05",  # clickjacking
    "CWE-942": "A05",  # permissive CORS
    "CWE-693": "A05",  # protection mechanism failure
    "CWE-436": "A05",  # MIME confusion
    "CWE-200": "A01",  # information exposure
    "CWE-502": "A08",  # deserialization
    "CWE-1104": "A06",  # outdated components
    "CWE-1321": "A06",  # prototype pollution
    "CWE-434": "A04",  # unrestricted upload
    "CWE-778": "A09",  # insufficient logging
}

OWASP_WEB_TITLES = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery (SSRF)",
}

# Explicit API security categories (only when a finding states APIx:2023).
API_TITLES = {f"API{i}": name for i, name in enumerate([
    "Broken Object Level Authorization",
    "Broken Authentication",
    "Broken Object Property Level Authorization",
    "Unrestricted Resource Consumption",
    "Broken Function Level Authorization",
    "Unrestricted Access to Sensitive Business Flows",
    "Server Side Request Forgery",
    "Security Misconfiguration",
    "Improper Inventory Management",
    "Unsafe Consumption of APIs",
], start=1)}

# Curated framework controls. Each: framework -> {control_id: (title, description, matchers)}
# matchers: {"owasp": [...], "cwe": [...], "severity_min": "HIGH", "any": True}
PCI_DSS = {
    "6.2.4": ("Software vulnerabilities are addressed", "Custom software is assessed for vulnerabilities and fixed before release.", {"any": True}),
    "6.3.3": ("All system components are protected from known vulnerabilities", "Install manufacturer patches for known vulnerabilities.", {"any": True}),
    "6.4.1": ("Public-facing web applications are protected against attacks", "Continuously assess public web applications or install a web-application firewall.", {"owasp": ["A01", "A03", "A04", "A07", "A10"]}),
    "6.4.2": ("Payment page scripts are managed", "Authorize, integrity-check and monitor scripts on payment pages.", {"owasp": ["A03", "A05", "A08"]}),
    "8.3.6": ("Passwords and authentication factors are protected", "Use strong authentication and protect credentials.", {"owasp": ["A07"], "cwe": ["CWE-287", "CWE-798", "CWE-384"]}),
    "8.3.1": ("Strong authentication is enforced for users", "Configure authentication controls.", {"owasp": ["A07"]}),
    "10.2.1": ("Audit logs are recorded", "Log access to audit trails and security events.", {"owasp": ["A09"], "cwe": ["CWE-778"]}),
    "11.3.1": ("Internal vulnerability scans are performed", "Regular vulnerability assessments with remediation.", {"any": True}),
}

ISO_27001 = {
    "A.8.8": ("Management of technical vulnerabilities", "Obtain information about technical vulnerabilities and evaluate exposure.", {"any": True}),
    "A.8.9": ("Configuration management", "Establish and monitor secure configuration baselines.", {"owasp": ["A05"], "cwe": ["CWE-693", "CWE-942", "CWE-1021", "CWE-614", "CWE-1004", "CWE-1275", "CWE-436"]}),
    "A.8.24": ("Use of cryptography", "Define and enforce rules for cryptographic use, including TLS.", {"owasp": ["A02"], "cwe": ["CWE-319", "CWE-327"]}),
    "A.8.26": ("Application security requirements", "Identify application security requirements during development.", {"owasp": ["A04"]}),
    "A.8.28": ("Secure coding", "Apply secure coding principles.", {"owasp": ["A03", "A08"], "cwe": ["CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-502"]}),
    "A.5.15": ("Access control", "Define and enforce access control rules.", {"owasp": ["A01", "A07"], "cwe": ["CWE-352", "CWE-639", "CWE-287"]}),
    "A.8.16": ("Monitoring activities", "Monitor networks, systems and applications for anomalous behaviour.", {"owasp": ["A09"], "cwe": ["CWE-778"]}),
    "A.8.25": ("Secure development life cycle", "Establish secure development rules.", {"any": True}),
}

SOC2 = {
    "CC6.1": ("Logical and physical access controls", "The entity implements logical access security software and policies.", {"owasp": ["A01", "A07"], "cwe": ["CWE-287", "CWE-352", "CWE-639"]}),
    "CC6.6": ("Protection against external threats", "Boundary protection and transmission controls.", {"owasp": ["A10", "A03"], "cwe": ["CWE-918", "CWE-79", "CWE-89"]}),
    "CC6.8": ("Prevention and detection of malicious software", "Controls to prevent and detect malicious software.", {"owasp": ["A08"], "cwe": ["CWE-502", "CWE-1321"]}),
    "CC7.1": ("Detection of configuration changes and vulnerabilities", "Monitor for vulnerabilities and configuration changes.", {"any": True}),
    "CC7.2": ("Monitoring for anomalies", "Monitor system components for anomalies and security events.", {"owasp": ["A09"], "cwe": ["CWE-778"]}),
    "CC8.1": ("Change management", "Changes are authorized, designed, tested and approved.", {"any": True}),
}

NIST_CSF = {
    "ID.RA-01": ("Vulnerabilities in assets are identified", "Identify vulnerabilities and validate them.", {"any": True}),
    "ID.RA-05": ("Threats, vulnerabilities and likelihood inform risk", "Risk assessment for threats and vulnerabilities.", {"any": True}),
    "PR.AA-05": ("Access permissions are defined and managed", "Manage identities, credentials and access.", {"owasp": ["A01", "A07"]}),
    "PR.PS-01": ("Configuration management practices are established", "Secure configuration baselines.", {"owasp": ["A05"]}),
    "PR.DS-01": ("Data-at-rest and in-transit are protected", "Protect data confidentiality and integrity.", {"owasp": ["A02"], "cwe": ["CWE-319", "CWE-327"]}),
    "DE.CM-01": ("Networks and network services are monitored", "Monitor network services for adverse events.", {"owasp": ["A09"]}),
    "GV.RM-01": ("Risk management objectives are established", "Organization-level risk decisions, including accepted risk.", {"any": True}),
}

FRAMEWORK_CONTROLS: dict[str, dict[str, tuple[str, str, dict[str, Any]]]] = {
    "PCI_DSS_4": PCI_DSS,
    "ISO_27001_2022": ISO_27001,
    "SOC2": SOC2,
    "NIST_CSF_2": NIST_CSF,
}

FRAMEWORK_NAMES = {
    "OWASP_WEB_2021": "OWASP Top 10 (2021)",
    "OWASP_API_2023": "OWASP API Security Top 10 (2023)",
    "CWE": "CWE (observed weaknesses)",
    "CVSS": "CVSS severity distribution",
    "PCI_DSS_4": "PCI DSS v4.0",
    "ISO_27001_2022": "ISO/IEC 27001:2022",
    "SOC2": "SOC 2 Trust Services Criteria",
    "NIST_CSF_2": "NIST Cybersecurity Framework 2.0",
    "CUSTOM": "Custom controls",
}

_SEV_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _get(finding: Any, field_name: str, default: Any = None) -> Any:
    if isinstance(finding, dict):
        return finding.get(field_name, default)
    return getattr(finding, field_name, default)


def _severity(finding: Any) -> str:
    value = _get(finding, "severity", "") or ""
    value = getattr(value, "value", value)
    return str(value).upper()


def _is_closed(finding: Any) -> bool:
    lifecycle = str(_get(finding, "lifecycle_status", "") or "").upper()
    remediation = str(_get(finding, "remediation_status", "") or "").upper()
    return lifecycle in CLOSED_STATES or remediation in CLOSED_REMEDIATION


def _finding_id(finding: Any) -> str:
    return str(_get(finding, "id", "") or "")


def _owasp_codes(finding: Any) -> set[str]:
    codes: set[str] = set()
    text = " ".join(str(_get(finding, k, "") or "") for k in ("owasp_category", "title", "description"))
    for match in re.finditer(r"\b(A(0[1-9]|10))\b", text, re.IGNORECASE):
        codes.add(match.group(1).upper())
    for match in re.finditer(r"\b(API(?:10|[1-9]))\b", text, re.IGNORECASE):
        codes.add(match.group(1).upper())
    cwe = str(_get(finding, "cwe_id", "") or "").upper()
    cwe_key = "CWE-" + re.sub(r"\D", "", cwe) if re.search(r"\d", cwe) else ""
    if cwe_key in CWE_TO_OWASP:
        codes.add(CWE_TO_OWASP[cwe_key])
    return codes


def _cwe(finding: Any) -> str | None:
    raw = str(_get(finding, "cwe_id", "") or "")
    digits = re.sub(r"\D", "", raw)
    return f"CWE-{digits}" if digits else None


def _severity_rank(severity: str) -> int:
    try:
        return _SEV_ORDER.index(severity)
    except ValueError:
        return -1


def _prepare(finding: Any) -> dict[str, Any]:
    """Computes a finding's mapping attributes once (not once per control)."""
    return {
        "ref": finding,
        "id": _finding_id(finding),
        "codes": _owasp_codes(finding),
        "cwe": _cwe(finding),
        "severity": _severity(finding),
        "closed": _is_closed(finding),
    }


def _matches_prepared(entry: dict[str, Any], matcher: dict[str, Any]) -> bool:
    if matcher.get("any"):
        return True
    wanted = set(matcher.get("owasp") or [])
    if wanted and wanted & entry["codes"]:
        return True
    cwe = entry["cwe"]
    if cwe and cwe in (matcher.get("cwe") or []):
        return True
    exact = matcher.get("severity")
    if exact and entry["severity"] in exact:
        return True
    minimum = matcher.get("severity_min")
    if minimum and _severity_rank(entry["severity"]) >= _severity_rank(minimum):
        return True
    return False


def _status_prepared(entries: list[dict[str, Any]]) -> str:
    if not entries:
        return "NOT_ASSESSED"
    closed = [e for e in entries if e["closed"]]
    if len(closed) == len(entries):
        return "ADDRESSED"
    if closed:
        return "PARTIALLY_ADDRESSED"
    return "OPEN_ISSUES"


def _matches(finding: Any, matcher: dict[str, Any]) -> bool:
    return _matches_prepared(_prepare(finding), matcher)


def _catalog_for(framework: str, findings: Iterable[Any],
                 custom: dict[str, tuple[str, str, dict[str, Any] | None]] | None = None):
    """Returns {control_id: (title, description, matcher_or_None)} for a framework."""
    findings = list(findings)
    if framework == "OWASP_WEB_2021":
        return {code: (title, "OWASP Top 10 2021 category", {"owasp": [code]})
                for code, title in OWASP_WEB_TITLES.items()}
    if framework == "OWASP_API_2023":
        return {code: (title, "OWASP API Top 10 2023 category", {"owasp": [code]})
                for code, title in API_TITLES.items()}
    if framework == "CWE":
        observed = sorted({c for c in (_cwe(f) for f in findings) if c})
        return {c: (c, "Observed weakness", {"cwe": [c]}) for c in observed}
    if framework == "CVSS":
        buckets = {"CRITICAL_9+": ("Critical (CVSS 9.0-10)", {"severity": ["CRITICAL"]}),
                   "HIGH_7-8.9": ("High (CVSS 7.0-8.9)", {"severity": ["HIGH"]}),
                   "MEDIUM_4-6.9": ("Medium (CVSS 4.0-6.9)", {"severity": ["MEDIUM"]}),
                   "LOW_0.1-3.9": ("Low (CVSS 0.1-3.9)", {"severity": ["LOW"]})}
        return {k: (v[0], "Severity bucket", v[1]) for k, v in buckets.items()}
    if framework == "CUSTOM":
        return custom or {}
    return FRAMEWORK_CONTROLS.get(framework, {})


def assess_framework(framework: str, findings: list[Any],
                     custom: dict[str, tuple[str, str, dict[str, Any] | None]] | None = None) -> dict[str, Any]:
    catalog = _catalog_for(framework, findings, custom)
    # Attributes are computed once per finding, then matched against every control.
    prepared = [_prepare(f) for f in findings]
    controls = []
    for control_id, (title, description, matcher) in sorted(catalog.items()):
        related = [e for e in prepared if _matches_prepared(e, matcher)] if matcher else []
        status = _status_prepared(related)
        controls.append({
            "framework": framework,
            "control_id": control_id,
            "title": title,
            "description": description,
            "status": status,
            "related_findings": [e["id"] for e in related],
            "related_count": len(related),
            "open_count": sum(1 for e in related if not e["closed"]),
            "severities": _severity_counts([e["ref"] for e in related]),
        })
    assessed = [c for c in controls if c["status"] != "NOT_ASSESSED"]
    addressed = [c for c in controls if c["status"] == "ADDRESSED"]
    open_findings = [f for f in findings if not _is_closed(f)]
    return {
        "framework": framework,
        "name": FRAMEWORK_NAMES.get(framework, framework),
        "controls_total": len(controls),
        "controls_assessed": len(assessed),
        "controls_addressed": len(addressed),
        "controls_open": sum(1 for c in controls if c["status"] == "OPEN_ISSUES"),
        "controls_partial": sum(1 for c in controls if c["status"] == "PARTIALLY_ADDRESSED"),
        # Coverage = how much of the framework the finding set touches.
        "coverage_pct": round(len(assessed) / len(controls) * 100, 1) if controls else 0.0,
        # Remediation coverage = addressed controls among the assessed ones.
        "remediation_pct": round(len(addressed) / len(assessed) * 100, 1) if assessed else 0.0,
        "open_findings": len(open_findings),
        "controls": controls,
        "note": ("ADDRESSED means every mapped finding is closed, verified, accepted or a false "
                 "positive. It is not an audit conclusion and does not prove compliance."),
    }


def _severity_counts(findings: list[Any]) -> dict[str, int]:
    """Raw severity labels only - no finding is silently folded into another bucket."""
    counts: dict[str, int] = {}
    for f in findings:
        key = _severity(f) or "UNKNOWN"
        counts[key] = counts.get(key, 0) + 1
    return counts


def assess_all(findings: list[Any], custom_controls: dict[str, dict[str, str]] | None = None) -> dict[str, Any]:
    """Assesses every framework.

    ``custom_controls``: ``{control_id: {title, description, match_cwe, match_owasp}}``.
    A custom control without a matcher is reported as NOT_ASSESSED.
    """
    custom_catalog: dict[str, tuple[str, str, dict[str, Any] | None]] = {}
    for cid, meta in (custom_controls or {}).items():
        matcher: dict[str, Any] = {}
        cwe = (meta.get("match_cwe") or "").strip().upper()
        if cwe:
            matcher["cwe"] = [cwe if cwe.startswith("CWE-") else f"CWE-{cwe}"]
        owasp = [c.strip().upper() for c in (meta.get("match_owasp") or "").split(",") if c.strip()]
        if owasp:
            matcher["owasp"] = owasp
        custom_catalog[cid] = (meta.get("title", cid), meta.get("description", ""), matcher or None)

    frameworks = {}
    for framework in FRAMEWORK_NAMES:
        if framework == "CUSTOM":
            if not custom_catalog:
                continue
            frameworks[framework] = assess_framework(framework, findings, custom_catalog)
        else:
            frameworks[framework] = assess_framework(framework, findings)

    totals = {"findings": len(findings), "open_findings": sum(1 for f in findings if not _is_closed(f))}
    return {
        "status": "SUCCESS",
        "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "totals": totals,
        "frameworks": frameworks,
        "disclaimer": ("Mappings are curated relations between finding attributes (OWASP category, CWE) and "
                       "framework controls. They support triage; they are not an audit and do not establish compliance."),
    }
