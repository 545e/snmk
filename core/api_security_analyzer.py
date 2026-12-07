"""
SNMK API Security Analyzer
==========================
Static, non-destructive review of API definitions (OpenAPI/Swagger) mapped to
the OWASP API Security Top 10 (2023).

It never calls the API under review: the spec is analyzed as a document, and
crawler results are only correlated with it.
"""

from __future__ import annotations

import json
import re
from typing import Any

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}

OWASP_API_TOP10: dict[str, str] = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

_SENSITIVE_PATH = ("admin", "internal", "debug", "config", "token", "secret", "backup", "user")
_SENSITIVE_FIELDS = ("password", "passwd", "secret", "token", "api_key", "apikey", "ssn", "credit_card", "cvv")
_STATE_CHANGING = {"post", "put", "patch", "delete"}


def _finding(
    owasp: str,
    severity: str,
    title: str,
    evidence: str,
    recommendation: str,
) -> dict[str, str]:
    return {
        "owasp": owasp,
        "category": OWASP_API_TOP10.get(owasp, owasp),
        "severity": severity,
        "title": title,
        "evidence": evidence[:240],
        "recommendation": recommendation,
    }


def analyze_openapi_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Reviews an OpenAPI/Swagger document for API security weaknesses."""
    if not isinstance(spec, dict) or not (spec.get("paths") or spec.get("openapi") or spec.get("swagger")):
        raise ValueError("Not an OpenAPI/Swagger document.")

    findings: list[dict[str, str]] = []
    info = spec.get("info") or {}
    paths = spec.get("paths") or {}
    global_security = spec.get("security")
    schemes = (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}

    if not schemes:
        findings.append(_finding(
            "API2:2023", "HIGH", "No authentication scheme defined",
            "components.securitySchemes is missing",
            "Define an authentication scheme (OAuth2/OIDC, API key or mTLS) and apply it globally.",
        ))

    for server in spec.get("servers") or []:
        url = str((server or {}).get("url") or "")
        if url.startswith("http://"):
            findings.append(_finding(
                "API8:2023", "MEDIUM", "Unencrypted server URL",
                url, "Serve the API over HTTPS only.",
            ))

    operations = 0
    unauthenticated = 0
    for path, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        has_path_param = "{" in (path or "") and "}" in (path or "")
        for method, operation in methods.items():
            method_lower = str(method).lower()
            if method_lower not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            operations += 1
            label = f"{method_lower.upper()} {path}"
            effective_security = operation.get("security", global_security)

            if not effective_security:
                unauthenticated += 1
                findings.append(_finding(
                    "API2:2023", "HIGH", "Operation has no authentication requirement",
                    label,
                    "Require authentication on this operation (or document why it is public).",
                ))
                if has_path_param:
                    findings.append(_finding(
                        "API1:2023", "HIGH", "Object-level endpoint without authentication",
                        label,
                        "Enforce authentication and object-level authorization for path identifiers.",
                    ))
                if any(token in (path or "").lower() for token in _SENSITIVE_PATH):
                    findings.append(_finding(
                        "API5:2023", "HIGH", "Sensitive function reachable without authorization",
                        label,
                        "Add function-level authorization for administrative/sensitive routes.",
                    ))
                if method_lower in _STATE_CHANGING:
                    findings.append(_finding(
                        "API6:2023", "MEDIUM", "State-changing operation unauthenticated",
                        label,
                        "Protect business-critical flows with authentication and anti-automation controls.",
                    ))

            for parameter in operation.get("parameters") or []:
                if not isinstance(parameter, dict):
                    continue
                where = parameter.get("in")
                if where in ("query", "path", "header", "cookie") and not parameter.get("schema"):
                    findings.append(_finding(
                        "API3:2023", "LOW", "Parameter without a schema",
                        f"{label} :: {where} {parameter.get('name')}",
                        "Declare type, format and validation constraints for every parameter.",
                    ))

            response_text = json.dumps(operation.get("responses") or {}).lower()
            exposed = [field for field in _SENSITIVE_FIELDS if f'"{field}"' in response_text]
            if exposed:
                findings.append(_finding(
                    "API3:2023", "MEDIUM", "Response schema may expose sensitive properties",
                    f"{label} :: {', '.join(exposed)}",
                    "Remove secrets from responses or mark them writeOnly.",
                ))

            if operation.get("deprecated") is True:
                findings.append(_finding(
                    "API9:2023", "LOW", "Deprecated operation still documented",
                    label,
                    "Retire deprecated endpoints and remove them from the inventory.",
                ))

    if not paths:
        findings.append(_finding(
            "API9:2023", "LOW", "Spec documents no paths",
            f"{info.get('title', 'untitled')}",
            "Keep the API inventory complete so shadow endpoints are visible.",
        ))

    severity_counts: dict[str, int] = {}
    for finding in findings:
        severity_counts[finding["severity"]] = severity_counts.get(finding["severity"], 0) + 1

    return {
        "success": True,
        "api_title": info.get("title"),
        "api_version": info.get("version"),
        "openapi_version": spec.get("openapi") or spec.get("swagger"),
        "summary": {
            "operations": operations,
            "unauthenticated_operations": unauthenticated,
            "security_schemes": sorted(schemes),
            "findings": len(findings),
            "by_severity": severity_counts,
        },
        "findings": findings,
        "owasp_top10": OWASP_API_TOP10,
    }


def _strip_path_parameters(path: str) -> str:
    """Replaces {param} segments with {} in linear time (no backtracking)."""
    out: list[str] = []
    depth = 0
    for char in str(path or ""):
        if char == "{":
            depth += 1
            continue
        if char == "}" and depth:
            depth -= 1
            continue
        if depth == 0:
            out.append(char)
    return "".join(out)


def correlate_with_crawl(spec: dict[str, Any], crawl_result: dict[str, Any]) -> dict[str, Any]:
    """Lists crawler-discovered endpoints that are absent from the API spec."""
    documented = set()
    for path in (spec.get("paths") or {}):
        documented.add(_strip_path_parameters(path))

    undocumented = []
    for page in (crawl_result or {}).get("pages", []):
        url = str(page.get("url") or "")
        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url
        normalized = re.sub(r"\d+", "{}", path.split("?")[0])
        if not any(normalized.startswith(prefix) for prefix in documented):
            undocumented.append({"url": url, "status_code": page.get("status_code")})

    return {
        "success": True,
        "documented_paths": len(documented),
        "undocumented_endpoints": undocumented[:100],
        "undocumented_count": len(undocumented),
        "owasp": "API9:2023",
    }
