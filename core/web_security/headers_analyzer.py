"""Security response-header analysis, scoring and finding generation.

Pure functions: the analyzer receives already-fetched headers and never makes
network calls itself. Every observation is evidence-based; exploitability that
a header alone cannot prove is marked "Needs manual verification".
"""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
DEDUCTIONS = {"Critical": 30, "High": 15, "Medium": 7, "Low": 3, "Informational": 0}

OWASP_MISCONFIG = "A05:2021 Security Misconfiguration"

# Header metadata: impact + remediation used in observations.
HEADER_SPECS: dict[str, dict[str, str]] = {
    "Strict-Transport-Security": {
        "impact": "Without HSTS a user's first request can be downgraded to plain HTTP, exposing sessions to interception.",
        "remediation": "Strict-Transport-Security: max-age=31536000; includeSubDomains (add preload only if eligible).",
        "cwe": "CWE-319",
    },
    "Content-Security-Policy": {
        "impact": "CSP restricts where scripts, styles and frames may load from; without it XSS payloads run with full page privileges.",
        "remediation": "Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'",
        "cwe": "CWE-693",
    },
    "X-Frame-Options": {
        "impact": "Without framing protection the page can be embedded in an attacker's overlay (clickjacking).",
        "remediation": "X-Frame-Options: DENY (or SAMEORIGIN) plus CSP frame-ancestors 'none' (or 'self').",
        "cwe": "CWE-1021",
    },
    "X-Content-Type-Options": {
        "impact": "MIME sniffing can make a browser execute a non-script upload as script.",
        "remediation": "X-Content-Type-Options: nosniff",
        "cwe": "CWE-436",
    },
    "Referrer-Policy": {
        "impact": "URLs (which may contain tokens or identifiers) can leak to third parties through the Referer header.",
        "remediation": "Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).",
        "cwe": "CWE-200",
    },
    "Permissions-Policy": {
        "impact": "Powerful browser features (camera, geolocation, ...) stay available to embedded content.",
        "remediation": "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        "cwe": "CWE-693",
    },
    "Cross-Origin-Opener-Policy": {
        "impact": "Without COOP a cross-origin window can keep a reference to this page (window.opener attacks).",
        "remediation": "Cross-Origin-Opener-Policy: same-origin",
        "cwe": "CWE-1021",
    },
    "Cross-Origin-Resource-Policy": {
        "impact": "Other origins may embed this resource (Spectre-style cross-origin reads).",
        "remediation": "Cross-Origin-Resource-Policy: same-origin (or same-site)",
        "cwe": "CWE-346",
    },
    "Cross-Origin-Embedder-Policy": {
        "impact": "Without COEP cross-origin resources can be embedded without opt-in.",
        "remediation": "Cross-Origin-Embedder-Policy: require-corp (or credentialless)",
        "cwe": "CWE-346",
    },
    "Cache-Control": {
        "impact": "Sensitive HTML may be cached by shared proxies or the browser history.",
        "remediation": "Cache-Control: no-store for authenticated pages.",
        "cwe": "CWE-525",
    },
}

_SAFE_REFERRER = {"no-referrer", "strict-origin-when-cross-origin", "same-origin",
                  "strict-origin", "no-referrer-when-downgrade"}
_WEAK_REFERRER = {"unsafe-url", "origin-when-cross-origin", "origin"}


def _values(headers: dict[str, list[str]], name: str) -> list[str]:
    return list(headers.get(name.lower()) or headers.get(name) or [])


def _first(headers: dict[str, list[str]], name: str) -> str | None:
    values = _values(headers, name)
    return values[0] if values else None


def _finding_id(key: str) -> str:
    return "WSH-" + hashlib.sha256(key.encode()).hexdigest()[:8].upper()


def _observation(header: str, status: str, value: str | None, risk: str,
                 impact: str | None = None, remediation: str | None = None,
                 cwe: str | None = None, verification: str = "Observed") -> dict[str, Any]:
    spec = HEADER_SPECS.get(header, {})
    return {
        "header": header,
        "status": status,
        "value": value,
        "impact": impact or spec.get("impact", ""),
        "risk": risk,
        "cwe": cwe or spec.get("cwe"),
        "owasp": OWASP_MISCONFIG if header in HEADER_SPECS else None,
        "remediation": remediation or spec.get("remediation", ""),
        "evidence_ref": f"response-header:{header}",
        "verification": verification,
    }


def _add(findings: list[dict[str, Any]], *, key: str, title: str, severity: str,
         description: str, evidence: str, remediation: str, cwe: str | None = None,
         owasp: str | None = OWASP_MISCONFIG, confidence: str = "High",
         verification: str = "Observed") -> None:
    findings.append({
        "finding_id": _finding_id(key),
        "key": key,
        "title": title,
        "severity": severity,
        "description": description,
        "evidence": evidence[:500],
        "remediation": remediation,
        "cwe": cwe,
        "owasp": owasp,
        "confidence": confidence,
        "verification": verification,
    })


def parse_csp(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in (policy or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        values = [t.lower() for t in tokens[1:]]
        if name in directives:
            directives[name].extend(values)  # duplicate directive: first wins in browsers
        else:
            directives[name] = values
    return directives


def analyze_csp(policies: list[str], findings: list[dict[str, Any]]) -> dict[str, Any]:
    if not policies:
        return {"present": False, "policies": 0}
    enabled = [p for p in policies if p.strip()]
    details = []
    for policy in enabled:
        directives = parse_csp(policy)
        script_sources = directives.get("script-src") or directives.get("default-src") or []
        summary = {
            "directives": sorted(directives),
            "script_sources_present": bool(script_sources),
            "unsafe_inline": "'unsafe-inline'" in script_sources,
            "unsafe_eval": "'unsafe-eval'" in script_sources,
            "wildcard": any(s.startswith("*") for s in script_sources),
            "data_script": "data:" in script_sources,
            "frame_ancestors": directives.get("frame-ancestors"),
            "object_src": directives.get("object-src"),
            "base_uri": directives.get("base-uri"),
            "has_default_src": "default-src" in directives,
        }
        details.append(summary)

        if not summary["has_default_src"] and not directives.get("script-src"):
            _add(findings, key=f"csp-{policy[:40]}-no-default", title="CSP has no default-src or script-src",
                 severity="Medium", description="The policy does not restrict scripts at all.",
                 evidence="Content-Security-Policy without default-src/script-src", remediation=HEADER_SPECS["Content-Security-Policy"]["remediation"])
        if summary["unsafe_inline"]:
            _add(findings, key=f"csp-{policy[:40]}-unsafe-inline", title="CSP allows 'unsafe-inline' scripts",
                 severity="Medium", description="Inline scripts are permitted, which removes most of CSP's XSS protection.",
                 evidence="script-src/default-src contains 'unsafe-inline'",
                 remediation="Replace 'unsafe-inline' with nonces or hashes.", cwe="CWE-693",
                 verification="Needs manual verification")
        if summary["unsafe_eval"]:
            _add(findings, key=f"csp-{policy[:40]}-unsafe-eval", title="CSP allows 'unsafe-eval'",
                 severity="Medium", description="String-to-code evaluation is permitted.",
                 evidence="script-src/default-src contains 'unsafe-eval'",
                 remediation="Remove 'unsafe-eval'; refactor eval/Function usage.", cwe="CWE-95",
                 verification="Needs manual verification")
        if summary["wildcard"]:
            _add(findings, key=f"csp-{policy[:40]}-wildcard", title="CSP allows scripts from any host",
                 severity="High", description="A wildcard script source lets an attacker host the payload anywhere.",
                 evidence="script-src/default-src contains a wildcard", remediation="List explicit trusted origins.",
                 verification="Needs manual verification")
        if summary["data_script"]:
            _add(findings, key=f"csp-{policy[:40]}-data", title="CSP allows data: scripts",
                 severity="Medium", description="data: URIs can carry inline script payloads.",
                 evidence="script-src/default-src contains data:", remediation="Remove data: from script sources.")
        if summary["object_src"] not in (["'none'"],):
            _add(findings, key=f"csp-{policy[:40]}-object", title="CSP object-src is not 'none'",
                 severity="Low", description="Legacy plugin content (object/embed) is not blocked.",
                 evidence=f"object-src={summary['object_src']}", remediation="Add object-src 'none'.")
        if summary["base_uri"] is None:
            _add(findings, key=f"csp-{policy[:40]}-base", title="CSP has no base-uri restriction",
                 severity="Low", description="An injected <base> tag can redirect relative script URLs.",
                 evidence="base-uri missing", remediation="Add base-uri 'none'.")
    return {"present": True, "policies": len(enabled), "details": details}


def analyze_hsts(values: list[str], is_https: bool, findings: list[dict[str, Any]]) -> dict[str, Any]:
    info: dict[str, Any] = {"present": bool(values), "max_age": None, "include_subdomains": False,
                           "preload": False, "malformed": False}
    if not is_https:
        info["applicability"] = "Not applicable: the target is served over plain HTTP (HSTS is only honored on HTTPS)."
        _add(findings, key="target-plain-http", title="Target is served over plain HTTP", severity="High",
             description="Traffic and the response headers can be modified in transit.",
             evidence="final URL scheme is http", remediation="Serve the site over HTTPS and redirect HTTP to it.",
             cwe="CWE-319")
        return info
    if not values:
        _add(findings, key="hsts-missing", title="Missing Strict-Transport-Security", severity="High",
             description="The browser is not told to require HTTPS for future visits.",
             evidence="Strict-Transport-Security absent", remediation=HEADER_SPECS["Strict-Transport-Security"]["remediation"],
             cwe="CWE-319")
        return info
    if len(values) > 1:
        _add(findings, key="hsts-duplicate", title="Duplicate HSTS headers", severity="Low",
             description="Multiple HSTS headers are ambiguous; browsers may ignore all but one.",
             evidence=f"{len(values)} Strict-Transport-Security headers", remediation="Send one HSTS header.")
    match = re.search(r"max-age\s*=\s*(\d+)", values[0], re.IGNORECASE)
    if not match:
        info["malformed"] = True
        _add(findings, key="hsts-malformed", title="Malformed HSTS header", severity="Medium",
             description="The header has no valid max-age, so it is ignored.", evidence=values[0][:200],
             remediation=HEADER_SPECS["Strict-Transport-Security"]["remediation"])
        return info
    max_age = int(match.group(1))
    info["max_age"] = max_age
    info["include_subdomains"] = "includesubdomains" in values[0].lower()
    info["preload"] = "preload" in values[0].lower()
    if max_age == 0:
        _add(findings, key="hsts-zero", title="HSTS disabled (max-age=0)", severity="Medium",
             description="max-age=0 removes any existing HSTS protection.", evidence=values[0][:200],
             remediation="Use max-age=31536000.", cwe="CWE-319")
    elif max_age < 15552000:
        _add(findings, key="hsts-weak", title="Weak HSTS max-age", severity="Medium",
             description=f"max-age={max_age} is under the 180-day recommendation.",
             evidence=values[0][:200], remediation="Use max-age=31536000.", cwe="CWE-319")
    if not info["include_subdomains"]:
        _add(findings, key="hsts-no-subdomains", title="HSTS does not include subdomains", severity="Informational",
             description="Subdomains remain reachable over HTTP.", evidence=values[0][:200],
             remediation="Add includeSubDomains once all subdomains support HTTPS.")
    return info


def analyze_cookies(set_cookies: list[str], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cookies = []
    for raw in set_cookies:
        segments = [s.strip() for s in raw.split(";") if s.strip()]
        if not segments:
            continue
        name = segments[0].split("=", 1)[0].strip()
        attrs = {}
        for segment in segments[1:]:
            if "=" in segment:
                k, v = segment.split("=", 1)
                attrs[k.strip().lower()] = v.strip()
            else:
                attrs[segment.strip().lower()] = True
        same_site = attrs.get("samesite")
        entry = {
            "name": name,
            "secure": bool(attrs.get("secure")),
            "httponly": bool(attrs.get("httponly")),
            "samesite": same_site if isinstance(same_site, str) else ("present" if same_site else None),
            "domain": attrs.get("domain"),
            "path": attrs.get("path"),
            "max_age_present": "max-age" in attrs or "expires" in attrs,
        }
        cookies.append(entry)
        if not entry["secure"]:
            _add(findings, key=f"cookie-{name}-secure", title=f"Cookie '{name}' without Secure",
                 severity="Medium", description="The cookie can be sent over plain HTTP.",
                 evidence=f"Set-Cookie {name}: Secure absent", remediation="Add the Secure attribute.",
                 cwe="CWE-614")
        if not entry["httponly"]:
            _add(findings, key=f"cookie-{name}-httponly", title=f"Cookie '{name}' without HttpOnly",
                 severity="Medium", description="JavaScript can read the cookie (XSS theft).",
                 evidence=f"Set-Cookie {name}: HttpOnly absent", remediation="Add HttpOnly for session cookies.",
                 cwe="CWE-1004")
        if not same_site:
            _add(findings, key=f"cookie-{name}-samesite", title=f"Cookie '{name}' without SameSite",
                 severity="Low", description="The cookie may be sent on cross-site requests (CSRF exposure).",
                 evidence=f"Set-Cookie {name}: SameSite absent", remediation="Add SameSite=Lax or Strict.",
                 cwe="CWE-1275")
        elif str(same_site).lower() == "none" and not entry["secure"]:
            _add(findings, key=f"cookie-{name}-none-insecure", title=f"Cookie '{name}' is SameSite=None without Secure",
                 severity="High", description="Browsers reject it, or it travels insecurely.",
                 evidence=f"Set-Cookie {name}: SameSite=None; Secure absent",
                 remediation="SameSite=None requires Secure.", cwe="CWE-614")
    return cookies


def analyze_cors(headers: dict[str, list[str]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    acao = _first(headers, "access-control-allow-origin")
    acac = (_first(headers, "access-control-allow-credentials") or "").lower() == "true"
    info = {"allow_origin": acao, "allow_credentials": acac, "expose_headers": _first(headers, "access-control-expose-headers")}
    if acao == "*" and acac:
        _add(findings, key="cors-wildcard-credentials", title="CORS wildcard with credentials",
             severity="High", description="Any origin can read credentialed responses (browsers usually reject the combination, but some stacks reflect it).",
             evidence="Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true",
             remediation="Return a single explicit trusted origin, never '*', when credentials are allowed.",
             cwe="CWE-942", verification="Needs manual verification")
    elif acao == "*":
        _add(findings, key="cors-wildcard", title="CORS allows any origin",
             severity="Informational", description="Fine for intentionally public APIs; unsafe for authenticated data.",
             evidence="Access-Control-Allow-Origin: *", remediation="Restrict to trusted origins if responses are sensitive.",
             cwe="CWE-942", verification="Needs manual verification")
    elif acao:
        info["note"] = "A specific origin is allowed; confirm it is trusted and not reflected from the request."
    if acao is None and _values(headers, "access-control-allow-methods"):
        info["note"] = "CORS methods are advertised without an allowed origin."
    return info


def analyze_headers(headers: dict[str, list[str]], set_cookie: list[str],
                    final_url: str, status_code: int | None) -> dict[str, Any]:
    """Analyzes one response. ``headers`` maps lower-case names to value lists."""
    headers = {k.lower(): v for k, v in headers.items()}
    is_https = urlparse(final_url).scheme == "https"
    findings: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    content_type = (_first(headers, "content-type") or "").lower()

    hsts_info = analyze_hsts(_values(headers, "strict-transport-security"), is_https, findings)
    if _values(headers, "strict-transport-security"):
        observations.append(_observation("Strict-Transport-Security", "present",
                                         _values(headers, "strict-transport-security")[0][:300],
                                         "High" if not hsts_info["max_age"] or hsts_info["max_age"] < 15552000 else "Informational"))
    elif is_https:
        observations.append(_observation("Strict-Transport-Security", "missing", None, "High"))
    else:
        observations.append(_observation("Strict-Transport-Security", "not applicable", None, "Informational"))

    # ---- CSP ---------------------------------------------------------------
    csp_values = _values(headers, "content-security-policy")
    csp_ro = _values(headers, "content-security-policy-report-only")
    csp_info = analyze_csp(csp_values, findings)
    if not csp_values and csp_ro:
        _add(findings, key="csp-report-only", title="CSP is report-only", severity="Medium",
             description="The policy reports violations but blocks nothing.",
             evidence="Content-Security-Policy-Report-Only only", remediation="Enforce the policy in Content-Security-Policy.")
    if not csp_values:
        _add(findings, key="csp-missing", title="Missing Content-Security-Policy", severity="High",
             description="No script/style/source restrictions are enforced by the browser.",
             evidence="Content-Security-Policy absent", remediation=HEADER_SPECS["Content-Security-Policy"]["remediation"],
             cwe="CWE-693")
        observations.append(_observation("Content-Security-Policy", "missing", None, "High"))
    else:
        observations.append(_observation("Content-Security-Policy", "present",
                                         " | ".join(v[:200] for v in csp_values), "Medium" if findings else "Informational"))
    if len(csp_values) > 1:
        _add(findings, key="csp-multiple", title="Multiple CSP headers", severity="Informational",
             description="All policies are enforced together (intersection), which often breaks pages unexpectedly.",
             evidence=f"{len(csp_values)} Content-Security-Policy headers", remediation="Serve a single, reviewed policy.")

    # ---- Framing -------------------------------------------------------------
    xfo_values = _values(headers, "x-frame-options")
    frame_ancestors = None
    for policy in csp_values:
        fa = parse_csp(policy).get("frame-ancestors")
        if fa is not None:
            frame_ancestors = fa
    if xfo_values:
        xfo = xfo_values[0].strip().lower()
        if xfo not in ("deny", "sameorigin"):
            _add(findings, key="xfo-invalid", title="Invalid or obsolete X-Frame-Options",
                 severity="Medium", description="ALLOW-FROM and unknown values are ignored by modern browsers.",
                 evidence=xfo_values[0][:100], remediation=HEADER_SPECS["X-Frame-Options"]["remediation"], cwe="CWE-1021")
        if len(xfo_values) > 1:
            _add(findings, key="xfo-duplicate", title="Duplicate X-Frame-Options", severity="Low",
                 description="Conflicting frame options are ambiguous.",
                 evidence=f"{len(xfo_values)} X-Frame-Options headers", remediation="Send exactly one value.")
        observations.append(_observation("X-Frame-Options", "present", xfo_values[0][:100],
                                         "Informational" if xfo in ("deny", "sameorigin") else "Medium"))
    else:
        observations.append(_observation("X-Frame-Options", "missing", None, "High" if frame_ancestors is None else "Informational"))
    if frame_ancestors is None and not xfo_values:
        _add(findings, key="framing-missing", title="No clickjacking protection", severity="High",
             description="Neither X-Frame-Options nor CSP frame-ancestors is set.",
             evidence="Both framing controls absent", remediation=HEADER_SPECS["X-Frame-Options"]["remediation"],
             cwe="CWE-1021")

    # ---- X-Content-Type-Options ----------------------------------------------
    xcto = _first(headers, "x-content-type-options")
    if not xcto:
        _add(findings, key="xcto-missing", title="Missing X-Content-Type-Options", severity="Medium",
             description="The browser may MIME-sniff responses.", evidence="X-Content-Type-Options absent",
             remediation=HEADER_SPECS["X-Content-Type-Options"]["remediation"], cwe="CWE-436")
        observations.append(_observation("X-Content-Type-Options", "missing", None, "Medium"))
    elif xcto.strip().lower() != "nosniff":
        _add(findings, key="xcto-malformed", title="Malformed X-Content-Type-Options", severity="Medium",
             description="Only 'nosniff' has an effect.", evidence=xcto[:50],
             remediation=HEADER_SPECS["X-Content-Type-Options"]["remediation"], cwe="CWE-436")
        observations.append(_observation("X-Content-Type-Options", "malformed", xcto[:50], "Medium"))
    else:
        observations.append(_observation("X-Content-Type-Options", "present", xcto, "Informational"))

    # ---- Referrer-Policy -------------------------------------------------------
    referrer = _first(headers, "referrer-policy")
    if not referrer:
        _add(findings, key="referrer-missing", title="Missing Referrer-Policy", severity="Low",
             description="Full URLs may be sent to other origins.", evidence="Referrer-Policy absent",
             remediation=HEADER_SPECS["Referrer-Policy"]["remediation"], cwe="CWE-200")
        observations.append(_observation("Referrer-Policy", "missing", None, "Low"))
    else:
        value = referrer.strip().lower()
        weak = value in _WEAK_REFERRER
        if weak:
            _add(findings, key="referrer-weak", title="Weak Referrer-Policy", severity="Low",
                 description=f"'{value}' leaks origin/path information.", evidence=referrer[:100],
                 remediation=HEADER_SPECS["Referrer-Policy"]["remediation"], cwe="CWE-200")
        observations.append(_observation("Referrer-Policy", "present", referrer[:100], "Low" if weak else "Informational"))

    # ---- Permissions-Policy ------------------------------------------------------
    permissions = _first(headers, "permissions-policy")
    if not permissions:
        _add(findings, key="permissions-missing", title="Missing Permissions-Policy", severity="Low",
             description="Powerful features are not explicitly disabled.", evidence="Permissions-Policy absent",
             remediation=HEADER_SPECS["Permissions-Policy"]["remediation"])
        observations.append(_observation("Permissions-Policy", "missing", None, "Low"))
    else:
        observations.append(_observation("Permissions-Policy", "present", permissions[:300], "Informational"))

    # ---- Cross-origin isolation ---------------------------------------------------
    for header, key, good_prefixes in (
        ("Cross-Origin-Opener-Policy", "coop", ("same-origin",)),
        ("Cross-Origin-Resource-Policy", "corp", ("same-origin", "same-site")),
        ("Cross-Origin-Embedder-Policy", "coep", ("require-corp", "credentialless")),
    ):
        value = _first(headers, header)
        if not value:
            severity = "Low" if header == "Cross-Origin-Opener-Policy" else "Informational"
            _add(findings, key=f"{key}-missing", title=f"Missing {header}", severity=severity,
                 description=HEADER_SPECS[header]["impact"], evidence=f"{header} absent",
                 remediation=HEADER_SPECS[header]["remediation"])
            observations.append(_observation(header, "missing", None, severity))
        else:
            ok = value.strip().lower().startswith(good_prefixes)
            if not ok:
                _add(findings, key=f"{key}-weak", title=f"Weak {header}", severity="Low",
                     description=HEADER_SPECS[header]["impact"], evidence=value[:100],
                     remediation=HEADER_SPECS[header]["remediation"])
            observations.append(_observation(header, "present", value[:100], "Informational" if ok else "Low"))

    # ---- Cache-Control -------------------------------------------------------------
    cache = _first(headers, "cache-control")
    if "html" in content_type:
        if not cache:
            _add(findings, key="cache-missing", title="HTML response without Cache-Control", severity="Low",
                 description="Authenticated content may be cached by shared proxies.",
                 evidence="Cache-Control absent on text/html", remediation=HEADER_SPECS["Cache-Control"]["remediation"],
                 cwe="CWE-525", confidence="Medium", verification="Needs manual verification")
            observations.append(_observation("Cache-Control", "missing", None, "Low"))
        else:
            observations.append(_observation("Cache-Control", "present", cache[:200], "Informational"))
    else:
        observations.append(_observation("Cache-Control", "not applicable" if not cache else "present",
                                         cache[:200] if cache else None, "Informational"))

    # ---- Clear-Site-Data / Expect-CT ------------------------------------------------
    clear_site = _first(headers, "clear-site-data")
    observations.append(_observation(
        "Clear-Site-Data", "not applicable" if not clear_site else "present", clear_site[:100] if clear_site else None,
        "Informational", impact="Only meaningful on logout / data-clear responses, which a single page fetch cannot identify.",
        remediation="Send Clear-Site-Data: \"cache\", \"cookies\", \"storage\" on logout responses.",
        verification="Not applicable"))
    expect_ct = _first(headers, "expect-ct")
    if expect_ct:
        observations.append(_observation(
            "Expect-CT", "present", expect_ct[:100], "Informational",
            impact="Expect-CT is obsolete: modern browsers ignore it in favor of built-in Certificate Transparency.",
            remediation="Remove it; keep HSTS instead.", verification="Not applicable"))

    # ---- Cookies / CORS / disclosure --------------------------------------------------
    cookies = analyze_cookies(set_cookie, findings)
    cors = analyze_cors(headers, findings)

    disclosure = {}
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        value = _first(headers, header)
        if value:
            disclosure[header] = value[:120]
            _add(findings, key=f"disclosure-{header}", title=f"Technology disclosure via {header}",
                 severity="Informational", description="Version banners help attackers fingerprint the stack.",
                 evidence=f"{header}: {value[:100]}", remediation="Remove or genericize the header.", cwe="CWE-200")

    # ---- Scoring ----------------------------------------------------------------------
    counted: dict[str, str] = {}
    for finding in findings:
        counted.setdefault(finding["key"], finding["severity"])
    severity_counts = {s: 0 for s in SEVERITIES}
    for sev in counted.values():
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    deduction = sum(DEDUCTIONS.get(sev, 0) for sev in counted.values())
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "observations": observations,
        "findings": findings,
        "score": score,
        "grade": grade,
        "severity_counts": severity_counts,
        "hsts": hsts_info,
        "csp": csp_info,
        "cookies": cookies,
        "cors": cors,
        "technology_disclosure": disclosure,
        "score_explanation": (
            f"Start at 100 and subtract {DEDUCTIONS} per distinct finding (duplicates count once): "
            f"{deduction} points deducted -> {score}/100 (grade {grade}). "
            "The score measures response-header hygiene only. It does not prove that the site is secure, "
            "and a high score does not mean the application has no vulnerabilities."
        ),
        "limitations": (
            "Header presence is observable; exploitability is not. CSP bypasses, CORS origin reflection and "
            "clickjacking require rendering or multi-origin tests that this passive scan does not perform. "
            "Findings marked 'Needs manual verification' must be confirmed by a human."
        ),
    }
