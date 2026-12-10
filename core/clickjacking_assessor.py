"""
SNMK - Defensive clickjacking assessment
========================================

Fetches an authorized target's response headers and evaluates the browser
framing protections:

* ``X-Frame-Options`` (including conflicting or obsolete values),
* ``Content-Security-Policy: frame-ancestors`` (including over-permissive
  policies and report-only policies),
* conflicts between the two mechanisms,
* framing-relevant cookie attributes (``SameSite`` / ``Secure``).

This is a passive header assessment. It never builds a malicious overlay
page, never targets real users and never harvests credentials. Cookie values
are never returned: only the cookie name and its attributes.
"""

from __future__ import annotations

from typing import Any

import httpx

from core import tls_policy
from core.cyber_tools import _validate_safe_target_url
from core.error_sanitizer import safe_error

__all__ = ["ClickjackingAssessor"]


def _csp_directives(csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in (csp or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives


def _parse_cookie_attributes(cookie_header: str) -> dict[str, Any]:
    """Returns the cookie name and its attributes. The value is discarded."""
    segments = [segment.strip() for segment in cookie_header.split(";") if segment.strip()]
    name = segments[0].split("=", 1)[0] if segments else ""
    attrs = {
        segment.split("=", 1)[0].strip().lower(): (
            segment.split("=", 1)[1].strip() if "=" in segment else True
        )
        for segment in segments[1:]
    }
    return {
        "name": name,
        "samesite": attrs.get("samesite"),
        "secure": bool(attrs.get("secure")),
        "httponly": bool(attrs.get("httponly")),
    }


class ClickjackingAssessor:
    """Evaluates framing protections on an authorized web target."""

    @classmethod
    async def assess(cls, target_url: str, allow_lab: bool = False) -> dict[str, Any]:
        safe_url = _validate_safe_target_url(target_url, allow_lab=allow_lab)
        if not safe_url:
            return {
                "target_url": target_url,
                "error": "Target URL is invalid or points to restricted/private address space.",
                "verdict": "UNKNOWN",
                "findings": [],
            }

        try:
            async with httpx.AsyncClient(
                **tls_policy.client_kwargs(timeout=10.0, follow_redirects=True)
            ) as client:
                response = await client.get(safe_url)
        except Exception as exc:  # noqa: BLE001 - report the sanitized reason
            return {
                "target_url": target_url,
                "error": safe_error("Failed to connect to target.", exc),
                "verdict": "UNKNOWN",
                "findings": [],
            }

        return cls.evaluate_response(
            target_url=target_url,
            final_url=str(response.url),
            status_code=response.status_code,
            headers={key.lower(): value for key, value in response.headers.items()},
            cookie_headers=response.headers.get_list("set-cookie"),
        )

    @classmethod
    def evaluate_response(
        cls,
        *,
        target_url: str,
        final_url: str,
        status_code: int,
        headers: dict[str, str],
        cookie_headers: list[str] | None = None,
    ) -> dict[str, Any]:
        """Pure analysis of an already-fetched response (used by tests too)."""
        headers = {key.lower(): value for key, value in headers.items()}
        cookie_headers = cookie_headers or []

        xfo = headers.get("x-frame-options")
        csp = headers.get("content-security-policy")
        csp_ro = headers.get("content-security-policy-report-only")
        frame_ancestors = _csp_directives(csp or "").get("frame-ancestors")
        frame_ancestors_ro = _csp_directives(csp_ro or "").get("frame-ancestors")

        findings: list[dict[str, Any]] = []

        def add(severity: str, title: str, evidence: str, remediation: str) -> None:
            findings.append({
                "severity": severity,
                "title": title,
                "evidence": evidence,
                "remediation": remediation,
            })

        # ---- X-Frame-Options ------------------------------------------------
        if xfo:
            value = xfo.strip().lower()
            if value not in ("deny", "sameorigin"):
                add(
                    "MEDIUM",
                    "X-Frame-Options uses an invalid or obsolete value",
                    f"X-Frame-Options: {xfo}",
                    "Use DENY or SAMEORIGIN. ALLOW-FROM is obsolete and ignored by modern browsers.",
                )

        # ---- CSP frame-ancestors -------------------------------------------
        if frame_ancestors is None:
            if not xfo:
                add(
                    "HIGH",
                    "No clickjacking protection",
                    "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                    "Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and "
                    "X-Frame-Options: DENY (or SAMEORIGIN) for legacy browsers.",
                )
            else:
                add(
                    "LOW",
                    "Legacy framing protection only",
                    f"X-Frame-Options: {xfo}; no CSP frame-ancestors.",
                    "Add Content-Security-Policy: frame-ancestors 'none' or 'self' as the modern control.",
                )
        else:
            values = [value.lower() for value in frame_ancestors]
            if "*" in values:
                add(
                    "HIGH",
                    "CSP frame-ancestors allows any origin",
                    "Content-Security-Policy: frame-ancestors *",
                    "Restrict to 'none' or 'self'.",
                )
            elif any(value.startswith(("http:", "https:")) for value in values):
                add(
                    "MEDIUM",
                    "CSP frame-ancestors allows external origins",
                    "frame-ancestors " + " ".join(frame_ancestors),
                    "Only allow 'self' unless cross-origin embedding is a documented requirement.",
                )
            if xfo and values:
                xfo_value = xfo.strip().lower()
                if xfo_value == "deny" and values[0] != "'none'":
                    add(
                        "INFO",
                        "Conflicting framing policies",
                        f"X-Frame-Options: DENY but frame-ancestors {values[0]}",
                        "Align both directives; DENY corresponds to frame-ancestors 'none'.",
                    )

        if frame_ancestors is None and frame_ancestors_ro is not None:
            add(
                "LOW",
                "Framing policy is report-only",
                "frame-ancestors is set only in Content-Security-Policy-Report-Only.",
                "Enforce the policy in Content-Security-Policy.",
            )

        # ---- Cookies -------------------------------------------------------
        for cookie_header in cookie_headers:
            cookie = _parse_cookie_attributes(cookie_header)
            if not cookie["samesite"]:
                add(
                    "LOW",
                    f"Cookie '{cookie['name']}' has no SameSite attribute",
                    f"Set-Cookie ({cookie['name']}): SameSite absent",
                    "Set SameSite=Lax or Strict for session cookies.",
                )
            elif str(cookie["samesite"]).lower() == "none" and not cookie["secure"]:
                add(
                    "MEDIUM",
                    f"Cookie '{cookie['name']}' is SameSite=None without Secure",
                    f"Set-Cookie ({cookie['name']}): SameSite=None; Secure absent",
                    "SameSite=None requires Secure.",
                )

        high = sum(1 for finding in findings if finding["severity"] in ("CRITICAL", "HIGH"))
        medium = sum(1 for finding in findings if finding["severity"] == "MEDIUM")
        if high:
            verdict = "VULNERABLE"
        elif findings:
            verdict = "PARTIALLY PROTECTED"
        else:
            verdict = "PROTECTED"

        return {
            "target_url": target_url,
            "final_url": final_url,
            "status_code": status_code,
            "verdict": verdict,
            "framing": {
                "x_frame_options": xfo,
                "frame_ancestors": frame_ancestors,
                "frame_ancestors_report_only": frame_ancestors_ro,
            },
            "findings": findings,
            "summary": {
                "total": len(findings),
                "high": high,
                "medium": medium,
                "low": sum(1 for finding in findings if finding["severity"] == "LOW"),
                "info": sum(1 for finding in findings if finding["severity"] == "INFO"),
            },
        }
