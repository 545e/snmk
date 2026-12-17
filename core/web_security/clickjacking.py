"""Clickjacking assessment for an authorized target.

Reuses :class:`core.clickjacking_assessor.ClickjackingAssessor` for header
evaluation and adds the honesty layer the platform requires: a header result is
never reported as a confirmed exploit, and browser rendering is explicitly NOT
attempted (no overlay page is built, no user interaction is simulated).
"""

from __future__ import annotations

from typing import Any

from core.clickjacking_assessor import ClickjackingAssessor
from core.web_security.headers_analyzer import parse_csp


def assess_clickjacking(headers: dict[str, list[str]], set_cookie: list[str],
                        target_url: str, final_url: str, status_code: int | None) -> dict[str, Any]:
    flat_headers = {k: (v[0] if v else "") for k, v in headers.items()}
    base = ClickjackingAssessor.evaluate_response(
        target_url=target_url,
        final_url=final_url,
        status_code=status_code or 0,
        headers=flat_headers,
        cookie_headers=set_cookie,
    )

    xfo = (flat_headers.get("x-frame-options") or "").strip().lower() or None
    frame_ancestors = None
    policies = [v for k, v in headers.items() if k == "content-security-policy" for v in v]
    for policy in policies:
        fa = parse_csp(policy).get("frame-ancestors")
        if fa is not None:
            frame_ancestors = [f.lower() for f in fa]

    # Header-level protection state (not browser-verified).
    if frame_ancestors:
        if "*" in frame_ancestors:
            protection = "none"
        elif any(v.startswith(("http:", "https:")) for v in frame_ancestors):
            protection = "restricted_external"
        else:
            protection = "modern"
    elif xfo in ("deny", "sameorigin"):
        protection = "legacy"
    elif xfo:
        protection = "invalid"
    else:
        protection = "none"

    conflicting = bool(xfo and frame_ancestors and (
        (xfo == "deny" and frame_ancestors[0] not in ("'none'",)) or
        (xfo == "sameorigin" and frame_ancestors[0] in ("*",) )
    ))

    # Distinguish what headers say from what a browser would do.
    if protection == "none":
        exploitability = "not_confirmed"
        verdict = "FRAMEABLE_BY_HEADERS"
    elif protection in ("modern", "legacy"):
        exploitability = "not_tested"
        verdict = "PROTECTED_BY_HEADERS"
    elif protection == "restricted_external":
        exploitability = "not_tested"
        verdict = "PARTIALLY_PROTECTED"
    else:
        exploitability = "not_tested"
        verdict = "NEEDS_MANUAL_VERIFICATION"

    return {
        "verdict": verdict,
        "header_protection": protection,
        "exploitability": exploitability,
        "browser_rendering_verified": False,
        "x_frame_options": xfo,
        "x_frame_options_valid": xfo in ("deny", "sameorigin"),
        "frame_ancestors": frame_ancestors,
        "conflicting_policies": conflicting,
        "findings": base.get("findings", []),
        "summary": base.get("summary", {}),
        "sameorigin_behavior": (
            "Header allows only the same origin." if xfo == "sameorigin"
            else "Header denies all framing." if xfo == "deny"
            else "No DENY/SAMEORIGIN enforced by X-Frame-Options."
        ),
        "limitations": (
            "This is a passive header assessment. No overlay page was built and no browser rendering "
            "was attempted, so framing is NOT confirmed exploitable or confirmed blocked in a real "
            "browser. CSP may be ignored by some engines, and auth flows, X-Frame-Options ignored on "
            "redirects, or JavaScript frame busting can change the real behavior. Treat the verdict as "
            "header evidence requiring manual verification."
        ),
    }
