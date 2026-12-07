"""
SNMK WAF Security & Integration
===============================
Provider inventory, configuration analysis and change-safety rules for web
application firewalls.  It performs *analysis* only: it never changes a
production WAF rule, and provider API calls are only reported when the
integration registry already knows the connection state.

Supported provider families (catalog):
Cloudflare WAF, AWS WAF, Azure WAF, Google Cloud Armor, ModSecurity/CRS, NGINX+CRS.
"""

from __future__ import annotations

import re
from typing import Any

from core.error_sanitizer import safe_log_text

WAF_PROVIDER_CATALOG: dict[str, dict[str, Any]] = {
    "cloudflare": {"display_name": "Cloudflare WAF", "kind": "cloud", "configurable_remotely": True},
    "aws_waf": {"display_name": "AWS WAF", "kind": "cloud", "configurable_remotely": True},
    "azure_waf": {"display_name": "Azure Web Application Firewall", "kind": "cloud", "configurable_remotely": True},
    "gcp_armor": {"display_name": "Google Cloud Armor", "kind": "cloud", "configurable_remotely": True},
    "modsecurity": {"display_name": "ModSecurity + OWASP CRS", "kind": "self_hosted", "configurable_remotely": False},
    "nginx_crs": {"display_name": "NGINX + OWASP CRS", "kind": "self_hosted", "configurable_remotely": False},
}

_HEALTHY = "HEALTHY"
_NOT_CONFIGURED = "NOT CONFIGURED"
_NOT_TESTED = "NOT TESTED"
_AUTHENTICATION_FAILED = "AUTHENTICATION FAILED"
_FAILED = "FAILED"


def _provider_for(integration: dict[str, Any]) -> str | None:
    haystack = " ".join(
        str(integration.get(key, "")) for key in ("provider_id", "category", "display_name")
    ).lower()
    aliases = {
        "cloudflare": "cloudflare",
        "aws_waf": "aws_waf",
        "azure_waf": "azure_waf",
        "gcp_armor": "gcp_armor",
        "modsecurity": "modsecurity",
        "nginx": "nginx_crs",
    }
    for alias, provider in aliases.items():
        if alias in haystack:
            return provider
    if "waf" in haystack:
        return "modsecurity"
    return None


def get_waf_inventory(
    configured_integrations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Provider catalog plus the truthful state of each configured WAF."""
    if configured_integrations is None:
        from core.integrations.registry import integration_registry

        configured_integrations = integration_registry.list_configured_integrations()

    configured: list[dict[str, Any]] = []
    for integration in configured_integrations or []:
        provider = _provider_for(integration)
        if not provider:
            continue
        raw = str(integration.get("status") or "").upper()
        if raw == "CONNECTED":
            status = _HEALTHY
        elif "AUTH" in raw or raw == "INVALID_KEY":
            status = _AUTHENTICATION_FAILED
        elif raw in ("FAILED", "ERROR"):
            status = _FAILED
        else:
            status = _NOT_TESTED
        configured.append({
            "provider": provider,
            "display_name": WAF_PROVIDER_CATALOG[provider]["display_name"],
            "integration_name": integration.get("display_name"),
            "status": status,
            "last_tested_at": integration.get("last_tested_at"),
            "detail": safe_log_text(integration.get("last_error") or "")[:300],
        })

    return {
        "success": True,
        "catalog": WAF_PROVIDER_CATALOG,
        "configured": configured,
        "configured_count": len(configured),
        "unconfigured_providers": [
            key for key in WAF_PROVIDER_CATALOG if key not in {c["provider"] for c in configured}
        ],
        "change_policy": {
            "auto_apply": False,
            "requires": ["human approval", "configuration backup", "reviewed diff", "test validation", "rollback plan"],
        },
    }


# --- ModSecurity / CRS configuration analysis -------------------------------

def analyze_modsecurity_config(text: str) -> dict[str, Any]:
    """Static review of a ModSecurity/CRS configuration. Never executes it."""
    findings: list[dict[str, str]] = []
    source = text or ""

    def add(severity: str, title: str, evidence: str, recommendation: str) -> None:
        findings.append({
            "severity": severity,
            "title": title,
            "evidence": evidence[:200],
            "recommendation": recommendation,
        })

    engine = re.search(r"(?im)^\s*SecRuleEngine\s+(\w+)", source)
    if not engine:
        add("MEDIUM", "SecRuleEngine is not configured", "directive absent",
            "Set SecRuleEngine On (or DetectionOnly only for staging).")
    elif engine.group(1).lower() == "off":
        add("HIGH", "WAF is disabled", "SecRuleEngine Off", "Enable the engine: SecRuleEngine On.")
    elif engine.group(1).lower() == "detectiononly":
        add("MEDIUM", "WAF runs in DetectionOnly", "SecRuleEngine DetectionOnly",
            "Switch to On after tuning to actually block attacks.")

    has_crs = bool(re.search(r"(?i)crs-setup\.conf|REQUEST-\d{3}-[A-Za-z0-9_-]+\.conf|sample_attacks", source))
    if not has_crs:
        add("HIGH", "OWASP CRS not detected", "no crs-setup.conf / REQUEST-*.conf include",
            "Include the OWASP Core Rule Set.")
    else:
        version = re.search(r"(?i)core rule set[^\n]{0,80}?v?(\d+\.\d+\.\d+)", source)
        if version:
            major = int(version.group(1).split(".")[0])
            if major < 4:
                add("LOW", f"Old CRS version {version.group(1)}", version.group(0),
                    "Upgrade to CRS 4.x.")

    paranoia = re.search(r"(?i)tx\.paranoia_level\s*=\s*'?(\d+)'?", source)
    level = int(paranoia.group(1)) if paranoia else 1
    if level <= 1:
        add("LOW", f"Paranoia level {level}", paranoia.group(0) if paranoia else "default (1)",
            "Consider paranoia level 2+ after tuning.")

    audit = re.search(r"(?im)^\s*SecAuditEngine\s+(\w+)", source)
    if not audit or audit.group(1).lower() == "off":
        add("MEDIUM", "Audit logging disabled", audit.group(0) if audit else "directive absent",
            "Enable SecAuditEngine (RelevantOnly is usually enough) for incident analysis.")

    removals = re.findall(r"(?i)(?:SecRuleRemoveById|ctl:ruleRemoveById)\s*[= ]\s*([\d,\-\s]+)", source)
    if removals:
        ids = sum(len([p for p in re.split(r"[,\s]+", group) if p]) for group in removals)
        add("MEDIUM", f"{ids} rule exclusions configured", "; ".join(removals)[:160],
            "Review every exclusion: broad ID ranges disable whole categories.")

    body_limit = re.search(r"(?im)^\s*SecRequestBodyLimit\s+(\d+)", source)
    if body_limit and int(body_limit.group(1)) > 200 * 1024 * 1024:
        add("LOW", "Very large request body limit", body_limit.group(0),
            "Large limits weaken DoS protection.")

    anomaly = re.search(r"(?i)inbound_anomaly_score_threshold\s*=\s*'?(\d+)'?", source)
    if anomaly and int(anomaly.group(1)) > 20:
        add("MEDIUM", "High inbound anomaly threshold", anomaly.group(0),
            "The default threshold is 5; a high value lets attacks pass.")

    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return {
        "success": True,
        "engine_mode": engine.group(1) if engine else None,
        "crs_detected": has_crs,
        "paranoia_level": level,
        "findings": findings,
        "summary": {"total": len(findings), **counts},
        "note": "Static analysis only; no rule was executed or changed.",
    }


# --- Change safety ----------------------------------------------------------

class WafChangeRefused(Exception):
    """Raised when a WAF change lacks the required safety controls."""


def validate_waf_change(
    approved_by: str | None,
    backup_path: str | None,
    diff: str | None,
    rollback_plan: str | None,
) -> dict[str, Any]:
    """A production WAF change needs approval, a backup, a diff and a rollback plan."""
    missing = []
    if not (approved_by or "").strip():
        missing.append("human approval")
    if not (backup_path or "").strip():
        missing.append("configuration backup")
    if not (diff or "").strip():
        missing.append("reviewed diff")
    if not (rollback_plan or "").strip():
        missing.append("rollback plan")
    if missing:
        raise WafChangeRefused("WAF change refused; missing: " + ", ".join(missing))
    return {"approved": True, "approved_by": approved_by, "auto_apply": False}
