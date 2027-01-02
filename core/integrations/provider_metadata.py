"""SNMK V7.1 — Centralized Official Provider Registration & Tier Metadata.

Every URL points to an official vendor developer console or public documentation page.
Never contains credentials, private tokens, or invented endpoints.
"""
from __future__ import annotations

from typing import Any

PROVIDER_OFFICIAL_META: dict[str, dict[str, Any]] = {
    # --- AI Model Providers ---
    "openai": {
        "registration_url": "https://platform.openai.com/api-keys",
        "credential_management_url": "https://platform.openai.com/settings/organization/api-keys",
        "free_tier": "paid",
        "subscription_note": "Pay-as-you-go API billing required",
    },
    "anthropic": {
        "registration_url": "https://console.anthropic.com/settings/keys",
        "credential_management_url": "https://console.anthropic.com/settings/keys",
        "free_tier": "paid",
        "subscription_note": "Pay-as-you-go API credits required",
    },
    "gemini": {
        "registration_url": "https://aistudio.google.com/app/apikey",
        "credential_management_url": "https://aistudio.google.com/app/apikey",
        "free_tier": "freemium",
        "subscription_note": "Free rate-limited tier available in Google AI Studio",
    },
    "groq": {
        "registration_url": "https://console.groq.com/keys",
        "credential_management_url": "https://console.groq.com/keys",
        "free_tier": "freemium",
        "subscription_note": "Free developer tier with rate limits; paid tiers available",
    },
    "openrouter": {
        "registration_url": "https://openrouter.ai/keys",
        "credential_management_url": "https://openrouter.ai/settings/keys",
        "free_tier": "freemium",
        "subscription_note": "Selected free models available; pay-as-you-go for premium models",
    },
    "ollama": {
        "registration_url": "https://ollama.com/download",
        "credential_management_url": "https://ollama.com/library",
        "free_tier": "free_local",
        "subscription_note": "Free open-source local runtime (no API key required)",
    },
    # --- Public & Keyless Vulnerability / Health Intelligence ---
    "cisa_kev": {
        "registration_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "credential_management_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless US CISA catalog",
    },
    "first_epss": {
        "registration_url": "https://www.first.org/epss/api",
        "credential_management_url": "https://www.first.org/epss/api",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless FIRST.org EPSS API",
    },
    "github_status": {
        "registration_url": "https://www.githubstatus.com/api",
        "credential_management_url": "https://www.githubstatus.com/",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless GitHub status API",
    },
    "cloudflare_status": {
        "registration_url": "https://www.cloudflarestatus.com/api",
        "credential_management_url": "https://www.cloudflarestatus.com/",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless Cloudflare status API",
    },
    "urlhaus": {
        "registration_url": "https://auth.abuse.ch/",
        "credential_management_url": "https://auth.abuse.ch/",
        "free_tier": "free_key_required",
        "subscription_note": "Free abuse.ch Auth-Key required for API queries",
    },
    # --- Threat Intelligence & Malware ---
    "virustotal": {
        "registration_url": "https://www.virustotal.com/gui/join-us",
        "credential_management_url": "https://www.virustotal.com/gui/my-apikey",
        "free_tier": "freemium",
        "subscription_note": "Free public API tier (rate limited); enterprise tiers available",
    },
    "abuseipdb": {
        "registration_url": "https://www.abuseipdb.com/register",
        "credential_management_url": "https://www.abuseipdb.com/account/api",
        "free_tier": "freemium",
        "subscription_note": "Free tier (1,000 checks/day); paid plans available",
    },
    "alienvault_otx": {
        "registration_url": "https://otx.alienvault.com/",
        "credential_management_url": "https://otx.alienvault.com/settings",
        "free_tier": "free_key_required",
        "subscription_note": "Free OTX account API key",
    },
    "hibp": {
        "registration_url": "https://haveibeenpwned.com/API/Key",
        "credential_management_url": "https://haveibeenpwned.com/API/Key",
        "free_tier": "paid",
        "subscription_note": "Paid API key required for authorized email breach queries",
    },
    "shodan": {
        "registration_url": "https://account.shodan.io/register",
        "credential_management_url": "https://account.shodan.io/",
        "free_tier": "freemium",
        "subscription_note": "Free account with limited credits; paid membership for full API",
    },
    "censys": {
        "registration_url": "https://search.censys.io/register",
        "credential_management_url": "https://search.censys.io/account/api",
        "free_tier": "freemium",
        "subscription_note": "Free community quota; paid plans available",
    },
    "google_safe_browsing": {
        "registration_url": "https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com",
        "credential_management_url": "https://console.cloud.google.com/apis/credentials",
        "free_tier": "freemium",
        "subscription_note": "Google Cloud API key required (non-commercial quota available)",
    },
    "hybrid_analysis": {
        "registration_url": "https://www.hybrid-analysis.com/signup",
        "credential_management_url": "https://www.hybrid-analysis.com/my-account",
        "free_tier": "freemium",
        "subscription_note": "Free community API key with quota limits",
    },
    "metadefender": {
        "registration_url": "https://my.opswat.com/",
        "credential_management_url": "https://metadefender.com/",
        "free_tier": "freemium",
        "subscription_note": "Free tier with daily limits; commercial plans available",
    },
    # --- IP & Network Intelligence ---
    "ipinfo": {
        "registration_url": "https://ipinfo.io/signup",
        "credential_management_url": "https://ipinfo.io/account/token",
        "free_tier": "freemium",
        "subscription_note": "Free tier available (monthly request limit)",
    },
    "ip2location": {
        "registration_url": "https://www.ip2location.io/sign-up",
        "credential_management_url": "https://www.ip2location.io/dashboard",
        "free_tier": "freemium",
        "subscription_note": "Free starter plan available",
    },
    "ipinfodb": {
        "registration_url": "https://www.ip2location.io/sign-up",
        "credential_management_url": "https://www.ip2location.io/dashboard",
        "free_tier": "legacy",
        "deprecated": True,
        "recommended_replacement": "ip2location",
        "subscription_note": "Legacy service; prefer IP2Location.io for new registrations",
    },
    "bettercap": {
        "registration_url": "https://www.bettercap.org/installation/",
        "credential_management_url": "https://www.bettercap.org/usage/",
        "free_tier": "free_local",
        "subscription_note": "Open-source local lab sensor (authorized networks only)",
    },
    # --- Code, Web & Vulnerability Management ---
    "snyk": {
        "registration_url": "https://app.snyk.io/login",
        "credential_management_url": "https://app.snyk.io/account",
        "free_tier": "freemium",
        "subscription_note": "Free developer plan with monthly test limits",
    },
    "defectdojo": {
        "registration_url": "https://www.defectdojo.org/",
        "credential_management_url": "https://documentation.defectdojo.com/integrations/api/",
        "free_tier": "free_local",
        "subscription_note": "Self-hosted open-source instance token",
    },
    "tenable": {
        "registration_url": "https://www.tenable.com/products/tenable-vulnerability-management",
        "credential_management_url": "https://cloud.tenable.com/",
        "free_tier": "paid",
        "subscription_note": "Licensed Tenable subscription required",
    },
    "owasp_zap": {
        "registration_url": "https://www.zaproxy.org/download/",
        "credential_management_url": "https://www.zaproxy.org/docs/api/",
        "free_tier": "free_local",
        "subscription_note": "Free open-source local scanner API key",
    },
    "local_security_headers": {
        "registration_url": "https://owasp.org/www-project-secure-headers/",
        "credential_management_url": "https://owasp.org/www-project-secure-headers/",
        "free_tier": "free_keyless",
        "subscription_note": "Free Keyless — built into SNMK, no API key or external scan required",
    },
    "securityheaders": {
        "registration_url": "https://securityheaders.com/api/",
        "credential_management_url": "https://securityheaders.com/api/",
        "free_tier": "discontinued",
        "deprecated": True,
        "discontinued": True,
        "recommended_replacement": "local_security_headers",
        "subscription_note": "Discontinued subscription API; use SNMK Local Security Headers Analyzer (Free Keyless) instead",
    },
    # --- Cloud Security ---
    "aws": {
        "registration_url": "https://aws.amazon.com/",
        "credential_management_url": "https://console.aws.amazon.com/iam/",
        "free_tier": "freemium",
        "subscription_note": "AWS IAM scoped credentials / short-lived STS tokens recommended",
    },
    "gcp": {
        "registration_url": "https://console.cloud.google.com/",
        "credential_management_url": "https://console.cloud.google.com/iam-admin/serviceaccounts",
        "free_tier": "freemium",
        "subscription_note": "GCP service account / workload identity recommended",
    },
    "azure": {
        "registration_url": "https://portal.azure.com/",
        "credential_management_url": "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps",
        "free_tier": "freemium",
        "subscription_note": "Microsoft Entra app registration / managed identity",
    },
    # --- SIEM / EDR ---
    "wazuh": {
        "registration_url": "https://wazuh.com/install/",
        "credential_management_url": "https://documentation.wazuh.com/current/user-manual/api/",
        "free_tier": "free_local",
        "subscription_note": "Open-source self-hosted Wazuh manager API",
    },
    "splunk": {
        "registration_url": "https://www.splunk.com/",
        "credential_management_url": "https://docs.splunk.com/Documentation/Splunk/latest/Security/CreateAuthTokens",
        "free_tier": "paid",
        "subscription_note": "Enterprise/Cloud license or self-hosted trial",
    },
    "elastic_security": {
        "registration_url": "https://www.elastic.co/security",
        "credential_management_url": "https://www.elastic.co/guide/en/kibana/current/api-keys.html",
        "free_tier": "freemium",
        "subscription_note": "Self-hosted free basic tier or Elastic Cloud",
    },
    "ms_sentinel": {
        "registration_url": "https://portal.azure.com/#view/HubsExtension/BrowseResource/resourceType/microsoft.securityinsights%2Fworkspaces",
        "credential_management_url": "https://portal.azure.com/",
        "free_tier": "paid",
        "subscription_note": "Azure subscription with Microsoft Sentinel workspace",
    },
    "crowdstrike": {
        "registration_url": "https://www.crowdstrike.com/falcon-platform/",
        "credential_management_url": "https://falcon.crowdstrike.com/api-clients-and-keys",
        "free_tier": "paid",
        "subscription_note": "Enterprise CrowdStrike Falcon subscription required",
    },
    # --- Notifications ---
    "slack": {
        "registration_url": "https://api.slack.com/apps",
        "credential_management_url": "https://api.slack.com/apps",
        "free_tier": "freemium",
        "subscription_note": "Free Slack workspace app / incoming webhook supported",
    },
    # --- Public Keyless Vulnerability & Network Intelligence (Restored 5 -> 43 total) ---
    "nvd": {
        "registration_url": "https://nvd.nist.gov/developers/request-an-api-key",
        "credential_management_url": "https://nvd.nist.gov/developers/",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless NIST CVE/CVSS API (optional free key raises rate limit)",
    },
    "osv": {
        "registration_url": "https://google.github.io/osv.dev/api/",
        "credential_management_url": "https://osv.dev/",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless Google Open Source Vulnerabilities API",
    },
    "cve_org": {
        "registration_url": "https://cveawg.mitre.org/api-docs/",
        "credential_management_url": "https://www.cve.org/",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless official CVE Program Services API",
    },
    "ripestat": {
        "registration_url": "https://stat.ripe.net/docs/02.data-api/",
        "credential_management_url": "https://stat.ripe.net/",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless RIPE NCC ASN/prefix/routing API",
    },
    "rdap": {
        "registration_url": "https://www.icann.org/rdap",
        "credential_management_url": "https://lookup.icann.org/",
        "free_tier": "free_keyless",
        "subscription_note": "Public keyless ICANN Registration Data Access Protocol",
    },
}


def enrich_provider_dict(p: dict[str, Any]) -> dict[str, Any]:
    """Attach official registration, credential-management, and tier metadata without mutating input."""
    pid = str(p.get("provider_id") or "").lower()
    meta = PROVIDER_OFFICIAL_META.get(pid) or {}
    out = dict(p)
    out["registration_url"] = meta.get("registration_url") or out.get("documentation_url") or ""
    out["credential_management_url"] = meta.get("credential_management_url") or out["registration_url"]
    out["free_tier"] = meta.get("free_tier") or ("free_keyless" if out.get("keyless") else "unknown")
    out["subscription_note"] = meta.get("subscription_note") or ""
    out["deprecated"] = bool(meta.get("deprecated", False))
    out["discontinued"] = bool(meta.get("discontinued", False))
    out["recommended_replacement"] = meta.get("recommended_replacement") or ""
    out["docs_checked_at"] = "2026-12-30"
    return out
