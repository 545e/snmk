"""
SWA AI — Threat Intelligence Provider Adapters
Implements concrete adapters for VirusTotal, AbuseIPDB, Shodan, Censys, AlienVault OTX, and URLhaus.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

from core.integrations.base import BaseIntegrationAdapter
from core.integrations.endpoint_policy import (
    EndpointPolicyError,
    validate_integration_endpoint,
)
from core.error_sanitizer import safe_error


class VirusTotalAdapter(BaseIntegrationAdapter):
    provider_id = "virustotal"
    display_name = "VirusTotal"
    category = "threat_intel"
    description = "Analyze suspicious files, domains, IPs and URLs to detect malware and breaches."
    documentation_url = "https://developers.virustotal.com/reference/overview"
    required_permissions = ["Standard API v3 User Access"]
    setup_instructions = (
        "1. Create a VirusTotal account at virustotal.com.\n"
        "2. Navigate to your user profile -> API Key.\n"
        "3. Copy your 64-character API key and paste it below."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "Enter VirusTotal v3 API Key"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "VirusTotal API key is missing.", "latency_ms": 0}
        
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get(
                    "https://www.virustotal.com/api/v3/users/current",
                    headers={"x-apikey": api_key}
                )
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    user_data = res.json().get("data", {}).get("attributes", {})
                    return {
                        "success": True,
                        "status": "CONNECTED",
                        "message": f"Successfully connected as {user_data.get('user_id', 'authenticated user')}.",
                        "latency_ms": latency,
                        "details": {"quota": user_data.get("quotas", {})}
                    }
                elif res.status_code == 429:
                    return {"success": False, "status": "RATE_LIMITED", "message": "VirusTotal rate limit reached. Wait before retrying or upgrade your API plan.", "latency_ms": latency}
                elif res.status_code in (401, 403):
                    return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid API key or unauthorized access.", "latency_ms": latency}
                else:
                    return {"success": False, "status": "ERROR", "message": f"VirusTotal responded with HTTP {res.status_code}.", "latency_ms": latency}
        except httpx.RequestError as exc:
            latency = int((time.perf_counter() - start) * 1000)
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Connection to VirusTotal timed out or failed.", exc), "latency_ms": latency}


class AbuseIPDBAdapter(BaseIntegrationAdapter):
    provider_id = "abuseipdb"
    display_name = "AbuseIPDB"
    category = "threat_intel"
    description = "Check IP address abuse confidence scores and reported malicious activity."
    documentation_url = "https://docs.abuseipdb.com/"
    required_permissions = ["Check IP Endpoint Access"]
    setup_instructions = (
        "1. Register at abuseipdb.com and create a Webmaster account.\n"
        "2. Go to the API tab in Account settings.\n"
        "3. Generate a key and paste it below."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "Enter AbuseIPDB Key"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "AbuseIPDB API key missing.", "latency_ms": 0}
        
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": api_key, "Accept": "application/json"},
                    params={"ipAddress": "1.1.1.1", "maxAgeInDays": 90}
                )
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": "AbuseIPDB query succeeded.", "latency_ms": latency}
                elif res.status_code in (401, 403):
                    return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid AbuseIPDB key.", "latency_ms": latency}
                else:
                    return {"success": False, "status": "ERROR", "message": f"AbuseIPDB returned HTTP {res.status_code}.", "latency_ms": latency}
        except Exception as exc:
            latency = int((time.perf_counter() - start) * 1000)
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": latency}


class ShodanAdapter(BaseIntegrationAdapter):
    provider_id = "shodan"
    display_name = "Shodan"
    category = "threat_intel"
    description = "Search engine for Internet-connected devices, exposed services, and banner grab intelligence."
    documentation_url = "https://developer.shodan.io/api"
    required_permissions = ["API Query Access"]
    setup_instructions = (
        "1. Login to your Shodan account.\n"
        "2. Copy the API Key shown at account.shodan.io.\n"
        "3. Paste into the API Key field."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "Enter Shodan API Key"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Shodan API key missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get(f"https://api.shodan.io/api-info?key={api_key}")
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    data = res.json()
                    return {"success": True, "status": "CONNECTED", "message": f"Shodan connected. Query credits: {data.get('query_credits', 0)}", "latency_ms": latency}
                elif res.status_code in (401, 403):
                    return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid Shodan key.", "latency_ms": latency}
                return {"success": False, "status": "ERROR", "message": f"Shodan HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class CensysAdapter(BaseIntegrationAdapter):
    provider_id = "censys"
    display_name = "Censys Search"
    category = "threat_intel"
    description = "Attack surface management and internet asset discovery intelligence."
    documentation_url = "https://search.censys.io/api"
    required_permissions = ["Search API Access"]
    setup_instructions = (
        "1. Register at search.censys.io.\n"
        "2. Go to Account -> API.\n"
        "3. Copy your API ID and API Secret."
    )

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_id", "label": "API ID", "type": "text", "required": True, "placeholder": "Censys API ID"},
            {"key": "api_secret", "label": "API Secret", "type": "password", "required": True, "placeholder": "Censys API Secret"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_id = credentials.get("api_id", "").strip()
        api_secret = credentials.get("api_secret", "").strip()
        if not api_id or not api_secret:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Censys ID and Secret required.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://search.censys.io/api/v1/account", auth=(api_id, api_secret))
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": "Censys API authenticated.", "latency_ms": latency}
                return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid Censys credentials.", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class AlienVaultOTXAdapter(BaseIntegrationAdapter):
    provider_id = "alienvault_otx"
    display_name = "AlienVault OTX"
    category = "threat_intel"
    description = "Open Threat Exchange community indicators of compromise (IOCs) and pulses."
    documentation_url = "https://otx.alienvault.com/api"
    required_permissions = ["OTX User Access"]
    setup_instructions = "1. Sign up at otx.alienvault.com.\n2. Obtain API Key from your profile page."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "OTX Key", "type": "password", "required": True, "placeholder": "Enter OTX Key"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "OTX API key missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://otx.alienvault.com/api/v1/user/me", headers={"X-OTX-API-KEY": api_key})
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": f"OTX user verified: {res.json().get('username')}", "latency_ms": latency}
                return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "OTX Key rejected.", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class URLhausAdapter(BaseIntegrationAdapter):
    provider_id = "urlhaus"
    display_name = "URLhaus (abuse.ch)"
    category = "threat_intel"
    description = "Malicious URL feed and payload tracking maintained by abuse.ch."
    documentation_url = "https://urlhaus.abuse.ch/api/"
    # Verified live: https://urlhaus-api.abuse.ch/v1/urls/recent/ returns
    # HTTP 401 without an Auth-Key, so this provider is NOT keyless.
    required_permissions = ["abuse.ch Auth-Key (required; 401 without one)"]
    setup_instructions = "1. Create a free abuse.ch account API key and paste it below; the public feed rejects unauthenticated requests with HTTP 401."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "auth_key", "label": "Auth-Key", "type": "password", "required": True, "placeholder": "abuse.ch Auth-Key"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        auth_key = credentials.get("auth_key", "").strip()
        headers = {"Auth-Key": auth_key} if auth_key else {}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://urlhaus-api.abuse.ch/v1/urls/recent/", headers=headers)
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": "URLhaus feed is reachable and operational.", "latency_ms": latency}
                return {"success": False, "status": "ERROR", "message": f"URLhaus returned HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class CisaKevAdapter(BaseIntegrationAdapter):
    provider_id = "cisa_kev"
    display_name = "CISA Known Exploited Vulnerabilities (KEV)"
    category = "threat_intel"
    description = "Official US CISA catalog of known exploited vulnerabilities requiring mandatory remediation."
    documentation_url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    required_permissions = ["Public Feed Access"]
    setup_instructions = "1. Public catalog maintained by CISA. No API key required; optionally enter custom feed endpoint."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "feed_url", "label": "Feed URL (Optional)", "type": "text", "required": False, "placeholder": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        url = credentials.get("feed_url") or endpoint_url or "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        try:
            # No credential is sent here, but the feed URL is operator
            # supplied, so the SSRF guard still applies.
            url = validate_integration_endpoint(url, provider_id=self.provider_id)
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "message": safe_error("Provider blocked the request.", exc), "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
                res = await client.head(url)
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code in (200, 301, 302):
                    return {"success": True, "status": "CONNECTED", "message": "CISA KEV catalog is reachable and operational.", "latency_ms": latency}
                return {"success": False, "status": "ERROR", "message": f"CISA KEV returned HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class FirstEpssAdapter(BaseIntegrationAdapter):
    provider_id = "first_epss"
    display_name = "FIRST Exploit Prediction Scoring System (EPSS)"
    category = "threat_intel"
    description = "Empirical exploit prediction probabilities and percentile rankings published by FIRST.org."
    documentation_url = "https://www.first.org/epss/api"
    required_permissions = ["Public API Access"]
    setup_instructions = "1. Public API provided by FIRST.org. Enter optional proxy/gateway endpoint if needed."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_url", "label": "API URL (Optional)", "type": "text", "required": False, "placeholder": "https://api.first.org/data/v1/epss"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        url = credentials.get("api_url") or endpoint_url or "https://api.first.org/data/v1/epss?cve=CVE-2021-44228"
        try:
            # No credential is sent here, but the API URL is operator
            # supplied, so the SSRF guard still applies.
            url = validate_integration_endpoint(url, provider_id=self.provider_id)
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "message": safe_error("Provider blocked the request.", exc), "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
                res = await client.get(url)
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": "FIRST EPSS API is reachable and operational.", "latency_ms": latency}
                return {"success": False, "status": "ERROR", "message": f"FIRST EPSS returned HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}



class GoogleSafeBrowsingAdapter(BaseIntegrationAdapter):
    provider_id = "google_safe_browsing"
    display_name = "Google Safe Browsing"
    category = "threat_intel"
    description = "Check URLs against Google Safe Browsing threat lists (phishing, malware, unwanted software)."
    documentation_url = "https://developers.google.com/safe-browsing/v4/get-started"
    required_permissions = ["Safe Browsing API v4 Key"]
    setup_instructions = "1. Enable Safe Browsing API in Google Cloud Console.\n2. Create an API key and paste it below."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [{"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "AIza..."}]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Google Safe Browsing API key is missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://safebrowsing.googleapis.com/v4/threatLists", params={"key": api_key})
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": "Google Safe Browsing API key verified.", "latency_ms": latency}
                return {"success": False, "status": "AUTHENTICATION_FAILED" if res.status_code in (400, 401, 403) else "ERROR", "message": f"HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class HybridAnalysisAdapter(BaseIntegrationAdapter):
    provider_id = "hybrid_analysis"
    display_name = "Hybrid Analysis"
    category = "threat_intel"
    description = "Existing sandbox report & hash reputation lookup via Falcon Sandbox / Hybrid Analysis."
    documentation_url = "https://www.hybrid-analysis.com/docs/api/v2"
    required_permissions = ["Hybrid Analysis API v2 Key"]
    setup_instructions = "1. Sign in to hybrid-analysis.com -> Profile -> API Key.\n2. Paste your API key below."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [{"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "Enter Hybrid Analysis API Key"}]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Hybrid Analysis API key is missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://www.hybrid-analysis.com/api/v2/key/current", headers={"api-key": api_key, "user-agent": "SNMK-Malware-Analysis"})
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": "Hybrid Analysis API key verified.", "latency_ms": latency}
                return {"success": False, "status": "AUTHENTICATION_FAILED" if res.status_code in (401, 403) else "ERROR", "message": f"HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class MetaDefenderAdapter(BaseIntegrationAdapter):
    provider_id = "metadefender"
    display_name = "MetaDefender Cloud"
    category = "threat_intel"
    description = "OPSWAT MetaDefender Cloud multi-engine hash & indicator reputation lookup."
    documentation_url = "https://docs.opswat.com/mdcloud"
    required_permissions = ["MetaDefender Cloud API Key"]
    setup_instructions = "1. Sign in to metadefender.opswat.com -> Account.\n2. Copy your API key and paste below."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [{"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "Enter MetaDefender API Key"}]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "MetaDefender API key is missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://api.metadefender.com/v4/apikey", headers={"apikey": api_key})
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": "MetaDefender Cloud API key verified.", "latency_ms": latency}
                return {"success": False, "status": "AUTHENTICATION_FAILED" if res.status_code in (401, 403) else "ERROR", "message": f"HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class IPinfoAdapter(BaseIntegrationAdapter):
    provider_id = "ipinfo"
    display_name = "IPinfo"
    category = "threat_intel"
    description = "ASN, ISP organization, and approximate network geolocation for IPv4/IPv6 reputation."
    documentation_url = "https://ipinfo.io/developers"
    required_permissions = ["IPinfo API Token"]
    setup_instructions = "1. Sign in at ipinfo.io/account/token.\n2. Copy your token and paste below."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [{"key": "token", "label": "API Token", "type": "password", "required": True, "placeholder": "Enter IPinfo Token"}]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        token = (credentials.get("token") or credentials.get("api_key") or "").strip()
        if not token:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "IPinfo token is missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://ipinfo.io/1.1.1.1/json", params={"token": token})
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    return {"success": True, "status": "CONNECTED", "message": "IPinfo token verified.", "latency_ms": latency}
                return {"success": False, "status": "AUTHENTICATION_FAILED" if res.status_code in (401, 403) else "ERROR", "message": f"HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Threat intelligence provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}
