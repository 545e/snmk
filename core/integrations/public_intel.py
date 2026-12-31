"""SNMK V7.2 — Free, Keyless, Official Public Cybersecurity Intelligence Adapters.

Every adapter hits an official documented public endpoint using safe read-only probes.
Zero API keys required. Zero fabricated responses. Proper schema validation.
"""
from __future__ import annotations

import time
from typing import Any

import httpx

from core.integrations.base import BaseIntegrationAdapter


class _KeylessJsonAdapter(BaseIntegrationAdapter):
    """Shared safe read-only HTTP probe for keyless public JSON APIs."""

    probe_url: str = ""
    probe_method: str = "GET"
    probe_json: dict[str, Any] | None = None
    expected_keys: tuple[str, ...] = ()

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return []

    async def test_connection(
        self,
        credentials: dict[str, str] | None = None,
        endpoint_url: str | None = None,
    ) -> dict[str, Any]:
        url = self.probe_url
        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
                if self.probe_method == "POST":
                    resp = await client.post(url, json=self.probe_json or {}, headers={"User-Agent": "SNMK-VAPT/7.2"})
                else:
                    resp = await client.get(url, headers={"User-Agent": "SNMK-VAPT/7.2"})
            latency_ms = int(round((time.perf_counter() - t0) * 1000))
            if resp.status_code == 429:
                return {"success": False, "status": "RATE_LIMITED", "message": f"HTTP 429 rate limited by {self.display_name}.", "latency_ms": latency_ms}
            if resp.status_code >= 400:
                return {"success": False, "status": "UNREACHABLE", "message": f"HTTP {resp.status_code} from {self.display_name}.", "latency_ms": latency_ms}
            try:
                data = resp.json()
            except Exception:
                return {"success": False, "status": "ERROR", "message": f"Non-JSON response from {self.display_name}.", "latency_ms": latency_ms}
            if self.expected_keys and isinstance(data, dict):
                missing = [k for k in self.expected_keys if k not in data]
                if missing:
                    return {"success": False, "status": "ERROR", "message": f"Unexpected schema (missing {missing}).", "latency_ms": latency_ms}
            return {
                "success": True,
                "status": "CONNECTED",
                "message": f"Verified live response from {self.display_name} ({latency_ms} ms).",
                "latency_ms": latency_ms,
            }
        except httpx.TimeoutException:
            return {"success": False, "status": "UNREACHABLE", "message": f"Request timed out reaching {self.display_name}.", "latency_ms": None}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": f"Connection error: {type(exc).__name__}", "latency_ms": None}


class NVDAdapter(_KeylessJsonAdapter):
    provider_id = "nvd"
    display_name = "NVD (NIST CVE Database)"
    category = "threat_intel"
    description = "Official NIST National Vulnerability Database REST API v2.0 (CVE & CVSS enrichment)."
    documentation_url = "https://nvd.nist.gov/developers/vulnerabilities"
    required_permissions = "None (public keyless; optional API key raises rate limits)"
    setup_instructions = "Works immediately with zero API key. Click Test to verify live NIST NVD connectivity."
    probe_url = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1"
    expected_keys = ("vulnerabilities",)


class OSVAdapter(_KeylessJsonAdapter):
    provider_id = "osv"
    display_name = "OSV (Google Open Source Vulns)"
    category = "code_security"
    description = "Official Google Open Source Vulnerabilities API for dependency & SBOM enrichment."
    documentation_url = "https://google.github.io/osv.dev/api/"
    required_permissions = "None (public keyless API)"
    setup_instructions = "Works immediately with zero API key. Click Test to verify live OSV query health."
    probe_url = "https://api.osv.dev/v1/query"
    probe_method = "POST"
    probe_json = {"package": {"name": "jinja2", "ecosystem": "PyPI"}}
    expected_keys = ("vulns",)


class CVEOrgAdapter(_KeylessJsonAdapter):
    provider_id = "cve_org"
    display_name = "CVE.org (Official CVE Registry)"
    category = "threat_intel"
    description = "Official CVE Program Services API for authoritative CVE record lookups."
    documentation_url = "https://cveawg.mitre.org/api-docs/"
    required_permissions = "None (public keyless read API)"
    setup_instructions = "Works immediately with zero API key. Click Test to verify CVE.org API health."
    probe_url = "https://cveawg.mitre.org/api/cve/CVE-2021-44228"
    expected_keys = ("cveMetadata",)


class RIPEstatAdapter(_KeylessJsonAdapter):
    provider_id = "ripestat"
    display_name = "RIPEstat (ASN & Routing Intel)"
    category = "ip_intelligence"
    description = "Official RIPE NCC public data API for ASN, prefix, and BGP routing intelligence."
    documentation_url = "https://stat.ripe.net/docs/02.data-api/"
    required_permissions = "None (public keyless API)"
    setup_instructions = "Works immediately with zero API key. Click Test to verify RIPEstat reachability."
    probe_url = "https://stat.ripe.net/data/network-info/data.json?resource=1.1.1.1"
    expected_keys = ("data", "status")


class RDAPAdapter(_KeylessJsonAdapter):
    provider_id = "rdap"
    display_name = "RDAP (ICANN Registration Data)"
    category = "ip_intelligence"
    description = "Official Registration Data Access Protocol for domain and IP ownership metadata."
    documentation_url = "https://www.icann.org/rdap"
    required_permissions = "None (public keyless protocol)"
    setup_instructions = "Works immediately with zero API key. Click Test to verify RDAP lookup health."
    probe_url = "https://rdap.org/domain/example.com"
    expected_keys = ("ldhName",)
