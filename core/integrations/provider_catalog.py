"""SNMK V6.1 provider capability and module dependency catalog.

Single source of truth for the *semantic* metadata that surrounds the existing
integration adapters in ``core.integrations.registry``.  No secrets or
environment values are stored here -- only variable names, capabilities,
supported SNMK modules and limitations.

Keep this additive: every adapter in ``IntegrationRegistry`` remains
authoritative for transport/probe logic and credential fields.
"""

from __future__ import annotations

from typing import Any

# Canonical module identifiers -> human labels.
MODULE_LABELS: dict[str, str] = {
    "ai_models": "AI Models",
    "copilot": "Copilot",
    "ai_lab": "AI Lab",
    "agents": "Authorized AI Agents",
    "report_explanations": "Report Explanations",
    "malware_analysis": "Malware Analysis",
    "digital_forensics": "Digital Forensics",
    "email_intelligence": "Email Intelligence",
    "threat_intelligence": "Threat Intelligence",
    "map_street": "MAP Street",
    "map_satellite": "MAP Satellite & Hybrid",
    "map_geocoding": "MAP Geocoding",
    "wifi_isp": "Wi-Fi & ISP",
    "network_geolocation": "Network Geolocation",
    "mobile_intelligence": "Mobile Number Intelligence",
    "siem_soc": "SIEM / SOC",
    "code_security": "Code Security",
    "cloud_security": "Cloud Security",
    "vulnerability_management": "Vulnerability Management",
    "notifications": "Notifications",
    "security_headers": "Security Headers",
    "web_security": "Web Security",
    "network_security": "Network Security",
    "system_health": "System Health",
    "dashboard": "Dashboard",
}

AI_MODULES = [
    "ai_models", "copilot", "ai_lab", "agents", "report_explanations",
]
AI_LIMITATIONS = (
    "Explicit configuration required. Cloud prompts leave the machine only when "
    "the provider is selected; no silent fallback or automatic paid routing."
)


def _meta(
    auth_type: str,
    env_vars: list[str],
    capabilities: list[str],
    modules: list[str],
    limitations: str,
    local_alternative: str,
    safe_probe: str,
    *,
    read_only: bool = True,
    roles: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "auth_type": auth_type,
        "env_vars": env_vars,
        "capabilities": capabilities,
        "supported_modules": modules,
        "limitations": limitations,
        "local_alternative": local_alternative,
        "safe_probe": safe_probe,
        "read_only_probe": read_only,
        "allowed_roles": roles or ["admin", "operator"],
    }


# Every adapter registered by IntegrationRegistry._register_defaults must have
# an entry here. tests/test_v61_central_service.py asserts complete coverage.
PROVIDER_METADATA: dict[str, dict[str, Any]] = {
    # ---- AI providers ----------------------------------------------------
    "openai": _meta(
        "api_key", ["OPENAI_API_KEY"], ["chat", "streaming", "model_discovery"],
        AI_MODULES, AI_LIMITATIONS, "Ollama (local) or deterministic heuristic engine",
        "GET /v1/models (read-only, no completion)",
    ),
    "anthropic": _meta(
        "api_key", ["ANTHROPIC_API_KEY"], ["chat", "streaming"],
        AI_MODULES, AI_LIMITATIONS, "Ollama (local) or deterministic heuristic engine",
        "POST /v1/messages with a minimal probe",
    ),
    "gemini": _meta(
        "api_key", ["GEMINI_API_KEY"], ["chat", "streaming", "model_discovery"],
        AI_MODULES, AI_LIMITATIONS, "Ollama (local) or deterministic heuristic engine",
        "GET /v1beta/models (read-only)",
    ),
    "openrouter": _meta(
        "api_key", ["OPENROUTER_API_KEY"], ["chat", "streaming", "model_discovery"],
        AI_MODULES, AI_LIMITATIONS, "Ollama (local) or deterministic heuristic engine",
        "GET /v1/models (read-only)",
    ),
    "groq": _meta(
        "api_key", ["GROQ_API_KEY"],
        ["chat", "streaming", "model_discovery", "read_only_tools", "usage"],
        AI_MODULES + ["malware_analysis", "digital_forensics"],
        AI_LIMITATIONS + " GROQ_ENABLED=true is required for environment-key use.",
        "Ollama (local) remains the private default",
        "GET /openai/v1/models via the official SDK (read-only); inference is opt-in",
    ),
    "ollama": _meta(
        "local_endpoint", ["OLLAMA_BASE_URL", "OLLAMA_HOST"],
        ["chat", "streaming", "model_discovery", "embeddings"],
        AI_MODULES + ["malware_analysis", "digital_forensics"],
        "Local daemon only; model quality depends on installed hardware and models.",
        "Local fallback itself; deterministic heuristic engine if the daemon is down",
        "GET /api/tags (local loopback/RFC1918 only)",
    ),
    # ---- Threat intelligence / reputation --------------------------------
    "virustotal": _meta(
        "api_key", ["VIRUSTOTAL_API_KEY"], ["hash_lookup", "url_lookup", "domain_lookup", "ip_lookup"],
        ["malware_analysis", "threat_intelligence", "evidence_correlation", "report_explanations"],
        "Quota-limited public API; never uploads samples automatically; hash lookups only unless explicitly authorised.",
        "Local YARA/ClamAV/Defender inspection and metadata parsers",
        "GET /api/v3/users/{id} or /api/v3/domains/{domain} (read-only)",
    ),
    "hibp": _meta(
        "api_key_or_public_fixture", ["HIBP_API_KEY"], ["breach_lookup", "email_normalization"],
        ["email_intelligence", "threat_intelligence", "report_explanations"],
        "Requires HIBP_API_KEY for account breach lookups; never requests or stores passwords.",
        "Offline email header/attachment forensics",
        "GET /api/v3/breachedaccount/{account} (read-only; 404 = no breach)",
        roles=["admin", "operator", "auditor"],
    ),
    "github_status": _meta(
        "keyless", [], ["service_health"], ["system_health", "dashboard"],
        "Vendor availability only; not a security finding.", "Local health checks",
        "GET status JSON (keyless read-only)",
    ),
    "cloudflare_status": _meta(
        "keyless", [], ["service_health"], ["system_health", "dashboard"],
        "Vendor-reported availability only; not a security finding.", "Local health checks",
        "GET status JSON (keyless read-only)",
    ),
    "abuseipdb": _meta(
        "api_key", ["ABUSEIPDB_API_KEY"], ["ip_reputation"], ["threat_intelligence", "network_geolocation", "malware_analysis"],
        "Reports are community-sourced; never contacts suspicious infrastructure.",
        "Local PCAP/flow analysis", "GET /api/v2/check (read-only)",
    ),
    "shodan": _meta(
        "api_key", ["SHODAN_API_KEY"], ["host_intel", "existing_report_import"], ["threat_intelligence", "network_security"],
        "Passive existing-data lookups only; no target discovery or scanning.",
        "Local asset inventory", "GET /api-info or /shodan/host/{ip} (read-only)",
    ),
    "censys": _meta(
        "api_key", ["CENSYS_API_ID", "CENSYS_API_SECRET"], ["host_intel", "certificate_intel"], ["threat_intelligence", "network_security"],
        "Passive existing-data lookups only; no active scanning.",
        "Local TLS/certificate inspection", "GET /v2/hosts/{ip} (read-only)",
    ),
    "alienvault_otx": _meta(
        "api_key", ["OTX_API_KEY"], ["indicator_reputation", "pulses"], ["threat_intelligence", "malware_analysis"],
        "Community pulse data; confidence and observation date must accompany indicators.",
        "Local YARA/IOB matching", "GET /api/v1/indicators (read-only)",
    ),
    "urlhaus": _meta(
        "api_key", ["URLHAUS_AUTH_KEY"], ["url_reputation", "payload_metadata"], ["threat_intelligence", "malware_analysis", "web_security"],
        "Requires Auth-Key; never visits submitted URLs or downloads payloads.",
        "Offline URL parsing and header inspection", "POST /v1/urls/ lookup (read-only existing data)",
    ),
    "cisa_kev": _meta(
        "keyless", [], ["known_exploited_vulnerabilities"], ["threat_intelligence", "vulnerability_management"],
        "Public catalog feed; cached; no per-asset matching guarantee.", "Local vulnerability scanner output",
        "GET known_exploited_vulnerabilities.json (keyless read-only)",
    ),
    "first_epss": _meta(
        "keyless", [], ["exploit_prediction"], ["threat_intelligence", "vulnerability_management"],
        "Probabilistic score, not a verdict.", "CVSS/KEV cross-reference",
        "GET /data/v1/epss (keyless read-only)",
    ),
    "google_safe_browsing": _meta(
        "api_key", ["GOOGLE_SAFE_BROWSING_API_KEY"], ["url_reputation"], ["threat_intelligence", "malware_analysis", "web_security"],
        "Do not submit private URLs without explicit authorisation.", "Local URL heuristics and offline analysis",
        "Local configuration validation; live lookup only on explicit request",
    ),
    "hybrid_analysis": _meta(
        "api_key", ["HYBRID_ANALYSIS_API_KEY"], ["existing_report_lookup", "hash_lookup"], ["malware_analysis", "threat_intelligence"],
        "Existing reports only; never uploads files or downloads live malware.",
        "Local ClamAV/Defender/YARA inspection", "GET /api/v2/search/hash (existing report metadata)",
    ),
    "metadefender": _meta(
        "api_key", ["METADEFENDER_API_KEY"], ["hash_lookup", "multi_engine_reputation"], ["malware_analysis", "threat_intelligence"],
        "Hash lookups only; never uploads files automatically.", "Local multi-engine inspection",
        "GET /api/v4/hash/{hash} (read-only)",
    ),
    "ipinfo": _meta(
        "api_key", ["IPINFO_TOKEN", "IPINFO_API_KEY"], ["ip_geolocation", "asn", "isp"], ["wifi_isp", "network_geolocation", "map_network_context"],
        "Approximate network geolocation; never reported as device GPS.", "Local interface inspection plus public registry/RDAP",
        "GET /{ip}/json (read-only)",
        roles=["admin", "operator", "auditor"],
    ),
    # ---- Security tooling / services -------------------------------------
    "ip2location": _meta(
        "api_key", ["IP2LOCATION_API_KEY"], ["ip_geolocation", "asn", "isp"], ["wifi_isp", "network_geolocation"],
        "Approximate network geolocation only; never device GPS.", "Local interface inspection plus RDAP",
        "GET IP2Location API (read-only)",
        roles=["admin", "operator", "auditor"],
    ),
    "ipinfodb": _meta(
        "legacy_api_key", ["IPINFODB_API_KEY"], ["ip_geolocation"], ["wifi_isp", "network_geolocation"],
        "Legacy optional integration; labels are approximate.", "Local interface inspection plus RDAP",
        "GET API (read-only)",
        roles=["admin", "operator", "auditor"],
    ),
    "bettercap": _meta(
        "endpoint_api", ["BETTERCAP_API_URL", "BETTERCAP_API_KEY"], ["network_observation"], ["network_security", "network_geolocation"],
        "Authorised lab networks only; never initiates external discovery.", "Local interface and ARP tables",
        "GET /api/session (local authorised endpoint only)",
    ),
    "slack": _meta(
        "webhook_or_bot_token", ["SLACK_WEBHOOK_URL", "SLACK_BOT_TOKEN"], ["notification_delivery", "template_validation"], ["notifications"],
        "No real messages during automated tests; delivery must be explicitly authorised.", "Local audit log / in-app notifications",
        "Configuration validation only (no message sent)",
    ),
    "local_security_headers": _meta(
        "keyless", [], ["manual_header_analysis", "secret_redaction", "remediation_guidance"],
        ["security_headers", "web_security"],
        "Offline manual HTTP response header analyzer (no live external scans; redacts sensitive cookies/tokens).",
        "Built-in local static header analyzer",
        "Local self-check on sample headers (zero external network calls)",
    ),
    "securityheaders": _meta(
        "discontinued", ["SECURITYHEADERS_API_KEY"], ["header_analysis"], ["security_headers", "web_security"],
        "DISCONTINUED external API (securityheaders.com). Use SNMK Local Security Headers Analyzer instead.",
        "SNMK Local Security Headers Analyzer (Free Keyless)",
        "Discontinued — no external probe performed",
    ),
    "snyk": _meta(
        "api_key", ["SNYK_TOKEN"], ["existing_findings_import", "dependency_inventory"], ["code_security"],
        "Read-only import of existing findings; never disables security gates.", "OSV / local dependency audit",
        "GET /v1/orgs/{orgId}/projects (read-only)",
    ),
    "owasp_zap": _meta(
        "endpoint_api", ["ZAP_API_URL", "ZAP_API_KEY"], ["existing_report_import", "passive_alerts"], ["web_security", "vulnerability_management"],
        "Authorised targets only; never starts active scans automatically.", "Local static web security analysis",
        "GET /JSON/core/view/version (read-only)",
    ),
    # ---- SIEM / EDR / vulnerability management ---------------------------
    "wazuh": _meta(
        "endpoint_basic_auth", ["WAZUH_API_URL", "WAZUH_API_USER", "WAZUH_API_PASSWORD"], ["existing_alert_import", "agent_health"], ["siem_soc"],
        "Read-only existing alert ingestion; no active response actions.", "Local log analysis", "GET /agents (read-only)",
    ),
    "splunk": _meta(
        "bearer_token", ["SPLUNK_BASE_URL", "SPLUNK_TOKEN"], ["existing_alert_import", "saved_search_summary"], ["siem_soc"],
        "Read-only search/health; never modifies searches or indexes.", "Local log ingestion", "GET /services/server/info (read-only)",
    ),
    "elastic_security": _meta(
        "api_key", ["ELASTIC_URL", "ELASTIC_API_KEY"], ["existing_alert_import", "cluster_health"], ["siem_soc"],
        "Read-only cluster/alert queries.", "Local log analysis", "GET /_cluster/health (read-only)",
    ),
    "ms_sentinel": _meta(
        "azure_credential", ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_SUBSCRIPTION_ID", "AZURE_RESOURCE_GROUP", "AZURE_WORKSPACE_NAME"],
        ["existing_incident_import", "workspace_health"], ["siem_soc", "cloud_security"],
        "Read-only existing incident/log queries; no response actions.", "Local log analysis", "Log Analytics workspace query (read-only existing data)",
    ),
    "crowdstrike": _meta(
        "oauth2_client", ["CROWDSTRIKE_CLIENT_ID", "CROWDSTRIKE_CLIENT_SECRET", "CROWDSTRIKE_BASE_URL"],
        ["existing_detection_import", "host_health"], ["siem_soc", "network_security"],
        "Read-only existing detections; no containment or host actions.", "Local malware analysis", "OAuth2 token + GET detections (read-only)",
    ),
    "defectdojo": _meta(
        "api_key", ["DEFECTDOJO_URL", "DEFECTDOJO_API_KEY"], ["existing_finding_import", "engagement_summary"], ["vulnerability_management", "siem_soc"],
        "Read-only existing findings; no write-back in SNMK.", "Local findings database", "GET /api/v2/findings (read-only)",
    ),
    "tenable": _meta(
        "api_key", ["TENABLE_ACCESS_KEY", "TENABLE_SECRET_KEY"], ["existing_vulnerability_import", "asset_inventory"], ["vulnerability_management"],
        "Read-only existing scans/assets; never launches scans.", "Local authenticated scanning (authorised targets only)", "GET /workbenches/assets (read-only)",
    ),
    # ---- Cloud -----------------------------------------------------------
    "aws": _meta(
        "access_key_pair", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"], ["existing_findings_import", "security_hub_summary"], ["cloud_security", "siem_soc"],
        "Read-only; SNMK never mutates cloud resources.", "Local configuration review", "STS GetCallerIdentity (read-only)",
    ),
    "azure": _meta(
        "service_principal", ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_SUBSCRIPTION_ID"], ["existing_findings_import", "defender_summary"], ["cloud_security"],
        "Read-only; SNMK never mutates cloud resources.", "Local configuration review", "ARM subscriptions lookup (read-only)",
    ),
    "gcp": _meta(
        "service_account_json", ["GOOGLE_APPLICATION_CREDENTIALS", "GCP_PROJECT_ID"], ["existing_findings_import", "scc_summary"], ["cloud_security"],
        "Read-only; SNMK never mutates cloud resources.", "Local configuration review", "IAM projects lookup (read-only)",
    ),
}

# Module -> provider dependencies. Fields are intentionally explicit so the UI
# and health center can explain missing requirements and local fallbacks.
MODULE_DEPENDENCIES: dict[str, dict[str, Any]] = {
    "ai_models": {
        "label": MODULE_LABELS["ai_models"],
        "required_providers": [],
        "optional_providers": ["ollama", "groq", "openai", "anthropic", "gemini", "openrouter"],
        "local_fallback": "Deterministic heuristic engine; Ollama local models when installed",
        "capabilities": ["model listing", "chat completion", "streaming", "test inference"],
        "missing_requirements": "Cloud providers require API keys; Ollama requires a local daemon",
    },
    "copilot": {
        "label": MODULE_LABELS["copilot"],
        "required_providers": [],
        "optional_providers": ["ollama", "groq", "openai", "anthropic", "gemini", "openrouter"],
        "local_fallback": "Deterministic heuristic engine",
        "capabilities": ["chat", "defensive explanations", "report grounding"],
        "missing_requirements": "Selected AI provider must be configured and verified",
    },
    "ai_lab": {
        "label": MODULE_LABELS["ai_lab"],
        "required_providers": [],
        "optional_providers": ["ollama", "groq", "openai", "anthropic", "gemini", "openrouter"],
        "local_fallback": "Deterministic heuristic engine",
        "capabilities": ["prompt evaluation", "model comparison"],
        "missing_requirements": "Cloud AI requires an explicit configured provider",
    },
    "agents": {
        "label": MODULE_LABELS["agents"],
        "required_providers": [],
        "optional_providers": ["ollama", "groq", "openai", "anthropic", "gemini", "openrouter"],
        "local_fallback": "Deterministic agent rules",
        "capabilities": ["authorized agent reasoning", "read-only tools"],
        "missing_requirements": "LLM-assisted agents require a configured provider; tool calls require GROQ_TOOL_CALLING_ENABLED",
    },
    "report_explanations": {
        "label": MODULE_LABELS["report_explanations"],
        "required_providers": [],
        "optional_providers": ["ollama", "groq", "openai", "anthropic", "gemini", "openrouter", "virustotal", "hibp"],
        "local_fallback": "Template-based report narrative",
        "capabilities": ["defensive recommendations", "grounded explanations"],
        "missing_requirements": "No confidential evidence is sent to external AI automatically",
    },
    "malware_analysis": {
        "label": MODULE_LABELS["malware_analysis"],
        "required_providers": [],
        "optional_providers": ["virustotal", "hybrid_analysis", "metadefender", "alienvault_otx", "abuseipdb", "urlhaus", "google_safe_browsing"],
        "local_fallback": "ClamAV, Microsoft Defender, YARA, python-magic, ExifTool, pefile, LIEF, oletools, pypdf, FFprobe",
        "capabilities": ["hash reputation", "URL/domain/IP reputation", "file metadata inspection"],
        "missing_requirements": "Reputation providers need API keys; local engines work offline",
    },
    "digital_forensics": {
        "label": MODULE_LABELS["digital_forensics"],
        "required_providers": [],
        "optional_providers": ["ollama", "groq"],
        "local_fallback": "ExifTool, FFmpeg/FFprobe, MediaInfo, Pillow, oletools, pypdf, TShark offline PCAP",
        "capabilities": ["metadata extraction", "evidence hashing", "report generation"],
        "missing_requirements": "All primary forensic tooling is local; evidence is never auto-uploaded",
    },
    "email_intelligence": {
        "label": MODULE_LABELS["email_intelligence"],
        "required_providers": [],
        "optional_providers": ["hibp"],
        "local_fallback": "Offline email header/attachment parsing",
        "capabilities": ["breach metadata", "authorized email investigation"],
        "missing_requirements": "HIBP_API_KEY required for live account breach lookups",
    },
    "threat_intelligence": {
        "label": MODULE_LABELS["threat_intelligence"],
        "required_providers": [],
        "optional_providers": ["cisa_kev", "first_epss", "virustotal", "abuseipdb", "shodan", "censys", "alienvault_otx", "urlhaus", "hybrid_analysis", "metadefender", "hibp"],
        "local_fallback": "Local findings, CISA KEV/EPSS public feeds",
        "capabilities": ["indicator reputation", "existing report import", "KEV/EPSS context"],
        "missing_requirements": "Most feeds need API keys; CISA KEV and EPSS are keyless",
    },
    "map_street": {
        "label": MODULE_LABELS["map_street"],
        "required_providers": [],
        "optional_providers": [],
        "local_fallback": "OpenStreetMap raster tiles (public, keyless) and offline fallback",
        "capabilities": ["street map tiles", "attribution"],
        "missing_requirements": "Licensed style providers (MapTiler/Mapbox) are configured via MAP_* settings, not vault cards",
    },
    "map_satellite": {
        "label": MODULE_LABELS["map_satellite"],
        "required_providers": [],
        "optional_providers": [],
        "local_fallback": "NASA GIBS public imagery when enabled; street map fallback",
        "capabilities": ["satellite tiles", "hybrid labels"],
        "missing_requirements": "MAPTILER_API_KEY or SNMK_SATELLITE_TILES_URL for licensed satellite tiles",
    },
    "map_geocoding": {
        "label": MODULE_LABELS["map_geocoding"],
        "required_providers": [],
        "optional_providers": [],
        "local_fallback": "Manual coordinates and offline geocoding",
        "capabilities": ["forward/reverse geocoding where configured"],
        "missing_requirements": "Geocoding provider token required; no provider is configured by default",
    },
    "wifi_isp": {
        "label": MODULE_LABELS["wifi_isp"],
        "required_providers": [],
        "optional_providers": ["ipinfo", "ip2location", "ipinfodb"],
        "local_fallback": "Local interface inspection plus RDAP/registry lookups",
        "capabilities": ["ASN", "registered network owner", "approximate region", "ISP labels"],
        "missing_requirements": "Optional API tokens improve coverage; every label shows source and time",
    },
    "network_geolocation": {
        "label": MODULE_LABELS["network_geolocation"],
        "required_providers": [],
        "optional_providers": ["ipinfo", "ip2location", "ipinfodb", "abuseipdb"],
        "local_fallback": "RDAP plus local observation timestamps",
        "capabilities": ["approximate egress region", "network owner", "conflict reporting"],
        "missing_requirements": "Never substitutes browser/device location for ISP estimates",
    },
    "mobile_intelligence": {
        "label": MODULE_LABELS["mobile_intelligence"],
        "required_providers": [],
        "optional_providers": [],
        "local_fallback": "libphonenumber formatting, QR generation, consent-link workflow",
        "capabilities": ["number formatting", "authorized number validation", "voluntary location sharing"],
        "missing_requirements": "Twilio/Vonage/AbstractAPI/Numverify/MSG91 adapters are not registered in this build; local validation remains available",
    },
    "siem_soc": {
        "label": MODULE_LABELS["siem_soc"],
        "required_providers": [],
        "optional_providers": ["wazuh", "splunk", "elastic_security", "ms_sentinel", "crowdstrike", "defectdojo"],
        "local_fallback": "Local findings, audit log and health center",
        "capabilities": ["existing alert import", "provider health"],
        "missing_requirements": "Read-only credentials required per enterprise platform",
    },
    "code_security": {
        "label": MODULE_LABELS["code_security"],
        "required_providers": [],
        "optional_providers": ["github_status", "snyk"],
        "local_fallback": "Local dependency audit and OSV-style checks",
        "capabilities": ["existing findings import", "dependency inventory", "CI health"],
        "missing_requirements": "SNYK_TOKEN for Snyk import; GitHub status is keyless",
    },
    "cloud_security": {
        "label": MODULE_LABELS["cloud_security"],
        "required_providers": [],
        "optional_providers": ["aws", "azure", "gcp"],
        "local_fallback": "Manual cloud configuration review",
        "capabilities": ["existing findings import", "provider identity validation"],
        "missing_requirements": "Read-only cloud credentials required",
    },
    "vulnerability_management": {
        "label": MODULE_LABELS["vulnerability_management"],
        "required_providers": [],
        "optional_providers": ["tenable", "defectdojo", "cisa_kev", "first_epss", "owasp_zap"],
        "local_fallback": "Local scanner results and KEV/EPSS context",
        "capabilities": ["existing findings import", "severity context", "remediation tracking"],
        "missing_requirements": "Platform tokens required; KEV/EPSS keyless",
    },
    "notifications": {
        "label": MODULE_LABELS["notifications"],
        "required_providers": [],
        "optional_providers": ["slack"],
        "local_fallback": "In-app audit history",
        "capabilities": ["template validation", "delivery status"],
        "missing_requirements": "Slack webhook or bot token required; no real messages in tests",
    },
    "security_headers": {
        "label": MODULE_LABELS["security_headers"],
        "required_providers": [],
        "optional_providers": ["local_security_headers"],
        "local_fallback": "Local HTTP header parser on authorised targets only",
        "capabilities": ["header analysis"],
        "missing_requirements": "None",
    },
    "web_security": {
        "label": MODULE_LABELS["web_security"],
        "required_providers": [],
        "optional_providers": ["owasp_zap", "local_security_headers", "urlhaus", "google_safe_browsing"],
        "local_fallback": "Local static analysis",
        "capabilities": ["passive alerts", "URL reputation"],
        "missing_requirements": "Authorised targets and provider credentials required for live probes",
    },
    "network_security": {
        "label": MODULE_LABELS["network_security"],
        "required_providers": [],
        "optional_providers": ["shodan", "censys", "bettercap", "crowdstrike"],
        "local_fallback": "Local PCAP and interface inspection",
        "capabilities": ["existing intel lookup", "network observation"],
        "missing_requirements": "Passive credentials only; no external target discovery",
    },
    "system_health": {
        "label": MODULE_LABELS["system_health"],
        "required_providers": [],
        "optional_providers": ["github_status", "cloudflare_status"],
        "local_fallback": "Local health center, tool inventory and DB checks",
        "capabilities": ["provider health", "vendor status", "tool health"],
        "missing_requirements": "None",
    },
    "dashboard": {
        "label": MODULE_LABELS["dashboard"],
        "required_providers": [],
        "optional_providers": ["github_status", "cloudflare_status", "ollama"],
        "local_fallback": "Local KPI cards and heuristic engine",
        "capabilities": ["provider counts", "health summary"],
        "missing_requirements": "None",
    },
}

# Legacy/display aliases that may appear in older databases or imports.
PROVIDER_ALIASES: dict[str, str] = {
    "google_gemini": "gemini",
    "google-gemini": "gemini",
    "gemini_ai": "gemini",
    "anthropic_claude": "anthropic",
    "claude": "anthropic",
    "open_router": "openrouter",
    "open-router": "openrouter",
    "groqcloud": "groq",
    "groq_cloud": "groq",
    "local_ollama": "ollama",
    "virus_total": "virustotal",
    "haveibeenpwned": "hibp",
    "have_i_been_pwned": "hibp",
    "ip_info": "ipinfo",
    "ip2location.io": "ip2location",
    "ipinfodb_legacy": "ipinfodb",
    "zap": "owasp_zap",
    "owasp-zap": "owasp_zap",
    "microsoft_sentinel": "ms_sentinel",
    "sentinel": "ms_sentinel",
    "elastic": "elastic_security",
    "wazuh_siem": "wazuh",
    "splunk_enterprise": "splunk",
    "github_service_health": "github_status",
    "cloudflare_service_health": "cloudflare_status",
    "cisa_known_exploited_vulnerabilities": "cisa_kev",
    "first_epss_score": "first_epss",
    "google_safebrowsing": "google_safe_browsing",
    "hybridanalysis": "hybrid_analysis",
    "meta_defender": "metadefender",
    "security_headers": "securityheaders",
}

_MODULE_FALLBACK_BY_CATEGORY: dict[str, str] = {
    "ai_provider": "ai_models",
    "threat_intel": "threat_intelligence",
    "siem_edr": "siem_soc",
    "vulnerability_management": "vulnerability_management",
    "cloud": "cloud_security",
    "maps_imagery": "map_satellite",
    "geocoding": "map_geocoding",
    "ip_intelligence": "wifi_isp",
    "digital_forensics": "digital_forensics",
    "security_tooling": "system_health",
    "web_security": "web_security",
    "network_security": "network_security",
    "code_security": "code_security",
    "notification": "notifications",
    "enterprise": "siem_soc",
}


def canonical_provider_id(provider_id: str | None) -> str:
    """Map a legacy/display provider id to a canonical lower-case id."""
    pid = str(provider_id or "").strip().lower()
    if not pid:
        return ""
    return PROVIDER_ALIASES.get(pid, pid)


def get_provider_capability_metadata(provider_id: str, category: str | None = None) -> dict[str, Any]:
    """Return catalog metadata for a provider, cached-safe (no mutations)."""
    pid = canonical_provider_id(provider_id)
    meta = PROVIDER_METADATA.get(pid)
    if meta is not None:
        return {
            **meta,
            "supported_modules": list(dict.fromkeys(meta["supported_modules"])),
            "used_by": [MODULE_LABELS.get(m, m) for m in dict.fromkeys(meta["supported_modules"])],
        }
    # Fallback for an adapter added after this catalog was written: still expose
    # a truthful, explicit "not yet mapped" status instead of crashing.
    fallback_module = _MODULE_FALLBACK_BY_CATEGORY.get(str(category or ""), "dashboard")
    return {
        "auth_type": "unknown",
        "env_vars": [],
        "capabilities": [],
        "supported_modules": [fallback_module],
        "used_by": [MODULE_LABELS.get(fallback_module, fallback_module)],
        "limitations": "Capability mapping not yet registered for this provider.",
        "local_alternative": "None documented",
        "safe_probe": "Adapter connection test",
        "read_only_probe": True,
        "allowed_roles": ["admin", "operator"],
        "catalog_mapped": False,
    }


def get_module_dependencies(provider_ids: list[str] | None = None) -> list[dict[str, Any]]:
    """Return the provider-to-module dependency map, with availability flags."""
    known = {str(p).lower() for p in (provider_ids or [])}
    out: list[dict[str, Any]] = []
    for module_id, dep in MODULE_DEPENDENCIES.items():
        optional = [p for p in dep["optional_providers"] if not known or p in known]
        available = [p for p in optional if not known or p in known]
        out.append({
            "module_id": module_id,
            "label": dep["label"],
            "required_providers": list(dep["required_providers"]),
            "optional_providers": list(dep["optional_providers"]),
            "registered_providers": optional,
            "local_fallback": dep["local_fallback"],
            "capabilities": list(dep["capabilities"]),
            "missing_requirements": dep["missing_requirements"],
            "available_count": len(available),
        })
    return out


def get_provider_used_by(provider_id: str, category: str | None = None) -> list[str]:
    return get_provider_capability_metadata(provider_id, category)["used_by"]
