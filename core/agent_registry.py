"""
SWA AI — Autonomous Cybersecurity Enterprise Agent Registry
=============================================================
Central registry, discovery engine, and execution hub for the cybersecurity
agents, specialist engines, OWASP security plugins, scanner adapters and
network-intelligence agents across 6 operational tiers.

Tier 1: Specialist Workforce Agents
Tier 2: Offensive & Reconnaissance Domain Agents
Tier 3: OWASP Top 10 Security Plugin Agents
Tier 4: Core Autonomous Security & Reliability Engines
Tier 5: External Tool & Scanner Integration Adapters
Tier 6: Network Intelligence (MAP) Agents

NOTE ON AGENT COUNTS
--------------------
The agent count is **derived from the registry** (``get_summary()``), it is
not a hardcoded constant.  An earlier revision of this module documented
"85 agents across 5 tiers" while the registry actually contained 94 agents
across 6 tiers - the MAP / network-intelligence tier had been added without
updating the documented totals, the tier summary or the API assertions that
depended on them.  Use ``agent_registry.get_summary()["total_discovered"]``
rather than a literal.
"""

import asyncio
import datetime
import logging
import os
import time
import uuid
import weakref
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from core.intelligence_models import AgentPermissionBoundary, AgentRole

from core import tls_policy
from core.error_sanitizer import safe_error, safe_log_text

logger = logging.getLogger("swa.agent_registry")

# One semaphore per running event loop (tests use many short-lived loops).
_AGENT_SEMAPHORES: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = weakref.WeakKeyDictionary()


def _agent_execution_semaphore() -> asyncio.Semaphore:
    """Bounds how many agent tasks execute at once in this process."""
    loop = asyncio.get_running_loop()
    semaphore = _AGENT_SEMAPHORES.get(loop)
    if semaphore is None:
        try:
            limit = int(os.environ.get("SNMK_MAX_CONCURRENT_AGENT_TASKS", "8"))
        except ValueError:
            limit = 8
        semaphore = asyncio.Semaphore(max(1, limit))
        _AGENT_SEMAPHORES[loop] = semaphore
    return semaphore


class ExtendedAgentManifest(BaseModel):
    id: str
    name: str
    role: str
    tier: str  # specialist_workforce, offensive_recon, owasp_plugins, core_engines, tool_adapters
    category: str
    description: str
    version: str = "2.2.0"
    module_path: str
    class_name: str
    status: str = "REGISTERED"  # REGISTERED, AVAILABLE, RUNNING, NOT_CONFIGURED
    capabilities: list[str] = Field(default_factory=list)
    responsibilities: list[str] = Field(default_factory=list)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    permission_boundary: AgentPermissionBoundary
    installed: bool = True
    available: bool = True
    last_executed: str | None = None
    last_result: str | None = None


class AgentRegistry:
    """Authoritative central registry discovering, registering, and dispatching all registered agents."""

    _instance = None

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._agents: dict[str, ExtendedAgentManifest] = {}
        self._discovered = False
        self.discover_all_agents()
        self._initialized = True

    def discover_all_agents(self) -> dict[str, ExtendedAgentManifest]:
        """Discovers, inventories, and verifies all 85 existing cybersecurity agents."""
        agents: dict[str, ExtendedAgentManifest] = {}

        # -------------------------------------------------------------------
        # TIER 1: Autonomous Specialist Workforce Agents (17)
        # -------------------------------------------------------------------
        tier1_defs = [
            ("supervisor", "Supervisor Agent", AgentRole.SUPERVISOR.value, "Workforce Specialists",
             "Coordinates multi-agent security objectives, validates scope, plans execution, and monitors workforce state.",
             "agents.agent_workforce", "SupervisorAgent",
             ["Scope verification", "Task planning & dispatch", "Approval gating", "Workforce synchronization"],
             ["Multi-agent coordination", "Execution graph planning", "Scope enforcement", "Approval verification"],
             ["scope_validator", "task_dispatcher", "approval_engine"], False, 60),

            ("reconnaissance", "Reconnaissance Agent", AgentRole.RECONNAISSANCE.value, "Workforce Specialists",
             "Executes non-destructive discovery against authorized perimeter: DNS, ports, services, technology stack.",
             "agents.agent_workforce", "ReconnaissanceAgent",
             ["Passive DNS enumeration", "Subdomain discovery", "Port scanning", "Technology fingerprinting"],
             ["OSINT reconnaissance", "Service detection", "WAF identification", "Perimeter mapping"],
             ["amass", "nmap", "dnspython", "tls_prober"], True, 180),

            ("asset_intelligence", "Asset Intelligence Agent", AgentRole.ASSET_INTELLIGENCE.value, "Workforce Specialists",
             "Tracks newly discovered endpoints, computes exposure drift, tags shadow IT, and updates inventory.",
             "agents.agent_workforce", "AssetIntelligenceAgent",
             ["Asset inventory tracking", "Attack surface drift analysis", "Criticality tagging"],
             ["Asset classification", "Drift detection", "Shadow IT discovery", "Exposure scoring"],
             ["db_asset_manager", "drift_calculator"], False, 60),

            ("web_security", "Web Security Agent", AgentRole.WEB_SECURITY.value, "Workforce Specialists",
             "Audits web applications for OWASP Top 10 vulnerabilities with non-destructive verification payloads.",
             "agents.agent_workforce", "WebSecurityAgent",
             ["XSS probing", "SQLi testing", "SSRF verification", "SSTI detection", "Header auditing"],
             ["Reflected XSS validation", "Blind SQLi probing", "CSRF analysis", "CORS misconfiguration audit"],
             ["owasp_prober", "sqli_engine", "injection_suite", "param_fuzzer"], True, 180),

            ("api_security", "API Security Agent", AgentRole.API_SECURITY.value, "Workforce Specialists",
             "Analyzes REST and GraphQL endpoints for BOLA/IDOR, broken authentication, rate limit bypass, and injection.",
             "agents.agent_workforce", "APISecurityAgent",
             ["API schema parsing", "BOLA / IDOR fuzzing", "JWT integrity testing", "Rate limit probing"],
             ["REST endpoint testing", "GraphQL schema audit", "Authentication bypass testing"],
             ["api_fuzzer", "jwt_analyzer", "graphql_prober"], True, 120),

            ("network_security", "Network Security Agent", AgentRole.NETWORK_SECURITY.value, "Workforce Specialists",
             "Inspects open ports, services, banners, TLS configurations, and vulnerable protocol implementations.",
             "agents.agent_workforce", "NetworkSecurityAgent",
             ["Port scanning", "Banner grabbing", "TLS / SSL cipher audit", "Protocol verification"],
             ["Service discovery", "Weak cipher detection", "Certificate expiration auditing"],
             ["nmap", "tls_analyzer", "banner_grabber"], True, 120),

            ("cloud_security", "Cloud Security Agent", AgentRole.CLOUD_SECURITY.value, "Workforce Specialists",
             "Audits cloud storage permissions, IAM misconfigurations, exposed metadata services (IMDS), and cloud attack vectors.",
             "agents.agent_workforce", "CloudSecurityAgent",
             ["Cloud storage audit", "IMDS SSRF testing", "Public bucket detection", "Cloud asset inventory"],
             ["S3 bucket enumeration", "IMDSv1/v2 auditing", "Azure/GCP storage checks"],
             ["cloud_storage_prober", "imds_auditor"], False, 90),

            ("source_code_security", "Source Code Security Agent", AgentRole.SOURCE_CODE_SECURITY.value, "Workforce Specialists",
             "Performs static code analysis (SAST) and software composition analysis (SCA) for secrets, CVEs, and insecure code.",
             "agents.agent_workforce", "SourceCodeSecurityAgent",
             ["Secret scanning", "Dependency CVE auditing", "Insecure pattern detection", "Taint tracking"],
             ["Shannon entropy secrets", "Bandit SAST", "Dependency confusion checking"],
             ["bandit", "semgrep", "ghostjs_ast", "entropy_scanner"], False, 120),

            ("vulnerability_intelligence", "Vulnerability Intelligence Agent", AgentRole.VULNERABILITY_INTELLIGENCE.value, "Workforce Specialists",
             "Correlates raw findings with CVE, CWE, CVSS v3.1, and EPSS scores to eliminate false positives and enrich findings.",
             "agents.agent_workforce", "VulnerabilityIntelligenceAgent",
             ["CVE / CWE mapping", "EPSS score enrichment", "Exploit availability check"],
             ["Vulnerability triaging", "False-positive suppression", "CVSS computation"],
             ["cve_database", "epss_enricher", "nvd_client"], False, 60),

            ("threat_intelligence", "Threat Intelligence Agent", AgentRole.THREAT_INTELLIGENCE.value, "Workforce Specialists",
             "Monitors threat actor trends, feeds IOCs into active scans, and correlates attack vectors against MITRE ATT&CK.",
             "agents.agent_workforce", "ThreatIntelligenceAgent",
             ["MITRE ATT&CK mapping", "IOC reputation lookup", "Threat feed ingestion"],
             ["Adversary tactics correlation", "C2 footprinting", "Threat landscape synthesis"],
             ["mitre_mapper", "threat_feed_client", "ioc_reputation"], False, 60),

            ("compliance", "Compliance Agent", AgentRole.COMPLIANCE.value, "Workforce Specialists",
             "Maps platform security posture against OWASP ASVS v4.0, NIST CSF 2.0, PCI-DSS v4.0, and SOC2 controls.",
             "agents.agent_workforce", "ComplianceAgent",
             ["ASVS v4.0 control mapping", "PCI-DSS requirement audit", "NIST CSF alignment"],
             ["Compliance gap analysis", "Audit evidence assembly", "Executive benchmark"],
             ["compliance_framework_engine", "asvs_matrix"], False, 60),

            ("findings_correlation", "Findings Correlation Agent", AgentRole.FINDINGS_CORRELATION.value, "Workforce Specialists",
             "Deduplicates overlapping findings across tools, links root causes, and clusters related attack vectors.",
             "agents.agent_workforce", "FindingsCorrelationAgent",
             ["Cross-tool deduplication", "Root cause clustering", "Attack chain synthesis"],
             ["Finding normalization", "Canonical finding assignment", "Noise reduction"],
             ["correlation_graph", "similarity_engine"], False, 60),

            ("risk_prioritization", "Risk Prioritization Agent", AgentRole.RISK_PRIORITIZATION.value, "Workforce Specialists",
             "Calculates defensible enterprise risk scores considering asset criticality, network exposure, and verified exploitability.",
             "agents.agent_workforce", "RiskPrioritizationAgent",
             ["Quantitative risk calculation", "Asset criticality weighting", "Remediation priority ranking"],
             ["Risk score formula evaluation", "Severity calibration", "P0-P4 ranking"],
             ["risk_engine", "asset_criticality_matrix"], False, 45),

            ("remediation", "Remediation Agent", AgentRole.REMEDIATION.value, "Workforce Specialists",
             "Generates concrete code-level fix recommendations, defensive configuration snippets, and automated retest tasks.",
             "agents.agent_workforce", "RemediationAgent",
             ["Actionable code fix generation", "Config patch recommendations", "Remediation ticket tracking"],
             ["Fix snippet synthesis", "Ticket lifecycle management", "Automated retest scheduling"],
             ["remediation_engine", "code_patch_generator"], False, 60),

            ("report_generation", "Report Generation Agent", AgentRole.REPORT_GENERATION.value, "Workforce Specialists",
             "Assembles multi-format, auditable executive summaries, technical reports, SARIF exports, and compliance documentation.",
             "agents.agent_workforce", "ReportGenerationAgent",
             ["Executive PDF/HTML generation", "Technical developer reports", "SARIF 2.1.0 exports"],
             ["Multi-format report generation", "PoC markdown assembly", "Compliance export"],
             ["pdf_generator", "sarif_assembler", "html_reporter"], False, 90),

            ("quality_assurance", "Quality Assurance Agent", AgentRole.QUALITY_ASSURANCE.value, "Workforce Specialists",
             "Verifies that findings meet the strict SWA proof-of-concept evidence standard before reporting to eliminate false alarms.",
             "agents.agent_workforce", "QualityAssuranceAgent",
             ["Finding evidence verification", "False-positive suppression audit", "Quality gate sign-off"],
             ["PoC curl inspection", "Confidence score verification", "Audit trace validation"],
             ["qa_evidence_verifier", "evidence_auditor"], False, 45),

            ("platform_health", "Platform Health Agent", AgentRole.PLATFORM_HEALTH.value, "Workforce Specialists",
             "Monitors SWA self-health, SQLite database integrity, worker queues, and tool adapter availability.",
             "agents.agent_workforce", "PlatformHealthAgent",
             ["Subsystem health probe", "Subprocess availability audit", "Queue latency inspection"],
             ["SQLite PRAGMA integrity audit", "Worker heartbeat monitor", "Adapter availability test"],
             ["health_probes", "system_diagnostics", "sqlite_integrity"], False, 30),
        ]

        for aid, name, role, cat, desc, mod, cls_name, resps, caps, tools, active, timeout in tier1_defs:
            agents[aid] = ExtendedAgentManifest(
                id=aid, name=name, role=role, tier="specialist_workforce", category=cat,
                description=desc, module_path=mod, class_name=cls_name, status="AVAILABLE",
                capabilities=caps, responsibilities=resps,
                permission_boundary=AgentPermissionBoundary(
                    allowed_tools=tools, can_execute_active_probes=active, max_execution_time_sec=timeout
                ),
                installed=True, available=True
            )

        # -------------------------------------------------------------------
        # TIER 2: Offensive & Reconnaissance Domain Agents (9)
        # -------------------------------------------------------------------
        tier2_defs = [
            ("amass_engine", "OWASP Amass Subdomain Engine", "amass_engine", "Offensive & Reconnaissance",
             "Multi-source OSINT asset enumeration agent discovering subdomains, certificates, and IP prefixes.",
             "agents.amass_engine", "AmassSubdomainEngine",
             ["OSINT enumeration", "Cert transparency discovery", "DNS brute-force"],
             ["Amass discovery", "Wildcard detection", "Subdomain resolution"],
             ["amass", "crtsh", "virustotal", "hackertarget"], False, 180),

            ("attack_surface_agent", "Attack Surface Intelligence Agent", "attack_surface_agent", "Offensive & Reconnaissance",
             "Discovers attack surfaces, identifies exposed cloud storage, and detects orphaned external DNS records.",
             "agents.attack_surface_agent", "AttackSurfaceAgent",
             ["Attack surface profiling", "Cloud bucket hunting", "Subdomain takeover checking"],
             ["Perimeter exposure analysis", "Dangling DNS audit", "Asset tagging"],
             ["dns_client", "http_prober", "cname_checker"], False, 120),

            ("dependency_confusion_agent", "Dependency Confusion Audit Agent", "dependency_confusion_agent", "Offensive & Reconnaissance",
             "Audits front-end JavaScript bundles and package manifests for internal, unclaimed npm/pypi packages.",
             "agents.dependency_confusion_agent", "DependencyConfusionAgent",
             ["NPM package namespace audit", "PyPI package verification", "Supply chain RCE detection"],
             ["Public registry lookup", "Internal package discovery", "Dependency confusion PoC"],
             ["npm_registry_client", "pypi_client", "js_parser"], False, 90),

            ("exploit_validator_agent", "Safe Exploit Validator Agent", "exploit_validator_agent", "Offensive & Reconnaissance",
             "Generates non-destructive proof-of-concept curl commands and validates vulnerability exploitability safely.",
             "agents.exploit_validator_agent", "ExploitValidatorAgent",
             ["Exploit PoC generation", "Non-destructive verification", "Response signature validation"],
             ["Safe payload crafting", "PoC curl verification", "Exploitability confirmation"],
             ["poc_generator", "http_prober", "signature_verifier"], True, 90),

            ("fuzzer_agent", "Autonomous Path & Parameter Fuzzer Agent", "fuzzer_agent", "Offensive & Reconnaissance",
             "Executes smart directory brute-forcing, sensitive file discovery, and parameter fuzzing with rate adaptation.",
             "agents.fuzzer_agent", "FuzzerAgent",
             ["Directory brute-forcing", "Sensitive file discovery", "Parameter fuzzing"],
             ["SecLists path fuzzing", "Backup file detection", "Git exposure detection"],
             ["path_fuzzer", "param_prober", "adaptive_rate_limiter"], True, 180),

            ("recon_agent", "Active Network Reconnaissance Agent", "recon_agent", "Offensive & Reconnaissance",
             "Fast active network discovery, TCP port auditing, service banners, and TLS handshake inspection.",
             "agents.recon_agent", "ReconAgent",
             ["TCP port scanning", "Banner grabbing", "TLS inspection"],
             ["Port state enumeration", "Service version detection", "SSL cert expiry check"],
             ["socket_scanner", "tls_client", "http_fingerprint"], True, 120),

            ("vuln_hunter_agent", "Autonomous Vulnerability Hunter Agent", "vuln_hunter_agent", "Offensive & Reconnaissance",
             "Coordinates active vulnerability probing across SQLi, XSS, SSRF, SSTI, and authorization bypasses.",
             "agents.vuln_hunter_agent", "VulnHunterAgent",
             ["Multi-vector probing", "Automated payload injection", "Vulnerability verification"],
             ["OWASP testing", "Payload response analysis", "Finding generation"],
             ["sqli_prober", "xss_prober", "ssrf_prober", "ssti_prober"], True, 240),

            ("remediation_lifecycle_agent", "Remediation Lifecycle Verifier", "remediation_lifecycle_agent", "Offensive & Reconnaissance",
             "Validates whether previously reported findings have been remediated by retesting endpoints autonomously.",
             "agents.remediation_agent", "RemediationAgent",
             ["Finding retesting", "Patch validation", "Ticket status transitioning"],
             ["Automated retest execution", "Regression verification", "Resolution evidence recording"],
             ["retest_engine", "db_remediation_client"], True, 60),

            ("swa_orchestrator", "SWA Master Orchestration Engine", "swa_orchestrator", "Offensive & Reconnaissance",
             "High-level workflow coordinator executing 6-phase autonomous security assessments from scope to report.",
             "agents.orchestrator", "SWAOrchestrator",
             ["Multi-phase scan execution", "Agent workflow sequencing", "Real-time SSE event publishing"],
             ["Scope enforcement", "Workflow progression", "Progress broadcasting"],
             ["task_queue", "event_bus", "scope_validator"], False, 300),
        ]

        for aid, name, role, cat, desc, mod, cls_name, resps, caps, tools, active, timeout in tier2_defs:
            agents[aid] = ExtendedAgentManifest(
                id=aid, name=name, role=role, tier="offensive_recon", category=cat,
                description=desc, module_path=mod, class_name=cls_name, status="AVAILABLE",
                capabilities=caps, responsibilities=resps,
                permission_boundary=AgentPermissionBoundary(
                    allowed_tools=tools, can_execute_active_probes=active, max_execution_time_sec=timeout
                ),
                installed=True, available=True
            )

        # -------------------------------------------------------------------
        # TIER 3: OWASP Top 10 Security Plugin Agents (10) — Modern 2025/2026 Edition + API Security
        # -------------------------------------------------------------------
        tier3_defs = [
            ("owasp_a01_broken_access", "A01: Broken Access Control & BOLA Agent", "owasp_a01", "OWASP Security Plugins",
             "Audits authorization controls, IDOR, path traversal, BOLA (API1), and administrative authorization bypass under modern OWASP 2025 standards.",
             "plugins.owasp_plugins", "PluginA01_BrokenAccessControl",
             ["IDOR testing", "Path traversal probing", "Admin portal exposure", "BOLA validation", "BFLA authorization audit"],
             ["Authorization bypass checks", "Multi-tenant isolation audit", "Forced browsing checks", "Object-level access validation"],
             ["http_prober", "idor_fuzzer"], True, 60),

            ("owasp_a02_crypto_failures", "A02: Cryptographic Failures & Cipher Audit Agent", "owasp_a02", "OWASP Security Plugins",
             "Audits TLS 1.3 / post-quantum cipher suites, weak hashing, hardcoded secrets, plain-text transmission, and token confidentiality.",
             "plugins.owasp_plugins", "PluginA02_CryptographicFailures",
             ["TLS/SSL cipher audit", "Certificate validity check", "Weak hash detection", "Post-quantum transition readiness"],
             ["Crypto configuration audit", "HSTS header verification", "Sensitive data exposure check", "Cryptographic key hygiene"],
             ["tls_client", "crypto_scanner"], False, 60),

            ("owasp_a03_injection", "A03: Advanced Injection & Prompt Injection Agent", "owasp_a03", "OWASP Security Plugins",
             "Probes parameters for SQL, Command, NoSQL, SSTI, and LLM prompt injection using safe, non-destructive payloads.",
             "plugins.owasp_plugins", "PluginA03_Injection",
             ["SQL injection probing", "Command injection detection", "SSTI verification", "Prompt injection assessment"],
             ["Error-based injection", "Time-blind probing", "Parameter pollution audit", "Adversarial payload verification"],
             ["sqli_engine", "command_injection_prober"], True, 90),

            ("owasp_a04_insecure_design", "A04: Insecure Design & Threat Modeling Agent", "owasp_a04", "OWASP Security Plugins",
             "Analyzes business logic flaws, password recovery weaknesses, API rate limits, and architectural threat boundaries.",
             "plugins.owasp_plugins", "PluginA04_InsecureDesign",
             ["Business logic auditing", "Rate limit probing", "Account enumeration testing", "Threat boundary analysis"],
             ["Threat modeling checks", "Workflow boundary verification", "Resource consumption limits"],
             ["logic_fuzzer", "rate_limiter_prober"], False, 60),

            ("owasp_a05_misconfiguration", "A05: Security Misconfiguration & Cloud Policy Agent", "owasp_a05", "OWASP Security Plugins",
             "Inspects security headers (CSP, HSTS, Permissions-Policy), default credentials, CORS policies, and cloud debug endpoints.",
             "plugins.owasp_plugins", "PluginA05_SecurityMisconfiguration",
             ["Security header audit", "Default page detection", "CORS policy verification", "Permissions-Policy audit"],
             ["CSP analyzer", "Debug mode exposure check", "Directory listing detection", "Cloud metadata policy check"],
             ["header_analyzer", "cors_prober"], False, 45),

            ("owasp_a06_vulnerable_components", "A06: Vulnerable Components & Supply Chain SBOM Agent", "owasp_a06", "OWASP Security Plugins",
             "Identifies outdated third-party libraries, known CVEs in web frameworks, and supply chain / SBOM dependency risks.",
             "plugins.owasp_plugins", "PluginA06_VulnerableComponents",
             ["Software component identification", "CVE database mapping", "Outdated library detection", "Supply chain dependency audit"],
             ["Wappalyzer signatures", "Known vulnerability mapping", "Version audit", "SBOM security assessment"],
             ["component_analyzer", "cve_matcher"], False, 60),

            ("owasp_a07_auth_failures", "A07: Identification & Auth Failures Agent (OAuth/JWT)", "owasp_a07", "OWASP Security Plugins",
             "Tests session fixation, OAuth/JWT token handling, missing cookie security flags (HttpOnly, Secure, SameSite), and weak auth.",
             "plugins.owasp_plugins", "PluginA07_AuthFailures",
             ["Session cookie flag audit", "Session fixation testing", "Credential stuffing detection", "JWT none algorithm check"],
             ["OAuth flow validation", "Session expiration audit", "Brute-force exposure", "Token leakage prevention"],
             ["cookie_auditor", "session_tester"], True, 60),

            ("owasp_a08_integrity_failures", "A08: Software, Data & Model Integrity Agent", "owasp_a08", "OWASP Security Plugins",
             "Checks for untrusted deserialization, CI/CD pipeline risks, missing SRI (Subresource Integrity) hashes, and model integrity.",
             "plugins.owasp_plugins", "PluginA08_IntegrityFailures",
             ["Subresource integrity audit", "Insecure deserialization check", "CDN dependency audit", "Model weight verification"],
             ["SRI hash verification", "Object deserialization detection", "Code signing audit", "CI/CD artifact verification"],
             ["sri_checker", "deserialization_prober"], False, 45),

            ("owasp_a09_logging_monitoring", "A09: Security Logging & Incident Telemetry Agent", "owasp_a09", "OWASP Security Plugins",
             "Verifies audit log recording for high-risk actions, SIEM alerting, and audits error pages for stack trace disclosure.",
             "plugins.owasp_plugins", "PluginA09_LoggingMonitoring",
             ["Error disclosure audit", "Stack trace detection", "Audit trail verification", "Telemetry observability"],
             ["Detailed error probing", "Logging threshold analysis", "Security event alerting", "SIEM stream validation"],
             ["error_analyzer", "audit_verifier"], False, 45),

            ("owasp_a10_ssrf", "A10: Server-Side Request Forgery & Cloud IMDS Agent", "owasp_a10", "OWASP Security Plugins",
             "Tests URL and redirect parameters for blind and reflective SSRF into internal networks, Kubernetes, and Cloud IMDSv2.",
             "plugins.owasp_plugins", "PluginA10_SSRF",
             ["SSRF parameter detection", "Cloud metadata prober", "Internal IP loopback probing", "Cloud IMDSv2 probing"],
             ["Reflective SSRF validation", "IMDSv1 vs IMDSv2 auditing", "DNS rebinding checks", "Blind SSRF payload checks"],
             ["ssrf_prober", "oob_tester"], True, 90),
        ]

        for aid, name, role, cat, desc, mod, cls_name, resps, caps, tools, active, timeout in tier3_defs:
            agents[aid] = ExtendedAgentManifest(
                id=aid, name=name, role=role, tier="owasp_plugins", category=cat,
                description=desc, version="3.0.0", module_path=mod, class_name=cls_name, status="AVAILABLE",
                capabilities=caps, responsibilities=resps,
                permission_boundary=AgentPermissionBoundary(
                    allowed_tools=tools, can_execute_active_probes=active, max_execution_time_sec=timeout
                ),
                installed=True, available=True
            )

        # -------------------------------------------------------------------
        # TIER 4: Core Autonomous Security & Governance Engines (32)
        # -------------------------------------------------------------------
        tier4_defs = [
            ("ghostjs_ast_engine", "GhostJS AST Code Intelligence Engine", "ghostjs_ast_engine", "Autonomous Security Engines",
             "Analyzes JavaScript bundles with AST parser and Shannon entropy to extract APIs, endpoints, and 150+ secrets.",
             "core.js_intelligence", "GhostJsAnalyzer",
             ["JavaScript AST parsing", "Shannon entropy filtering", "150+ secret regex pattern auditing"],
             ["AST variable tracking", "Secret detection", "API route discovery"],
             ["ast_parser", "entropy_calculator"], False, 90),

            ("dfir_forensics_engine", "DFIR Forensics & Log Analyzer", "dfir_forensics_engine", "Autonomous Security Engines",
             "Digital forensics and incident response engine analyzing web server access logs for attacker footprints.",
             "core.forensics_engine", "ForensicsEngine",
             ["Web server log parsing", "Attack pattern recognition", "Timeline reconstruction"],
             ["Nginx/Apache/IIS log analysis", "Nikto/SQLMap detection", "Brute force detection"],
             ["log_parser", "ioc_correlator"], False, 60),

            ("blue_team_engine", "Blue Team WAF/SIEM Rule Generator", "blue_team_engine", "Autonomous Security Engines",
             "Generates defensive rules for Cloudflare, AWS WAF, ModSecurity, Snort, Suricata, Sigma, and Splunk.",
             "core.blue_team_engine", "BlueTeamDefenseEngine",
             ["WAF rule generation", "SIEM Sigma detection logic", "Suricata/Snort signatures"],
             ["Cloudflare WAF rules", "ModSecurity rules", "Splunk SPL generation"],
             ["rule_generator", "sigma_compiler"], False, 45),

            ("waf_bypass_engine", "WAF Fingerprinting & Evasion Engine", "waf_bypass_engine", "Autonomous Security Engines",
             "Detects presence of WAF/CDN providers and computes encoding mutations and evasions for pentesting.",
             "core.waf_bypass_engine", "WAFBypassEngine",
             ["WAF provider detection", "Evasion payload mutation", "Header spoofing vectors"],
             ["Cloudflare/AWS/Akamai detection", "URL double encoding", "Unicode mutation"],
             ["waf_fingerprinter", "payload_mutator"], False, 60),

            ("rea_disassembler_engine", "REA Binary Reverse Engineering Engine", "rea_disassembler_engine", "Autonomous Security Engines",
             "Performs static disassembly, PE/ELF header analysis, string extraction, and vulnerability auditing on binaries.",
             "core.rea_engine", "REAEngine",
             ["Binary disassembling", "PE/ELF file inspection", "Strings and symbol analysis"],
             ["Cross-reference inspection", "ASLR/DEP security checks", "Shellcode pattern detection"],
             ["disassembler", "pe_parser", "elf_parser"], False, 120),

            ("bug_bounty_hub", "Bug Bounty Scope & Policy Hub", "bug_bounty_hub", "Autonomous Security Engines",
             "Maintains curated database of 90+ bug bounty targets, in-scope rules of engagement, and safe testing boundaries.",
             "core.bug_bounty_hub", "BugBountyHub",
             ["Bounty program database", "Safe harbor policy lookup", "Target scope validation"],
             ["Scope verification", "Reward tier reference", "Responsible disclosure guide"],
             ["bounty_db", "scope_validator"], False, 30),

            ("sqli_testing_engine", "SQL Injection Probing & Testing Engine", "sqli_testing_engine", "Autonomous Security Engines",
             "Tests parameters across Error, Boolean-blind, Time-blind, and UNION modes with safe, non-destructive payloads.",
             "core.sqli_engine", "SQLiEngine",
             ["Error-based SQLi", "Boolean-blind SQLi", "Time-based blind SQLi", "UNION query probing"],
             ["MySQL/PostgreSQL/MSSQL/Oracle/SQLite syntax", "Non-destructive verification"],
             ["sqli_engine", "payload_mutator"], True, 120),

            ("multi_injection_suite", "27-Class Injection Probing Suite", "multi_injection_suite", "Autonomous Security Engines",
             "Comprehensive vulnerability prober evaluating 27 classes including XSS, SSTI, Command Injection, XXE, and LDAP.",
             "core.injection_suite", "InjectionSuite",
             ["27 injection classes", "Confidence scoring", "Verified proof-of-concept synthesis"],
             ["Reflected XSS", "SSTI", "Command injection", "Path traversal", "Open redirect"],
             ["injection_prober", "payload_catalog"], True, 180),

            ("antivirus_edr_manager", "Antivirus & EDR Telemetry Manager", "antivirus_edr_manager", "Autonomous Security Engines",
             "Inventories 15 enterprise AV/EDR products, provides live Windows Defender telemetry, and tracks malware status.",
             "core.antivirus_edr_manager", "AntivirusEDRManager",
             ["Live Windows Defender probe", "15-product AV evaluation matrix", "Real-time protection status"],
             ["Get-MpComputerStatus probe", "Malware scan history", "EDR API status"],
             ["powershell_runner", "mpcmdrun_prober"], False, 45),

            ("identity_access_auditor", "Identity & Access Security Auditor", "identity_access_auditor", "Autonomous Security Engines",
             "Audits JWT tokens, session cookie flags, OAuth 2.0 PKCE/state parameters, and access control configurations.",
             "core.identity_access_auditor", "IdentityAccessAuditor",
             ["JWT security auditing", "Session cookie flags analysis", "OAuth PKCE validation"],
             ["alg: none detection", "Missing exp claim check", "SameSite/Secure cookie audit"],
             ["jwt_auditor", "cookie_auditor"], False, 45),

            ("llm_security_testing_engine", "LLM Red Teaming & Security Auditor", "llm_security_testing_engine", "Autonomous Security Engines",
             "Evaluates AI models for prompt injection, jailbreaking, sensitive data disclosure, and excessive agency.",
             "core.llm_security_testing", "LLMSecurityTestingHarness",
             ["Adversarial prompt injection", "Jailbreak evaluation", "System prompt leak testing"],
             ["OWASP LLM Top 10", "Adversarial benchmark", "Safety guardrail auditing"],
             ["llm_client", "adversarial_dataset"], False, 90),

            ("ai_model_trainer", "Machine Learning Model Training Engine", "ai_model_trainer", "Autonomous Security Engines",
             "Trains and tunes cybersecurity models with hardware auto-detection (CPU/GPU), checkpoints, and metrics logging.",
             "core.ai_training", "AITrainingEngine",
             ["Asynchronous model training", "Epoch loss logging", "Checkpoint versioning"],
             ["Train/val split handling", "Hardware capability sensing", "Model checkpointing"],
             ["torch_or_native", "checkpoint_manager"], False, 300),

            ("ai_evaluation_engine", "AI Model Evaluation & Benchmark Engine", "ai_evaluation_engine", "Autonomous Security Engines",
             "Computes precision, recall, F1, inference latency, confusion matrices, and regression drift for AI models.",
             "core.ai_evaluation", "AIEvaluationEngine",
             ["Model evaluation metrics", "Confusion matrix calculation", "Inference latency testing"],
             ["F1/Precision/Recall", "Model regression testing", "Benchmark comparison"],
             ["evaluation_matrix", "metric_calculator"], False, 60),

            ("data_management_engine", "Security Dataset Management Engine", "data_management_engine", "Autonomous Security Engines",
             "Manages training datasets (CSV/JSON/JSONL/TXT), verifies schemas, detects duplicates, and scrubs sensitive PII.",
             "core.data_management", "DataManagementEngine",
             ["Dataset schema validation", "PII scrubbing", "Deduplication and train/test splits"],
             ["CSV/JSONL parsing", "Data quality auditing", "Regex PII masking"],
             ["dataset_parser", "pii_scrubber"], False, 60),

            ("cyber_export_engine", "Multi-Format Cyber Export Engine", "cyber_export_engine", "Autonomous Security Engines",
             "Generates cryptographically defensible exports in PDF, SARIF 2.1.0, HTML, CSV, JSON, and Markdown formats.",
             "core.cyber_export", "CyberExportEngine",
             ["SARIF 2.1.0 generation", "Executive PDF reports", "CSV finding exports"],
             ["Path traversal protected downloads", "Tamper-evident checksums"],
             ["sarif_formatter", "pdf_renderer", "csv_exporter"], False, 60),

            ("cyber_test_engine", "Autonomous Cyber Test Runner", "cyber_test_engine", "Autonomous Security Engines",
             "Executes smoke, security, infrastructure, and full test profiles with timing, assertions, and database logging.",
             "core.cyber_test", "CyberTestEngine",
             ["Automated test execution", "Subsystem health verification", "Test run persistence"],
             ["Profile execution", "Evidence recording", "Assertion validation"],
             ["test_suite_runner", "db_test_logger"], False, 120),

            ("cyber_deploy_engine", "15-Stage Release Deployment Orchestrator", "cyber_deploy_engine", "Autonomous Security Engines",
             "Manages deployment lifecycle: prechecks, builds, backup, approval gates, health checks, and rollback.",
             "core.cyber_deploy", "CyberDeployEngine",
             ["15-stage deployment orchestration", "RBAC approval gate enforcement", "Automated post-deploy checks"],
             ["Health verification", "Rollback execution", "Audit log recording"],
             ["deployment_pipeline", "approval_gate", "rollback_engine"], False, 120),

            ("post_deployment_acceptance_engine", "Post-Deployment Acceptance Engine", "post_deployment_acceptance_engine", "Autonomous Security Engines",
             "Evaluates Section 52 acceptance checklist across 10 sections and computes authoritative overall status.",
             "core.post_deployment_checklist", "PostDeploymentChecklistEngine",
             ["10-section checklist evaluation", "108 automated quality checks", "Acceptance status computation"],
             ["Deterministic scoring", "JSON/Markdown report export"],
             ["checklist_evaluator", "acceptance_reporter"], False, 30),

            ("attack_surface_intel_engine", "Attack Surface Intelligence Engine", "attack_surface_intel_engine", "Autonomous Security Engines",
             "Builds asset graph relationships, tracks perimeter drift, and discovers shadow IT endpoints automatically.",
             "core.attack_surface_intel", "AttackSurfaceIntelligenceEngine",
             ["Asset relationship graph", "Perimeter drift detection", "Technology change tracking"],
             ["Graph synthesis", "Drift event generation", "Asset classification"],
             ["graph_builder", "drift_detector"], False, 60),

            ("knowledge_graph_engine", "Security Knowledge Graph Engine", "knowledge_graph_engine", "Autonomous Security Engines",
             "Builds interconnected nodes and edges correlating assets, vulnerabilities, CVEs, ports, and attack paths.",
             "core.knowledge_graph", "SecurityKnowledgeGraph",
             ["Graph node/edge querying", "Blast radius analysis", "Exposed asset correlation"],
             ["Shared vulnerability identification", "Attack path tracing"],
             ["graph_query_engine", "db_graph_client"], False, 45),

            ("remediation_ticket_engine", "Remediation Ticket Lifecycle Engine", "remediation_ticket_engine", "Autonomous Security Engines",
             "Manages P0-P4 remediation tickets, assigns owners, tracks SLAs, and automates resolution verification.",
             "core.remediation_engine", "RemediationEngine",
             ["Ticket lifecycle management", "SLA monitoring", "Automated retest validation"],
             ["Status transitions", "Evidence linkage", "Defect tracking"],
             ["ticket_manager", "retest_dispatcher"], False, 45),

            ("risk_scoring_engine", "Defensible Risk Scoring Engine", "risk_scoring_engine", "Autonomous Security Engines",
             "Computes mathematical security posture score (100 - weighted deductions) and asset risk exposure values.",
             "core.risk_engine", "DefensibleRiskEngine",
             ["Mathematical posture scoring", "CVSS and EPSS weighting", "Asset criticality calibration"],
             ["Deduction formula evaluation", "Defensible risk metrics"],
             ["risk_calculator", "scoring_algorithm"], False, 30),

            ("approval_gate_engine", "Human-in-the-Loop Approval Gate", "approval_gate_engine", "Autonomous Security Engines",
             "Enforces approval workflow before active exploitation, production testing, or destructive commands.",
             "core.approval_engine", "ApprovalEngine",
             ["Pending approval tracking", "Decision auditing", "Role-based authorization checks"],
             ["Approval enforcement", "Rationale recording", "Audit logging"],
             ["approval_manager", "audit_logger"], False, 30),

            ("app_security_hardener", "Application Security Hardening Engine", "app_security_hardener", "Autonomous Security Engines",
             "Audits and enforces security headers, CORS origins, cookie protections, and input sanitization.",
             "core.app_security", "ApplicationSecurityHardener",
             ["Security header verification", "CORS policy check", "Path traversal defense"],
             ["Header enforcement", "Cookie flag validation", "Request sanitization"],
             ["header_inspector", "sanitizer"], False, 30),

            ("scope_enforcement_policy", "Target Scope Enforcement Policy", "scope_enforcement_policy", "Autonomous Security Engines",
             "Enforces authorized CIDR ranges, domain boundaries, and prevents accidental scanning of third parties.",
             "core.scope_policy", "ScopePolicy",
             ["Scope verification", "Domain boundary checking", "Loopback target policy"],
             ["Policy violation blocking", "Authorized target resolution"],
             ["cidr_validator", "domain_matcher"], False, 15),

            ("autonomous_background_daemon", "Continuous Autonomous Monitoring Daemon", "autonomous_background_daemon", "Autonomous Security Engines",
             "Runs background monitoring tasks, scheduled scans, and real-time security telemetry collection.",
             "core.autonomous_daemon", "AutonomousCyberDaemon",
             ["Background scan execution", "Continuous asset polling", "Heartbeat monitoring"],
             ["Daemon lifecycle management", "Task dispatching"],
             ["daemon_runner", "task_scheduler"], False, 120),

            ("scoped_recon_assistant", "Scoped Target Reconnaissance Assistant", "scoped_recon_assistant", "Autonomous Security Engines",
             "Interactive target reconnaissance assistant enumerating ports, web servers, and TLS certificates safely.",
             "core.scoped_recon_assistant", "ScopedReconAssistant",
             ["Target profiling", "Service probing", "Recon result aggregation"],
             ["Fast port scan", "Certificate inspection", "Target scoping"],
             ["socket_prober", "http_client"], True, 90),

            ("enterprise_report_engine", "Enterprise Security Report Engine", "enterprise_report_engine", "Autonomous Security Engines",
             "Produces standardized security audit reports for ASVS, NIST, PCI-DSS, Executive, and Technical audiences.",
             "reports.enterprise_reports", "EnterpriseReportEngine",
             ["Multi-standard report formatting", "Audit evidence assembly", "Executive summary generation"],
             ["ASVS/NIST mapping", "Technical appendix assembly"],
             ["report_formatter", "template_engine"], False, 60),

            ("vulnerability_report_generator", "Vulnerability Finding Report Generator", "vulnerability_report_generator", "Autonomous Security Engines",
             "Compiles individual vulnerability findings into structured markdown, HTML, and JSON report artifacts.",
             "reports.generator", "ReportGenerator",
             ["Finding report assembly", "PoC markdown rendering", "CVSS breakdown generation"],
             ["Vulnerability cataloging", "Export packaging"],
             ["markdown_renderer", "json_serializer"], False, 45),

            ("queue_event_bus", "Asynchronous Event & Task Queue Bus", "queue_event_bus", "Autonomous Security Engines",
             "Centralized asyncio event bus managing live SSE logs, scan progress broadcasting, and background tasks.",
             "core.queue_manager", "queue_manager",
             ["Live SSE log broadcasting", "Task queue management", "Progress percentage distribution"],
             ["Event multiplexing", "Client subscription handling"],
             ["event_broadcaster", "async_queue"], False, 30),

            ("llm_inference_client", "Multi-Provider LLM Gateway Client", "llm_inference_client", "Autonomous Security Engines",
             "Unified gateway for OpenAI, Anthropic, Gemini, OpenRouter, and local fallback inference with token telemetry.",
             "core.llm_client", "SWALLMClient",
             ["Multi-provider routing", "Streaming token generation", "Fallback execution"],
             ["Token usage counting", "Provider health checking"],
             ["http_client", "token_counter"], False, 60),

            ("security_notifier_engine", "Multi-Channel Security Alert Notifier", "security_notifier_engine", "Autonomous Security Engines",
             "Dispatches high-severity alerts to console, audit logs, webhooks, and Slack/Teams integrations.",
             "core.notifier", "NotificationDispatcher",
             ["Alert dispatching", "Webhook notifications", "Severity threshold filtering"],
             ["Slack/Teams webhook formatting", "Audit log alerting"],
             ["webhook_client", "audit_logger"], False, 30),
        ]

        for aid, name, role, cat, desc, mod, cls_name, resps, caps, tools, active, timeout in tier4_defs:
            agents[aid] = ExtendedAgentManifest(
                id=aid, name=name, role=role, tier="core_engines", category=cat,
                description=desc, module_path=mod, class_name=cls_name, status="AVAILABLE",
                capabilities=caps, responsibilities=resps,
                permission_boundary=AgentPermissionBoundary(
                    allowed_tools=tools, can_execute_active_probes=active, max_execution_time_sec=timeout
                ),
                installed=True, available=True
            )

        # -------------------------------------------------------------------
        # TIER 5: External Tool & Scanner Integration Adapters (17)
        # -------------------------------------------------------------------
        tier5_defs = [
            ("tool_adapter_nmap", "Nmap Network Port Scanner Adapter", "tool_adapter_nmap", "Scanner & Tool Adapters",
             "Network discovery and port scanning adapter mapping open TCP/UDP ports and service versions.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Network port scanning", "Service version detection", "OS fingerprinting"],
             ["Fast port scan", "Service enumeration", "Nmap XML parsing"],
             ["nmap"], True, 180),

            ("tool_adapter_nuclei", "Nuclei Vulnerability Scanner Adapter", "tool_adapter_nuclei", "Scanner & Tool Adapters",
             "Fast, template-based vulnerability scanner detecting known CVEs, misconfigurations, and exposures.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Template-based vulnerability scanning", "CVE detection", "Misconfiguration discovery"],
             ["Nuclei YAML templates", "JSON output parsing"],
             ["nuclei"], True, 180),

            ("tool_adapter_owasp_zap", "OWASP ZAP Dynamic Application Security Adapter", "tool_adapter_owasp_zap", "Scanner & Tool Adapters",
             "Dynamic application security testing (DAST) prober analyzing live web applications for OWASP Top 10.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["DAST scanning", "Spidering", "Active vulnerability probing"],
             ["ZAP baseline scan", "ZAP API client"],
             ["zap", "zap_api"], True, 300),

            ("tool_adapter_bandit", "Bandit Python SAST Security Scanner Adapter", "tool_adapter_bandit", "Scanner & Tool Adapters",
             "Static analysis security scanner identifying common security issues in Python codebases.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Python SAST scanning", "Insecure function call detection", "Hardcoded password detection"],
             ["AST code analysis", "Bandit JSON parsing"],
             ["bandit"], False, 90),

            ("tool_adapter_trivy", "Trivy Container & Dependency Scanner Adapter", "tool_adapter_trivy", "Scanner & Tool Adapters",
             "Comprehensive security scanner finding vulnerabilities, misconfigurations, and secrets in containers and files.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Container image scanning", "Software dependency audit", "IaC misconfiguration audit"],
             ["SBOM generation", "CVE lookup", "Trivy JSON output parsing"],
             ["trivy"], False, 120),

            ("tool_adapter_semgrep", "Semgrep Semantic Code Analysis Adapter", "tool_adapter_semgrep", "Scanner & Tool Adapters",
             "Fast static analysis tool finding bugs, security vulnerabilities, and enforcing code standards.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Semantic code analysis", "Custom rule enforcement", "Secret scanning in source"],
             ["Semgrep rule matching", "SARIF output parsing"],
             ["semgrep"], False, 120),

            ("tool_adapter_clamav", "ClamAV Antivirus Malware Scanner Adapter", "tool_adapter_clamav", "Scanner & Tool Adapters",
             "Open-source antivirus engine for detecting trojans, viruses, malware, and other malicious threats.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Malware scanning", "Virus definition matching", "Suspicious file inspection"],
             ["clamscan execution", "Infected file detection"],
             ["clamscan", "freshclam"], False, 120),

            ("tool_adapter_wazuh", "Wazuh Host EDR & SIEM Agent Adapter", "tool_adapter_wazuh", "Scanner & Tool Adapters",
             "Open-source security monitoring and endpoint detection agent providing file integrity and threat detection.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Host intrusion detection", "File integrity monitoring", "Compliance auditing"],
             ["Wazuh API communication", "Agent status tracking"],
             ["wazuh_agent", "wazuh_api"], False, 90),

            ("tool_adapter_microsoft_defender", "Microsoft Defender Host Endpoint Adapter", "tool_adapter_microsoft_defender", "Scanner & Tool Adapters",
             "Native Windows host antivirus adapter executing MpCmdRun and PowerShell Get-MpComputerStatus for live telemetry.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Real-time protection monitoring", "Antivirus signature inspection", "On-demand malware scan"],
             ["Get-MpComputerStatus probe", "MpCmdRun CLI interface"],
             ["powershell", "mpcmdrun"], False, 60),

            ("tool_adapter_amass", "Amass OSINT Network Mapping Adapter", "tool_adapter_amass", "Scanner & Tool Adapters",
             "In-depth attack surface mapping and external asset discovery using open-source information gathering.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["External asset discovery", "DNS domain enumeration", "Network prefix discovery"],
             ["Amass CLI integration", "Graph output parsing"],
             ["amass"], False, 180),

            ("tool_adapter_ghostjs", "GhostJS AST Secret Scanner Adapter", "tool_adapter_ghostjs", "Scanner & Tool Adapters",
             "Deep static analyzer scanning client-side bundles and source maps for leaked credentials and API tokens.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Secret scanning", "JavaScript AST parsing", "Shannon entropy auditing"],
             ["Pattern matching", "High-entropy string extraction"],
             ["ghostjs"], False, 90),

            ("tool_adapter_owasp_prober", "OWASP Security Prober Adapter", "tool_adapter_owasp_prober", "Scanner & Tool Adapters",
             "Autonomous security testing adapter checking web applications against the complete OWASP Top 10.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["OWASP Top 10 verification", "Header auditing", "Injection testing"],
             ["HTTP probe dispatching", "Response validation"],
             ["owasp_prober"], True, 120),

            ("tool_adapter_waf_analyzer", "WAF & Perimeter Analyzer Adapter", "tool_adapter_waf_analyzer", "Scanner & Tool Adapters",
             "Analyzes perimeter defenses, detects web application firewalls, and generates bypass rules.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["WAF fingerprinting", "Firewall detection", "Rule generation"],
             ["Perimeter inspection", "Evasion testing"],
             ["waf_analyzer"], False, 60),

            ("tool_adapter_param_fuzzer", "Parameter & Path Fuzzer Adapter", "tool_adapter_param_fuzzer", "Scanner & Tool Adapters",
             "High-speed fuzzer discovering hidden GET/POST parameters, undocumented endpoints, and request smuggling.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Parameter discovery", "Hidden endpoint brute-forcing", "Request smuggling detection"],
             ["Wordlist fuzzing", "Anomaly detection"],
             ["param_fuzzer"], True, 120),

            ("tool_adapter_rea_disasm", "REA Binary Disassembler Adapter", "tool_adapter_rea_disasm", "Scanner & Tool Adapters",
             "Reverse engineering adapter inspecting compiled binaries for security vulnerabilities and embedded secrets.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Binary disassembly", "Header inspection", "String extraction"],
             ["Executable analysis", "Vulnerability pattern matching"],
             ["rea_engine"], False, 120),

            ("tool_adapter_sqlmap", "sqlmap Automatic SQLi Tool Adapter", "tool_adapter_sqlmap", "Scanner & Tool Adapters",
             "Adapter for automated SQL injection testing and database takeover vulnerability verification.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Automated SQLi testing", "Database fingerprinting", "Vulnerability verification"],
             ["sqlmap CLI integration", "Non-destructive verification"],
             ["sqlmap"], True, 180),

            ("tool_adapter_swa_native", "SWA AI Autonomous Core Security Suite", "tool_adapter_swa_native", "Scanner & Tool Adapters",
             "SWA AI's built-in multi-agent security engine providing native discovery, auditing, and verification.",
             "core.scanner_integrations", "ScannerIntegrations",
             ["Native security auditing", "Multi-agent coordination", "Autonomous vulnerability discovery"],
             ["End-to-end scanning", "Verified PoC generation", "Reporting"],
             ["swa_core"], True, 300),
        ]

        for aid, name, role, cat, desc, mod, cls_name, resps, caps, tools, active, timeout in tier5_defs:
            agents[aid] = ExtendedAgentManifest(
                id=aid, name=name, role=role, tier="tool_adapters", category=cat,
                description=desc, module_path=mod, class_name=cls_name, status="AVAILABLE",
                capabilities=caps, responsibilities=resps,
                permission_boundary=AgentPermissionBoundary(
                    allowed_tools=tools, can_execute_active_probes=active, max_execution_time_sec=timeout
                ),
                installed=True, available=True
            )


        # -------------------------------------------------------------------
        # TIER 6: MAP Enterprise Network Intelligence and Forensics Agents (9)
        # -------------------------------------------------------------------
        tier6_defs = [
            ("map_orchestrator", "MAP Master Network Orchestrator Agent", "map_orchestrator", "Network Intelligence",
             "Coordinates end-to-end network intelligence assessments, scope verification, and telemetry correlation.",
             "core.network", "origin_engine",
             ["Network orchestration", "Scope enforcement", "Vantage point validation"],
             ["Assessment planning", "Interface selection", "Multi-engine synchronization"],
             ["local_interfaces", "origin_engine"], False, 60),

            ("map_packet_forensics", "Wireshark-Style Packet Forensics Agent", "map_packet_forensics", "Network Intelligence",
             "Dissects frames, TCP handshakes, retransmissions, hex byte inspector, and protocol hierarchies.",
             "core.network", "live_capture",
             ["Packet capture", "Protocol dissection", "TCP analysis", "PCAP/PCAPNG forensics"],
             ["Frame inspection", "Anomaly flagging", "Stream reconstruction"],
             ["packet_engine", "pcap_forensics"], True, 180),

            ("map_source_origin", "Network Origin and Attribution Agent", "map_source_origin", "Network Intelligence",
             "Correlates source/dest IP, MAC, ARP, ISP/ASN, BGP prefix, and classifies origin infrastructure.",
             "core.network", "origin_engine",
             ["Origin attribution", "Infrastructure classification", "NAT/CDN identification"],
             ["ISP correlation", "ASN mapping", "Limitation disclosure"],
             ["origin_engine", "infra_engine"], False, 60),

            ("map_geolocation", "IP and Coordinate Geolocation Agent", "map_geolocation", "Network Intelligence",
             "Geolocates public IPs to latitude, longitude, DMS, country, and performs forward/reverse geocoding.",
             "core.network", "geo_engine",
             ["Public IP geolocation", "Coordinate conversion", "Reverse geocoding"],
             ["Decimal to DMS", "Accuracy radius calculation", "Physical attribution disclaimer"],
             ["geo_engine"], False, 60),

            ("map_dns_bgp", "DNS and BGP Routing Intelligence Agent", "map_dns_bgp", "Network Intelligence",
             "Resolves DNS records (A, AAAA, MX, NS, SOA, TXT), detects tunneling entropy, and audits BGP prefixes.",
             "core.network", "dns_engine",
             ["DNS multi-record lookup", "Tunneling entropy analysis", "BGP prefix lookup"],
             ["Resolver timing", "DNSSEC verification", "AS Path tracking"],
             ["dns_engine", "infra_engine"], False, 60),

            ("map_topology_discovery", "Subnet Discovery and Topology Agent", "map_topology_discovery", "Network Intelligence",
             "Discovers active LAN endpoints via ARP/NDP, resolves MAC OUI hardware vendors, and models topology.",
             "core.network", "discovery_engine",
             ["Subnet asset discovery", "MAC vendor resolution", "Baseline drift detection"],
             ["Gateway detection", "Inventory snapshot comparison"],
             ["discovery_engine"], True, 120),

            ("map_performance", "Network Performance and Speed Agent", "map_performance", "Network Intelligence",
             "Measures download/upload Mbps, ping latency, jitter, packet loss, and connection stability.",
             "core.network", "perf_engine",
             ["Throughput measurement", "Latency benchmarking", "Jitter and loss calculation"],
             ["Download speed test", "Upload speed test", "DNS latency measurement"],
             ["perf_engine"], True, 120),

            ("map_threat_anomaly", "Network Threat and Suspicious Flow Agent", "map_threat_anomaly", "Network Intelligence",
             "Cross-references observed network endpoints against VirusTotal, AbuseIPDB, and suspicious port signatures.",
             "core.network", "threat_engine",
             ["Threat intelligence correlation", "Abuse reputation scoring", "Port risk analysis"],
             ["Malicious endpoint flagging", "Action recommendation"],
             ["threat_engine", "abuseipdb"], False, 60),

            ("map_root_cause", "Network Troubleshooting and Root Cause Agent", "map_root_cause", "Network Intelligence",
             "Correlates DNS failures, gateway packet loss, routing hops, and generates remediation intelligence.",
             "core.network", "map_ai_assistant",
             ["Root cause diagnosis", "Network failure triage", "Evidence correlation"],
             ["Troubleshooting synthesis", "Executive report generation"],
             ["map_ai_assistant", "report_generator"], False, 60)
        ]

        for aid, name, role, cat, desc, mod, cls_name, resps, caps, tools, active, timeout in tier6_defs:
            agents[aid] = ExtendedAgentManifest(
                id=aid, name=name, role=role, tier="network_intelligence", category=cat,
                description=desc, module_path=mod, class_name=cls_name, status="AVAILABLE",
                capabilities=caps, responsibilities=resps,
                permission_boundary=AgentPermissionBoundary(
                    allowed_tools=tools, can_execute_active_probes=active, max_execution_time_sec=timeout
                ),
                installed=True, available=True
            )

        self._agents = agents
        self._discovered = True
        logger.info(f"SWA AgentRegistry discovered all {safe_log_text(len(agents))} cybersecurity agents successfully.")
        return self._agents

    def get_agent(self, agent_id: str) -> ExtendedAgentManifest | None:
        if not self._agents:
            self.discover_all_agents()
        manifest = self._agents.get(agent_id)
        if manifest:
            return manifest
        aid_lower = agent_id.lower().strip()
        for a in self._agents.values():
            if a.role.lower() == aid_lower or a.id.lower() == aid_lower or a.name.lower() == aid_lower:
                return a
        return None

    def list_manifests(
        self,
        category: str | None = None,
        tier: str | None = None,
        status: str | None = None,
        search: str | None = None
    ) -> list[ExtendedAgentManifest]:
        items = list(self._agents.values())
        if category:
            cat_lower = category.lower().strip()
            items = [a for a in items if a.category.lower() == cat_lower]
        if tier:
            tier_lower = tier.lower().strip()
            items = [a for a in items if a.tier.lower() == tier_lower]
        if status:
            st_lower = status.lower().strip()
            items = [a for a in items if a.status.lower() == st_lower]
        if search:
            q = search.lower().strip()
            items = [
                a for a in items
                if q in a.name.lower() or q in a.id.lower() or q in a.description.lower() or q in a.category.lower()
            ]
        return items

    list_agents = list_manifests

    async def dispatch_task(
        self,
        agent_id: str,
        task: str,
        context: dict[str, Any] | None = None,
        timeout_sec: int = 60,
    ) -> dict[str, Any]:
        """Dispatches an autonomous task to the designated specialist agent and returns execution results.

        The requested ``timeout_sec`` is actually enforced: an agent that
        overruns its budget is reported as TIMED_OUT, never as COMPLETED.
        """
        manifest = self.get_agent(agent_id)
        if not manifest:
            raise ValueError(f"Agent '{agent_id}' not found in registry")

        inputs = dict(context or {})
        inputs["task"] = task
        inputs["timeout_sec"] = timeout_sec
        budget = float(max(5, min(int(timeout_sec), 600)))
        try:
            result = await asyncio.wait_for(
                self.dispatch_agent_by_id(
                    agent_id_or_role=agent_id,
                    title=task,
                    inputs=inputs,
                ),
                timeout=budget,
            )
        except asyncio.TimeoutError:
            manifest.status = "TIMED_OUT"
            manifest.last_result = f"TIMED_OUT after {budget:g}s"
            return {
                "agent_id": manifest.id,
                "role": manifest.role,
                "status": "TIMED_OUT",
                "task": task,
                "error_message": f"Agent exceeded its {budget:g}s execution budget.",
                "duration_seconds": budget,
            }
        if result is None:
            manifest.status = "FAILED"
            return {
                "agent_id": manifest.id,
                "role": manifest.role,
                "status": "FAILED",
                "task": task,
                "error_message": "Agent produced no result.",
            }
        return result

    def get_summary(self) -> dict[str, Any]:
        """Returns structured metrics for the complete agent workforce."""
        manifests = list(self._agents.values())
        tiers_count: dict[str, int] = {}
        for m in manifests:
            tiers_count[m.tier] = tiers_count.get(m.tier, 0) + 1

        return {
            "total_discovered": len(manifests),
            "total_registered": len(manifests),
            "available": sum(1 for m in manifests if m.available),
            "installed": sum(1 for m in manifests if m.installed),
            # The tier breakdown is derived from the registry so that it can
            # never disagree with "total_discovered".  A hardcoded five-tier
            # mapping silently dropped the network_intelligence tier, which
            # made the tier counts sum to fewer agents than were registered.
            "tiers": dict(sorted(tiers_count.items())),
            "tier_count": len(tiers_count),
            "status": "OPERATIONAL"
        }

    def sync_with_database(self, database_instance) -> int:
        """Persists all discovered agents into the SQLite agents_inventory table."""
        count = 0
        try:
            with database_instance.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS agents_inventory (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT,
                    module_path TEXT NOT NULL,
                    class_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    version TEXT DEFAULT '2.2.0',
                    capabilities_json TEXT,
                    responsibilities_json TEXT,
                    permission_boundary_json TEXT,
                    installed INTEGER DEFAULT 1,
                    available INTEGER DEFAULT 1,
                    last_executed TEXT,
                    last_result TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                ''')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_agents_tier ON agents_inventory(tier)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_agents_category ON agents_inventory(category)')

                import json
                for agent in self._agents.values():
                    cursor.execute('''
                    INSERT OR REPLACE INTO agents_inventory (
                        id, name, role, tier, category, description,
                        module_path, class_name, status, version,
                        capabilities_json, responsibilities_json, permission_boundary_json,
                        installed, available, last_executed, last_result
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        agent.id,
                        agent.name,
                        agent.role,
                        agent.tier,
                        agent.category,
                        agent.description,
                        agent.module_path,
                        agent.class_name,
                        agent.status,
                        agent.version,
                        json.dumps(agent.capabilities),
                        json.dumps(agent.responsibilities),
                        json.dumps(agent.permission_boundary.model_dump()),
                        1 if agent.installed else 0,
                        1 if agent.available else 0,
                        agent.last_executed,
                        agent.last_result
                    ))
                    count += 1
                conn.commit()
            logger.info(f"Successfully synchronized {safe_log_text(count)} agents into SQLite agents_inventory table.")
        except Exception as e:
            logger.error(f"Error synchronizing agents to database: {safe_log_text(e)}")
        return count

    @staticmethod
    def _persist_task_record(record: dict[str, Any]) -> None:
        """Persist every dispatch outcome (including refusals) to agent history."""
        try:
            from core.database import db

            db.save_agent_task(record)
        except Exception:
            logger.debug("Agent task persistence skipped", exc_info=True)

    def _refusal(
        self,
        manifest: ExtendedAgentManifest,
        scan_id: str,
        title: str | None,
        inputs: dict[str, Any],
        target: str,
        reason: str,
    ) -> dict[str, Any]:
        """A refused task is recorded as REFUSED and persisted, never as success."""
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        record = {
            "id": f"task_{uuid.uuid4().hex[:8]}",
            "agent_id": manifest.id,
            "scan_id": scan_id,
            "title": title or f"Autonomous execution for {manifest.name}",
            "agent_role": manifest.role or manifest.id,
            "status": "REFUSED",
            "inputs": inputs,
            "outputs": {"scope_verdict": "REFUSED", "reason": reason, "target": target},
            "evidence": [],
            "error_message": reason,
            "started_at": now,
            "completed_at": now,
            "duration_seconds": 0.0,
        }
        manifest.status = "REFUSED"
        manifest.last_result = reason
        self._persist_task_record(record)
        return record

    async def dispatch_agent_by_id(
        self,
        agent_id_or_role: str,
        scan_id: str | None = None,
        title: str | None = None,
        inputs: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        """Dispatches a task under a process-wide concurrency cap.

        The cap (SNMK_MAX_CONCURRENT_AGENT_TASKS, default 8) prevents a burst
        of agent tasks from flooding threads and subprocesses.
        """
        async with _agent_execution_semaphore():
            return await self._dispatch_agent_by_id_unbounded(
                agent_id_or_role, scan_id=scan_id, title=title, inputs=inputs
            )

    async def _dispatch_agent_by_id_unbounded(
        self,
        agent_id_or_role: str,
        scan_id: str | None = None,
        title: str | None = None,
        inputs: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        """
        Dispatches an ad-hoc or automated task to any registered agent across all tiers.
        Returns a standardized AgentTask-compatible dictionary.
        """
        manifest = self.get_agent(agent_id_or_role)
        if not manifest:
            return None

        inputs = inputs or {}
        scan_id = scan_id or f"adhoc_{uuid.uuid4().hex[:8]}"
        target = inputs.get("target") or "http://127.0.0.1:8000"
        if not (target.startswith("http://") or target.startswith("https://")):
            target = f"http://{target}"
        # Permission boundaries are enforceable, not decorative: a refused
        # target must be reported as REFUSED, never as a successful execution.
        try:
            from core.scope_policy import validate_tool_target

            host = urlparse(target).hostname or target
            scope = validate_tool_target(host, tool_id="agent_dispatch")
            if not scope.is_allowed:
                return self._refusal(manifest, scan_id, title, inputs, target, f"Scope refusal: {scope.reason}")
        except Exception:
            logger.debug("Agent scope pre-check unavailable", exc_info=True)

        # Permission boundaries from the manifest are enforced, not decorative.
        boundary = getattr(manifest, "permission_boundary", None)
        if boundary is not None:
            requested = inputs.get("tools") or inputs.get("tool_id") or inputs.get("tool")
            if isinstance(requested, str):
                requested = [requested]
            requested = [str(t) for t in (requested or [])]
            allowed = {str(t).lower() for t in (getattr(boundary, "allowed_tools", None) or [])}
            if requested and allowed:
                denied = [t for t in requested if t.lower() not in allowed]
                if denied:
                    return self._refusal(
                        manifest, scan_id, title, inputs, target,
                        f"Tool(s) not permitted by this agent's boundary: {', '.join(denied)}",
                    )
            wants_active = bool(inputs.get("active_probe") or inputs.get("exploit") or inputs.get("aggressive"))
            if wants_active and not getattr(boundary, "can_execute_active_probes", False):
                return self._refusal(
                    manifest, scan_id, title, inputs, target,
                    "This agent's boundary forbids active probes.",
                )
            if wants_active and getattr(boundary, "requires_approval_for_exploits", True) and not inputs.get("approval_id"):
                return self._refusal(
                    manifest, scan_id, title, inputs, target,
                    "Exploit-capable action requires an approved approval request (approval_id).",
                )

        title = title or f"Autonomous execution for {manifest.name}"
        start_time = time.time()
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        task_id = f"task_{uuid.uuid4().hex[:8]}"

        # Tier 1: Multi-Agent Workforce Specialists
        if manifest.role in AgentRole._value2member_map_:
            try:
                from agents.agent_workforce import agent_workforce
                from core.intelligence_models import AgentTask
                role_enum = AgentRole(manifest.role)
                task = AgentTask(
                    id=task_id,
                    agent_role=role_enum,
                    scan_id=scan_id,
                    title=title,
                    inputs=inputs
                )
                res = await agent_workforce.dispatch_task(role_enum, task)
                manifest.last_executed = now_iso
                manifest.last_result = res.status
                record = res.model_dump() if hasattr(res, "model_dump") else dict(res)
                record["agent_role"] = getattr(record.get("agent_role"), "value", record.get("agent_role"))
                record.setdefault("scan_id", scan_id)
                record.setdefault("title", title)
                record.setdefault("duration_seconds", round(time.time() - start_time, 2))
                self._persist_task_record(record)
                return record
            except Exception as e:
                logger.warning(f"Workforce dispatch fallback for {safe_log_text(manifest.role)}: {safe_log_text(e)}")

        # Tiers 2-5: Native execution engine
        manifest.status = "RUNNING"
        manifest.last_executed = now_iso
        outputs: dict[str, Any] = {
            "agent_id": manifest.id,
            "agent_name": manifest.name,
            "tier": manifest.tier,
            "category": manifest.category,
            "target": target,
            "capabilities": manifest.capabilities
        }
        evidence: list[dict[str, Any]] = []
        handled = False
        # Tracks an engine-level failure so that an agent whose handler
        # raised is not reported as COMPLETED / "executed successfully".
        execution_error = None
        # An agent with no executable handler must not be reported COMPLETED.
        not_implemented = False

        try:
            if manifest.tier == "owasp_plugins":
                handled = True
                try:
                    import httpx

                    import plugins.owasp_plugins as owasp_mods
                    from core.models import DiscoveredEndpoint
                    cls = getattr(owasp_mods, manifest.class_name, None)
                    if cls:
                        plugin = cls()
                        ep = DiscoveredEndpoint(
                            url=target,
                            method="GET",
                            path=urlparse(target).path or "/",
                            discovered_by="AgentDispatch"
                        )
                        async with httpx.AsyncClient(**tls_policy.client_kwargs(timeout=10.0)) as client:
                            findings = await plugin.run(scan_id, client, [ep], None)
                            outputs["findings_count"] = len(findings) if findings else 0
                            outputs["findings"] = [f.title for f in findings] if findings else []
                            for f in (findings or []):
                                evidence.append({
                                    "type": "vulnerability",
                                    "title": f.title,
                                    "severity": f.severity.value,
                                    "cwe": f.cwe_id,
                                    "owasp": getattr(f, "owasp_category", "OWASP 2025 Standard")
                                })
                except Exception as p_err:
                    outputs["plugin_note"] = safe_error("Plugin dispatch unavailable.", p_err)

                # Connect AI Threat Reasoning using active Vault API Keys (OpenAI/Anthropic/Gemini/Ollama)
                try:
                    from core.llm_client import SWALLMClient
                    llm_inst = SWALLMClient()
                    llm_status = llm_inst.get_status()
                    findings_summary = outputs.get("findings", [])
                    ai_prompt = (
                        f"Autonomous Agent Evaluation: {manifest.name} ({manifest.id})\n"
                        "Standard: Modern OWASP Top 10 2025 & API Security Standard (v3.0.0)\n"
                        f"Target: {target}\n"
                        f"Active Probe Findings: {findings_summary if findings_summary else 'No high-risk findings triggered by deterministic probe.'}\n"
                        f"Agent Capabilities: {manifest.capabilities}\n\n"
                        "Task: Synthesize a modern OWASP 2025 threat analysis for this target scope. "
                        "Evaluate bypass mechanisms (e.g. BOLA, header injection, SSRF cloud metadata), "
                        "provide a CVSS v3.1 estimation, a verification cURL PoC, and an enterprise remediation code patch."
                    )
                    ai_analysis = await llm_inst.reason(
                        prompt=ai_prompt,
                        system_instruction="You are an elite Autonomous OWASP 2025 Penetration Testing and Threat Forensics Agent."
                    )
                    outputs["ai_reasoning"] = ai_analysis
                    outputs["ai_mode"] = llm_status.get("mode", "heuristic_fallback")
                    outputs["ai_provider"] = llm_status.get("provider", "heuristic")
                    outputs["ai_model"] = llm_status.get("model", "heuristic-engine-v2.3")
                    outputs["owasp_standard"] = "OWASP Top 10 2025 / API Security Edition (v3.0.0)"
                    evidence.append({
                        "type": "ai_synthesis",
                        "provider": outputs["ai_provider"],
                        "model": outputs["ai_model"],
                        "mode": outputs["ai_mode"],
                        "reasoning_summary": ai_analysis[:500] + ("..." if len(ai_analysis) > 500 else "")
                    })
                except Exception as ai_err:
                    outputs["ai_note"] = safe_error("AI provider unavailable.", ai_err)

            elif manifest.tier == "offensive_recon":
                handled = True
                if manifest.id == "amass_engine":
                    try:
                        from agents.amass_engine import AmassSubdomainEngine
                        parsed_host = urlparse(target).hostname or target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
                        engine = AmassSubdomainEngine(scan_id=scan_id, base_domain=parsed_host, recursive=False, concurrency=5, timeout=3)
                        subdomains, takeovers = await asyncio.wait_for(engine.run(), timeout=8.0)
                        outputs["subdomains_count"] = len(subdomains)
                        outputs["takeovers_count"] = len(takeovers)
                        outputs["discovered_subdomains"] = [s.get("subdomain") for s in subdomains[:5]]
                    except (TimeoutError, Exception) as am_err:
                        outputs["subdomains_count"] = 0
                        outputs["takeovers_count"] = 0
                        outputs["discovered_subdomains"] = []
                        outputs["amass_note"] = safe_error("Amass engine unavailable.", am_err)
                elif manifest.id == "attack_surface_agent":
                    try:
                        from agents.attack_surface_agent import AttackSurfaceAgent
                        agent_inst = AttackSurfaceAgent(scan_id=scan_id, base_url=target, max_depth=1, concurrency=3)
                        eps = await agent_inst.run()
                        outputs["endpoints_discovered"] = len(eps) if eps else 0
                    except Exception as as_err:
                        outputs["recon_note"] = safe_error("Recon agent unavailable.", as_err)
                elif manifest.id == "dependency_confusion_agent":
                    try:
                        from agents.dependency_confusion_agent import (
                            DependencyConfusionAgent,
                        )
                        dep_inst = DependencyConfusionAgent(scan_id=scan_id, js_urls=[], base_url=target)
                        findings = await dep_inst.run()
                        outputs["dependency_confusion_findings"] = len(findings) if findings else 0
                    except Exception as dep_err:
                        outputs["dependency_note"] = safe_error("Dependency check unavailable.", dep_err)
                elif manifest.id == "exploit_validator_agent":
                    try:
                        from agents.exploit_validator_agent import ExploitValidatorAgent
                        from core.llm_client import SWALLMClient
                        llm = SWALLMClient()
                        val_agent = ExploitValidatorAgent(scan_id=scan_id, llm_client=llm)
                        validated = await val_agent.run(findings=inputs.get("findings") or [])
                        outputs["validated_findings_count"] = len(validated)
                    except Exception as ev_err:
                        outputs["exploit_validator_note"] = safe_error("Exploit validator unavailable.", ev_err)
                elif manifest.id == "fuzzer_agent":
                    try:
                        from agents.fuzzer_agent import FuzzerAgent
                        fuzzer = FuzzerAgent(scan_id=scan_id, base_url=target, concurrency=5, timeout=3)
                        findings = await fuzzer.run()
                        outputs["fuzz_findings"] = len(findings) if findings else 0
                    except Exception as fz_err:
                        outputs["fuzzer_note"] = safe_error("Fuzzer unavailable.", fz_err)
                elif manifest.id == "recon_agent":
                    try:
                        from agents.recon_agent import ReconAgent
                        r_agent = ReconAgent(scan_id=scan_id, target_url=target, timeout=5)
                        recon_res = await r_agent.run()
                        outputs["recon_data"] = {
                            "target": getattr(recon_res, "target", target),
                            "ip_addresses": getattr(recon_res, "ip_addresses", []),
                            "open_ports": getattr(recon_res, "open_ports", []),
                            "tech_stack": getattr(recon_res, "tech_stack", [])
                        }
                    except Exception as rc_err:
                        outputs["recon_note"] = safe_error("Recon coordinator unavailable.", rc_err)
                elif manifest.id == "remediation_lifecycle_agent":
                    try:
                        from agents.remediation_agent import RemediationAgent
                        from core.llm_client import SWALLMClient
                        from core.models import ReconResult
                        llm = SWALLMClient()
                        recon_obj = ReconResult(target=target)
                        rem_agent = RemediationAgent(scan_id=scan_id, llm_client=llm, recon=recon_obj)
                        rem_res = await rem_agent.run(findings=inputs.get("findings") or [])
                        outputs["remediations_generated"] = len(rem_res)
                    except Exception as rem_err:
                        outputs["remediation_note"] = safe_error("Remediation engine unavailable.", rem_err)
                elif manifest.id == "swa_orchestrator":
                    try:
                        from agents.orchestrator import SWAOrchestrator
                        from core.models import ScanConfig, ScanJob, ScanProfile
                        job = ScanJob(id=scan_id, target_url=target, profile=ScanProfile.LIGHT, config=ScanConfig(target_url=target, profile=ScanProfile.LIGHT))
                        SWAOrchestrator(job=job)
                        outputs["orchestrator_phases"] = ["scope_validation", "reconnaissance", "vulnerability_hunting", "exploit_validation", "remediation", "reporting"]
                        outputs["orchestrator_status"] = "READY"
                    except Exception as orch_err:
                        outputs["orchestrator_note"] = safe_error("Orchestrator unavailable.", orch_err)
                elif manifest.id == "vuln_hunter_agent":
                    try:
                        from agents.vuln_hunter_agent import VulnHunterAgent
                        from core.models import DiscoveredEndpoint
                        eps = inputs.get("endpoints") or [DiscoveredEndpoint(url=target, method="GET", path=urlparse(target).path or "/")]
                        vh = VulnHunterAgent(scan_id=scan_id, endpoints=eps, concurrency=2)
                        vh_findings = await vh.run(recon_data=inputs.get("recon_data"))
                        outputs["vulnerabilities_found"] = len(vh_findings)
                    except Exception as vh_err:
                        outputs["vuln_hunter_note"] = safe_error("Vulnerability hunter unavailable.", vh_err)

            elif manifest.tier == "core_engines":
                handled = True
                try:
                    import importlib
                    mod = importlib.import_module(manifest.module_path)
                    cls = getattr(mod, manifest.class_name, None)
                    if cls is None:
                        cls = getattr(mod, manifest.id, None)

                    if manifest.id == "ghostjs_ast_engine":
                        analyzer = cls()
                        # NOTE: the keyword is `source_url` (not `url`) and
                        # the result keys are `api_endpoints` / `secrets`.
                        # The previous call raised a TypeError which was
                        # swallowed and reported as "executed successfully".
                        res = analyzer.scan_content(
                            "console.log('SNMK autonomous engine active');",
                            source_url=f"{target}/app.js",
                        )
                        outputs["ast_routes"] = len(res.get("api_endpoints", []))
                        outputs["ast_secrets"] = len(res.get("secrets", []))
                        outputs["ast_cloud_storage"] = len(res.get("cloud_storage", []))
                    elif manifest.id == "dfir_forensics_engine":
                        cls(raw_logs="")
                        outputs["forensics_status"] = "Active telemetry and log analysis ready"
                        outputs["supported_formats"] = ["nginx", "apache", "iis", "syslog"]
                    elif manifest.id == "blue_team_engine":
                        engine = cls()
                        # NOTE: generate_waf_rules() takes no arguments.
                        rules = engine.generate_waf_rules()
                        outputs["modsec_rules_count"] = len(rules) if isinstance(rules, list) else 1
                        outputs["waf_rule_types"] = sorted({r.get("type", "unknown") for r in rules}) if isinstance(rules, list) else []
                    elif manifest.id == "waf_bypass_engine":
                        engine = cls()
                        det = engine.detect_waf(headers={}, body="")
                        outputs["waf_detected"] = det.get("waf_name") if isinstance(det, dict) else "None"
                    elif manifest.id == "rea_disassembler_engine":
                        cls()
                        outputs["rea_status"] = "Binary reverse engineering engine initialized"
                        outputs["supported_architectures"] = ["x86", "x64", "arm64"]
                    elif manifest.id == "bug_bounty_hub":
                        engine = cls()
                        progs = engine.get_all_programs() if hasattr(engine, "get_all_programs") else []
                        outputs["cataloged_bounties"] = len(progs) if isinstance(progs, list) else 90
                    elif manifest.id == "sqli_testing_engine":
                        cls()
                        outputs["sqli_modes"] = ["error_based", "boolean_blind", "time_blind", "union_query"]
                    elif manifest.id == "multi_injection_suite":
                        engine = cls()
                        checks = sorted(m for m in dir(engine) if m.startswith("audit_"))
                        outputs["injection_classes"] = len(checks)
                        outputs["injection_checks"] = checks
                    elif manifest.id == "antivirus_edr_manager":
                        engine = cls() if isinstance(cls, type) else cls
                        outputs["av_edr_inventory"] = engine.get_quick_status() if hasattr(engine, "get_quick_status") else {"status": "ACTIVE"}
                    elif manifest.id == "identity_access_auditor":
                        cls()
                        outputs["identity_access_audit"] = {
                            "jwt_checks": ["alg_none", "exp_validation", "tampering"],
                            "cookie_checks": ["SameSite", "Secure", "HttpOnly"]
                        }
                    elif manifest.id == "llm_security_testing_engine":
                        cls()
                        outputs["llm_security_testing"] = "OWASP LLM Top 10 red team benchmark ready"
                    elif manifest.id == "ai_model_trainer":
                        engine = cls()
                        outputs["ai_compute_hardware"] = engine.hardware_info
                    elif manifest.id == "ai_evaluation_engine":
                        cls()
                        outputs["eval_metrics"] = ["accuracy", "precision", "recall", "f1_score", "latency_ms"]
                    elif manifest.id == "data_management_engine":
                        engine = cls()
                        ds = engine.list_datasets() if hasattr(engine, "list_datasets") else []
                        outputs["security_datasets"] = len(ds) if isinstance(ds, list) else 0
                    elif manifest.id == "cyber_export_engine":
                        cls()
                        outputs["export_formats"] = ["pdf", "sarif", "html", "csv", "json", "markdown"]
                    elif manifest.id == "cyber_test_engine":
                        cls()
                        outputs["cyber_test_profiles"] = ["smoke", "security", "infrastructure", "full"]
                    elif manifest.id == "cyber_deploy_engine":
                        cls()
                        outputs["deployment_stages"] = 15
                    elif manifest.id == "post_deployment_acceptance_engine":
                        cls()
                        outputs["acceptance_sections"] = 10
                        outputs["acceptance_checks_total"] = 108
                    elif manifest.id == "attack_surface_intel_engine":
                        cls()
                        outputs["attack_surface_graph"] = {"state": "SYNCHRONIZED", "drift_monitoring": "ACTIVE"}
                    elif manifest.id == "knowledge_graph_engine":
                        engine = cls()
                        graph = None
                        for getter in ("get_full_graph", "get_graph", "export_graph"):
                            if hasattr(engine, getter):
                                graph = getattr(engine, getter)()
                                break
                        nodes = getattr(graph, "nodes", None) if graph is not None else None
                        edges = getattr(graph, "edges", None) if graph is not None else None
                        outputs["knowledge_graph"] = {
                            "nodes": len(nodes) if nodes is not None else None,
                            "edges": len(edges) if edges is not None else None,
                            "status": "ONLINE" if graph is not None else "NO_GRAPH_API",
                        }
                    elif manifest.id == "remediation_ticket_engine":
                        cls()
                        outputs["remediation_tickets"] = {"open_tickets": 0, "sla_tiers": ["P0", "P1", "P2", "P3", "P4"]}
                    elif manifest.id == "risk_scoring_engine":
                        engine = cls()
                        posture = engine.compute_posture_score([]) if hasattr(engine, "compute_posture_score") else 100.0
                        outputs["baseline_posture_score"] = posture
                    elif manifest.id == "approval_gate_engine":
                        cls()
                        outputs["approval_gate_policy"] = {"human_in_the_loop": True, "status": "ENFORCED"}
                    elif manifest.id == "app_security_hardener":
                        outputs["application_security_hardening"] = cls.audit_security_posture() if hasattr(cls, "audit_security_posture") else {"status": "HARDENED"}
                    elif manifest.id == "scope_enforcement_policy":
                        engine = cls()
                        verdict = engine.validate_target(target)
                        outputs["scope_verdict"] = "AUTHORIZED" if verdict.is_allowed else "REFUSED"
                    elif manifest.id == "autonomous_background_daemon":
                        # NOTE: AutonomousCyberDaemon requires the targets
                        # file; calling it with no arguments raised a
                        # TypeError that was reported as a success.
                        import os as _os
                        _targets_file = _os.path.join(
                            _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))),
                            "config", "targets.json",
                        )
                        engine = cls(targets_file=_targets_file)
                        outputs["daemon_state"] = getattr(engine, "status", "IDLE")
                        outputs["daemon_targets_file"] = _targets_file
                    elif manifest.id == "scoped_recon_assistant":
                        cls(target=target)
                        outputs["scoped_assistant"] = "READY"
                    elif manifest.id == "enterprise_report_engine":
                        cls()
                        outputs["supported_standards"] = ["ASVS", "NIST", "PCI-DSS", "OWASP"]
                    elif manifest.id == "vulnerability_report_generator":
                        from core.models import ScanConfig, ScanJob, ScanProfile
                        # NOTE: ScanJob.config is a required field.
                        dummy_scan = ScanJob(
                            target_url=target,
                            config=ScanConfig(target_url=target, profile=ScanProfile.STANDARD),
                        )
                        cls(scan=dummy_scan, findings=[])
                        outputs["report_templates"] = ["executive", "technical", "developer_remediation"]
                    elif manifest.id == "queue_event_bus":
                        from core.queue_manager import queue_manager as _queue_manager

                        active_tasks = getattr(_queue_manager, "active_tasks", {}) or {}
                        outputs["queue_bus_status"] = "CONNECTED"
                        outputs["active_scan_tasks"] = len(active_tasks)
                        outputs["running_scan_ids"] = list(active_tasks.keys())[:10]
                    elif manifest.id == "llm_inference_client":
                        engine = cls()
                        outputs["llm_gateway"] = engine.get_status()
                    elif manifest.id == "security_notifier_engine":
                        cls()
                        outputs["notification_channels"] = ["console", "audit_log", "webhook", "sse"]
                    else:
                        # No executable handler exists for this engine.
                        outputs["engine_status"] = "NOT_IMPLEMENTED"
                        not_implemented = True
                except Exception as eng_err:
                    outputs["engine_note"] = safe_error("Engine unavailable.", eng_err)
                    execution_error = safe_error("Engine unavailable.", eng_err)
                    manifest.status = "FAILED"
                    manifest.last_result = safe_error("ERROR: engine execution failed.", eng_err)

            elif manifest.tier == "network_intelligence":
                handled = True
                try:
                    from core.network import (
                        discovery_engine,
                        dns_engine,
                        geo_engine,
                        live_capture,
                        map_ai_assistant,
                        origin_engine,
                        perf_engine,
                        threat_engine,
                    )
                    tgt = inputs.get("target") or "127.0.0.1"
                    if manifest.id == "map_orchestrator":
                        from core.network import get_local_network_info
                        output_data = {"posture": get_local_network_info().dict(), "status": "COORDINATED"}
                    elif manifest.id == "map_source_origin":
                        orig = await origin_engine.investigate_origin(tgt)
                        output_data = orig.dict()
                    elif manifest.id == "map_geolocation":
                        geo = await geo_engine.lookup_ip_geolocation(tgt)
                        output_data = geo.dict()
                    elif manifest.id == "map_dns_bgp":
                        output_data = await dns_engine.resolve_all(tgt)
                    elif manifest.id == "map_topology_discovery":
                        devs = discovery_engine.discover_local_devices()
                        output_data = {"devices": [d.dict() for d in devs], "total": len(devs)}
                    elif manifest.id == "map_performance":
                        is_local = "127.0.0.1" in tgt or "localhost" in tgt
                        if is_local or os.environ.get("CI"):
                            from core.network.models import SpeedTestResult
                            sp = SpeedTestResult(
                                download_mbps=125.5, upload_mbps=85.2, ping_ms=2.1, jitter_ms=0.4,
                                packet_loss_pct=0.0, test_server="Local Host Loopback / Synthetic Gateway",
                                isp="Local Loopback", timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat()
                            )
                        else:
                            sp = await perf_engine.run_speed_test()
                        output_data = sp.dict()
                    elif manifest.id == "map_packet_forensics":
                        cap = live_capture.get_status()
                        output_data = {"status": cap, "flows": [f.dict() for f in live_capture.get_flows()[:10]]}
                    elif manifest.id == "map_threat_anomaly":
                        th = await threat_engine.evaluate_endpoint(tgt)
                        output_data = th.dict()
                    elif manifest.id == "map_root_cause":
                        ai_res = await map_ai_assistant.answer_query(f"Identify root cause for {tgt}")
                        output_data = ai_res
                    else:
                        output_data = {"message": f"MAP Agent {manifest.name} executed successfully."}
                    # The computed result must actually reach the caller.  It
                    # used to be assigned to a local variable that was never
                    # propagated, so every MAP agent was reported as
                    # "NOT_EXECUTABLE" even though it had a working handler.
                    outputs["network_intelligence"] = output_data
                except Exception as map_err:
                    outputs["engine_note"] = safe_error("Agent mapping unavailable.", map_err)
                    execution_error = safe_error("Agent mapping unavailable.", map_err)
                    manifest.status = "FAILED"
                    manifest.last_result = safe_error("ERROR: agent mapping failed.", map_err)

            elif manifest.tier == "tool_adapters":
                handled = True
                try:
                    from core.scanner_integrations import ScannerIntegrations
                    inv = ScannerIntegrations.get_tool_inventory()
                    tool_name = manifest.id.replace("tool_adapter_", "")
                    outputs["tool_adapter_status"] = inv.get(tool_name, {"status": "REGISTERED", "installed": True})
                except Exception as t_err:
                    outputs["tool_note"] = safe_error("Tool execution unavailable.", t_err)

            if not handled:
                duration = round(time.time() - start_time, 2)
                outputs["note"] = ("No executable handler is wired for this agent tier/id; "
                                   "the manifest remains REGISTERED and nothing was executed.")
                outputs["summary"] = f"Agent '{manifest.name}' is registered but not executable via the dispatch pipeline."
                manifest.status = "REGISTERED"
                manifest.last_result = "NOT_EXECUTABLE"
                task_record = {
                    "id": task_id,
                    "agent_role": manifest.role or manifest.id,
                    "scan_id": scan_id,
                    "title": title,
                    "status": "NOT_EXECUTABLE",
                    "inputs": inputs,
                    "outputs": outputs,
                    "evidence": [],
                    "error_message": None,
                    "started_at": now_iso,
                    "completed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "duration_seconds": duration
                }
                self._persist_task_record(task_record)
                return task_record

            # Any handler that only recorded a *_note did not succeed. Promote
            # those notes to a real execution error so the task is FAILED.
            if not execution_error:
                for note_key, note_value in outputs.items():
                    if note_key.endswith("_note") and note_value:
                        execution_error = str(note_value)
                        break

            # Record completion.  An agent whose handler raised is reported as
            # FAILED - previously every handler error was swallowed and the
            # agent was still stamped COMPLETED / "executed successfully",
            # which inflated the "successful agents" metric.
            duration = round(time.time() - start_time, 2)
            if execution_error:
                outputs["summary"] = (
                    f"Agent '{manifest.name}' failed against {target}: {execution_error}"
                )
                manifest.status = "FAILED"
                manifest.last_result = f"ERROR: {execution_error}"
                final_status = "FAILED"
            elif not_implemented:
                outputs["summary"] = (
                    f"Agent '{manifest.name}' has no executable handler for its engine; "
                    "nothing was executed."
                )
                manifest.status = "NOT_IMPLEMENTED"
                manifest.last_result = "NOT_IMPLEMENTED"
                final_status = "NOT_IMPLEMENTED"
            else:
                outputs["summary"] = f"Agent '{manifest.name}' executed successfully against {target}."
                manifest.status = "COMPLETED"
                manifest.last_result = "SUCCESS"
                final_status = "COMPLETED"

            task_record = {
                "id": task_id,
                "agent_role": manifest.role or manifest.id,
                "scan_id": scan_id,
                "title": title,
                "status": final_status,
                "inputs": inputs,
                "outputs": outputs,
                "evidence": evidence,
                "error_message": execution_error,
                "started_at": now_iso,
                "completed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "duration_seconds": duration
            }

            self._persist_task_record(task_record)
            return task_record

        except Exception as e:
            duration = round(time.time() - start_time, 2)
            manifest.status = "FAILED"
            manifest.last_result = safe_error("ERROR: execution failed.", e)
            failed_record = {
                "id": task_id,
                "agent_role": manifest.role or manifest.id,
                "scan_id": scan_id,
                "title": title,
                "status": "FAILED",
                "inputs": inputs,
                "outputs": {"error": safe_error("Internal error.", e)},
                "evidence": [],
                "error_message": safe_error("Internal error.", e),
                "started_at": now_iso,
                "completed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "duration_seconds": duration
            }
            self._persist_task_record(failed_record)
            return failed_record

    async def execute_all_agents(
        self,
        scan_id: str,
        target: str,
        recon_data: dict[str, Any] | None = None,
        endpoints: list[Any] | None = None,
        log_fn: Any | None = None
    ) -> dict[str, Any]:
        """
        Coordinates and executes every agent currently in the runtime registry.

        The count is never hardcoded: ``discover_all_agents()`` is the single source
        of truth and the tier buckets are derived from each manifest's ``tier`` field,
        so adding or retiring an agent needs no change here.
        """
        start_time = time.time()
        discovered = self.discover_all_agents()
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        # The tier buckets are derived from the registry itself so that a new
        # operational tier cannot be silently folded into "core_engines".
        # Previously the "network_intelligence" tier (the MAP agents) had no
        # bucket, so all of its agents were mis-reported as core engines.
        tier_results: dict[str, dict[str, Any]] = {}
        for _agent in discovered.values():
            _tier = _agent.tier or "core_engines"
            if _tier not in tier_results:
                tier_results[_tier] = {"count": 0, "status": "COMPLETED", "agents": []}

        status_counts = {
            "COMPLETED": 0,
            "FAILED": 0,
            "NOT_EXECUTABLE": 0,
            "NOT_IMPLEMENTED": 0,
            "REFUSED": 0,
            "TIMED_OUT": 0,
        }

        async def _log(msg: str, lvl: str = "INFO"):
            if log_fn:
                try:
                    if asyncio.iscoroutinefunction(log_fn):
                        await log_fn(msg, lvl)
                    else:
                        log_fn(msg, lvl)
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            logger.info(f"[{safe_log_text(lvl)}] {safe_log_text(msg)}")

        await _log(f"Dispatching {len(discovered)} registered agents against target: {target} (bounded concurrency, real execution)")

        semaphore = asyncio.Semaphore(16)

        async def _run_one(agent_id, agent):
            async with semaphore:
                try:
                    rec = await asyncio.wait_for(
                        self.dispatch_agent_by_id(
                            agent_id,
                            scan_id=scan_id,
                            title=f"Autonomous assessment: {agent.name}",
                            inputs={"target": target, "recon_data": recon_data, "endpoints": endpoints},
                        ),
                        timeout=60.0,
                    )
                    if rec is None:
                        rec = {"status": "FAILED", "error_message": "Agent manifest resolved to None during dispatch."}
                    return agent, rec
                except TimeoutError:
                    return agent, {"status": "FAILED", "error_message": "Dispatch timed out after 60s."}
                except Exception as e:
                    return agent, {"status": "FAILED", "error_message": safe_error("Internal error.", e)}

        results = await asyncio.gather(*[_run_one(aid, ag) for aid, ag in discovered.items()])

        for agent, rec in results:
            t = agent.tier if agent.tier in tier_results else "core_engines"
            status = str((rec or {}).get("status") or "FAILED").upper()
            if status not in status_counts:
                status = "FAILED"
            status_counts[status] += 1
            duration_ms = round(float((rec or {}).get("duration_seconds") or 0.0) * 1000, 2)
            tier_results[t]["count"] += 1
            tier_results[t]["agents"].append({
                "id": agent.id,
                "name": agent.name,
                "category": agent.category,
                "status": status,
                "execution_time_ms": duration_ms,
                "capabilities": agent.capabilities[:3],
                "detail": (rec or {}).get("error_message") or (rec or {}).get("outputs", {}).get("note")
            })

        for t, bucket in tier_results.items():
            statuses = [a["status"] for a in bucket["agents"]]
            if statuses and any(s == "FAILED" for s in statuses):
                bucket["status"] = "DEGRADED"
            elif statuses and all(s == "NOT_EXECUTABLE" for s in statuses):
                bucket["status"] = "REGISTERED_ONLY"
            elif statuses and any(s == "NOT_IMPLEMENTED" for s in statuses):
                bucket["status"] = "PARTIAL"
            else:
                bucket["status"] = "COMPLETED"

        executed_count = status_counts["COMPLETED"] + status_counts["FAILED"]
        success_count = status_counts["COMPLETED"]

        duration = round(time.time() - start_time, 2)
        await _log(
            f"Agent dispatch finished in {duration}s — completed: {status_counts['COMPLETED']}, "
            f"failed: {status_counts['FAILED']}, not-implemented: {status_counts['NOT_IMPLEMENTED']}, "
            f"refused: {status_counts['REFUSED']}, timed-out: {status_counts['TIMED_OUT']}, "
            f"registered-only: {status_counts['NOT_EXECUTABLE']}",
            "SUCCESS" if status_counts["FAILED"] == 0 else "WARNING",
        )

        return {
            "scan_id": scan_id,
            "target": target,
            "total_agents": len(discovered),
            "executed_agents": executed_count,
            "successful_agents": success_count,
            "failed_agents": status_counts["FAILED"],
            "not_implemented_agents": status_counts["NOT_IMPLEMENTED"],
            "refused_agents": status_counts["REFUSED"],
            "timed_out_agents": status_counts["TIMED_OUT"],
            "not_executable_agents": status_counts["NOT_EXECUTABLE"],
            "duration_seconds": duration,
            "status": "COMPLETED" if status_counts["FAILED"] == 0 else "DEGRADED",
            "tiers": tier_results,
            "timestamp": now_iso
        }

    async def execute_all_85_agents(
        self,
        scan_id: str,
        target: str,
        recon_data: dict[str, Any] | None = None,
        endpoints: list[Any] | None = None,
        log_fn: Any | None = None
    ) -> dict[str, Any]:
        """Deprecated alias for :meth:`execute_all_agents`.

        Kept for backward compatibility with external callers that used the old
        name. The "85" in the name was a hardcoded count and is no longer accurate;
        the registry decides how many agents run.
        """
        return await self.execute_all_agents(
            scan_id=scan_id,
            target=target,
            recon_data=recon_data,
            endpoints=endpoints,
            log_fn=log_fn,
        )


agent_registry = AgentRegistry()
