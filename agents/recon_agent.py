"""
SWA AI Reconnaissance Agent
Autonomous OSINT, DNS analysis, Port Scanning, Tech Stack Fingerprinting,
SSL Inspection, and Sensitive Asset Discovery.
"""

import logging
import asyncio
import re
import socket
from urllib.parse import urlparse

import httpx

from core.database import db
from core.models import LogEvent, ReconResult, Severity, VulnerabilityFinding
from core.queue_manager import queue_manager

from core import tls_policy

COMMON_PORTS = [80, 443, 8080, 8443, 3000, 5000, 8000, 8888, 22, 21, 25, 53, 110, 143, 993, 995, 3306, 5432, 6379, 9000, 9200, 27017]

COMMON_SUBDOMAINS = [
    "api", "dev", "staging", "test", "admin", "app", "portal", "mail",
    "auth", "vpn", "corp", "cdn", "stage", "beta", "status", "dashboard",
    "internal", "demo", "gateway", "backend", "docs", "prod", "uat", "qa",
    "m", "static", "assets", "cloud", "sso", "login", "secure", "monitor"
]

SENSITIVE_PATHS = [
    ("/.env", "Environment Variables Disclosure", Severity.CRITICAL, "DB_PASS|SECRET|AWS_|KEY=|TOKEN="),
    ("/.env.local", "Local Environment Configuration Exposure", Severity.CRITICAL, "DB_PASS|SECRET|KEY=|TOKEN="),
    ("/.env.production", "Production Environment Configuration Exposure", Severity.CRITICAL, "DB_PASS|SECRET|KEY=|TOKEN="),
    ("/.git/HEAD", "Exposed Git Repository", Severity.HIGH, "ref: refs/"),
    ("/robots.txt", "Robots.txt Information Disclosure", Severity.INFO, "User-agent:|Disallow:"),
    ("/sitemap.xml", "Sitemap Asset Mapping", Severity.INFO, "<urlset|<sitemapindex"),
    ("/openapi.json", "Exposed OpenAPI Specification", Severity.LOW, "openapi|swagger|paths"),
    ("/swagger.json", "Exposed Swagger Specification", Severity.LOW, "swagger|paths"),
    ("/api-docs", "API Documentation Discovered", Severity.INFO, "swagger|redoc|api"),
    ("/.well-known/security.txt", "Security Policy txt Discovered", Severity.INFO, "Contact:"),
    ("/server-status", "Apache Server-Status Exposure", Severity.MEDIUM, "Apache Server Status"),
    ("/actuator/health", "Spring Boot Actuator Exposure", Severity.MEDIUM, "UP|status"),
    ("/config.json", "Sensitive Configuration Exposure", Severity.HIGH, "{"),
    ("/docker-compose.yml", "Exposed Docker Compose Configuration", Severity.HIGH, "version:|services:|image:"),
    ("/Dockerfile", "Exposed Dockerfile Container Spec", Severity.MEDIUM, "FROM |WORKDIR|EXPOSE"),
    ("/package.json", "Exposed Node.js Package Manifest", Severity.LOW, "\"name\":|\"dependencies\":"),
    ("/backup.sql", "Exposed Database SQL Dump", Severity.CRITICAL, "CREATE TABLE|INSERT INTO"),
]

TECH_SIGNATURES = {
    "Nginx": [r"nginx", r"Server:.*nginx"],
    "Apache": [r"Apache", r"Server:.*Apache"],
    "Cloudflare": [r"cloudflare", r"cf-ray", r"__cfduid"],
    "Next.js": [r"/_next/", r"__NEXT_DATA__", r"x-powered-by:.*Next\.js"],
    "React": [r"react", r"react-dom", r"data-reactroot"],
    "Vue.js": [r"vue", r"data-v-"],
    "WordPress": [r"wp-content", r"wp-includes", r"xmlrpc.php"],
    "Django": [r"csrftoken", r"django"],
    "Laravel": [r"laravel_session", r"XSRF-TOKEN"],
    "Express.js": [r"X-Powered-By:.*Express"],
    "FastAPI": [r"FastAPI", r"/docs#/default/"],
    "PHP": [r"PHPSESSID", r"X-Powered-By:.*PHP"],
    "ASP.NET": [r"ASP\.NET", r"ASPSESSIONID", r"__VIEWSTATE"],
    "Node.js": [r"Node\.js", r"express", r"sails\.js"],
    "TailwindCSS": [r"tailwindcss", r"class=\".*flex.*grid.*\""],
    "Bootstrap": [r"bootstrap(?:\.min)?\.css", r"class=\".*container.*row.*col.*\""],
    "jQuery": [r"jquery(?:\.min)?\.js", r"jQuery\s*v?\d"],
    "Gunicorn": [r"Server:.*gunicorn"],
    "Uvicorn": [r"Server:.*uvicorn"],
    "Caddy": [r"Server:.*caddy"],
    "Ruby on Rails": [r"X-Rack-Cache", r"_rails_session", r"csrf-param.*authenticity_token"],
    "Spring Boot": [r"whitelabel error page", r"X-Application-Context"],
    "AWS CloudFront": [r"cloudfront", r"X-Amz-Cf-Id", r"Via:.*CloudFront"],
    "Vercel": [r"x-vercel-id", r"Vercel"],
}

class ReconAgent:
    def __init__(self, scan_id: str, target_url: str, timeout: int = 10):
        self.scan_id = scan_id
        self.raw_target = target_url
        self.timeout = timeout
        self.parsed = self._normalize_url(target_url)
        self.domain = self.parsed.hostname or target_url
        self.base_url = f"{self.parsed.scheme}://{self.parsed.netloc}"
        self.takeover_findings: list[VulnerabilityFinding] = []
        self.recon_findings: list[VulnerabilityFinding] = []

    def _normalize_url(self, target: str):
        clean_target = (target or "").strip()
        if not clean_target.startswith(("http://", "https://")):
            t_lower = clean_target.lower()
            if (
                any(h in t_lower for h in ["127.0.0.1", "localhost", "0.0.0.0", "[::1]"])  # nosec B104 - hostname comparison, not a bind address
                or any(t_lower.startswith(p) for p in ["192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31."])
            ):
                clean_target = f"http://{clean_target}"
            else:
                clean_target = f"https://{clean_target}"
        parsed = urlparse(clean_target)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid target URL for reconnaissance: {target}")
        return parsed

    async def log(self, message: str, level: str = "INFO"):
        event = LogEvent(scan_id=self.scan_id, agent="ReconAgent", level=level, message=message)
        await queue_manager.emit_log(event)

    async def run(self) -> ReconResult:
        await self.log(f"Starting autonomous reconnaissance on target: {self.base_url} [High-Speed Concurrent Engine]", "INFO")
        
        recon = ReconResult(target=self.base_url)

        # 1. DNS & IP resolution first (needed for connection routing)
        await self.resolve_dns(recon)

        # 2. Port scan & subdomain enumeration first to discover open services
        await asyncio.gather(
            self.enumerate_subdomains(recon),
            self.scan_ports(recon),
            return_exceptions=True
        )

        # 3. HTTP inspection & tech stack (uses protocol fallback and open port awareness)
        await self.inspect_http_and_tech(recon)

        # 4. Sensitive path discovery and SSL inspection on confirmed active target
        sensitive_tasks = [self.discover_sensitive_paths(recon)]
        if self.parsed.scheme == "https":
            sensitive_tasks.append(self.inspect_ssl(recon))
        await asyncio.gather(*sensitive_tasks, return_exceptions=True)

        await self.log(f"Reconnaissance phase completed successfully. Discovered {len(recon.subdomains)} subdomains, {len(recon.open_ports)} open ports.", "SUCCESS")
        return recon

    async def resolve_dns(self, recon: ReconResult):
        await self.log(f"Resolving DNS records for {self.domain}...", "INFO")
        try:
            loop = asyncio.get_running_loop()
            addr_info = await loop.getaddrinfo(self.domain, None)
            ips = list(set([item[4][0] for item in addr_info if item[4]]))
            recon.ip_addresses = ips
            recon.dns_records["A"] = ips
            await self.log(f"DNS resolved IPs: {', '.join(ips)}", "SUCCESS")
        except Exception as e:
            await self.log(f"DNS resolution notice: {e!s}", "WARN")

    async def enumerate_subdomains(self, recon: ReconResult):
        # Do not enumerate public subdomains if target is an IP address or local/loopback host
        dom = (self.domain or "").strip().lower()
        if (
            not dom
            or dom in ("localhost", "127.0.0.1", "::1")
            or dom.endswith((".local", ".internal", ".localhost"))
            or ":" in dom
            or re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", dom)
        ):
            await self.log(f"Skipping public subdomain enumeration for local/IP target '{dom}'.", "INFO")
            return

        from agents.amass_engine import AmassSubdomainEngine
        amass_engine = AmassSubdomainEngine(
            scan_id=self.scan_id,
            base_domain=self.domain,
            concurrency=16,
            timeout=self.timeout
        )
        subdomain_details, takeovers = await amass_engine.run()
        recon.subdomains = subdomain_details
        recon.subdomain_metrics = getattr(amass_engine, "metrics", {
            "discovered": len(subdomain_details),
            "resolved": sum(1 for s in subdomain_details if s.get("dns_confirmed")),
            "wildcard_filtered": getattr(amass_engine, "wildcard_filtered_count", 0),
            "failed_resolution": sum(1 for s in subdomain_details if s.get("validation_status") == "unresolved"),
            "live_http": sum(1 for s in subdomain_details if s.get("status")),
            "live_count": sum(1 for s in subdomain_details if s.get("status"))
        })
        self.takeover_findings.extend(takeovers)
        await self.log(f"OWASP Amass discovery complete. Found {len(subdomain_details)} active subdomains ({recon.subdomain_metrics.get('resolved', 0)} resolved, {recon.subdomain_metrics.get('live_count', 0)} live).", "SUCCESS")

    async def scan_ports(self, recon: ReconResult):
        await self.log(f"Probing standard TCP ports on {self.domain}...", "INFO")
        
        # 1. High-Performance C++ Native Engine Check
        try:
            from core.native_scanner import native_scanner
            if native_scanner.is_available:
                native_ports = await native_scanner.scan_ports(self.domain, timeout_ms=350, threads=64)
                if native_ports:
                    recon.open_ports = native_ports
                    port_list = [str(p["port"]) for p in native_ports]
                    await self.log(
                        f"C++ Native High-Speed Engine scanned ports in <300ms. Open ports: {', '.join(port_list) if port_list else 'None'}",
                        "SUCCESS"
                    )
                    return
        except Exception as e:
            await self.log(f"Native C++ port scan fallback to async sockets: {e}", "WARN")

        # 2. Python Async Socket Fallback
        open_ports = []

        async def check_port(port: int):
            try:
                conn = asyncio.open_connection(self.domain, port)
                _, writer = await asyncio.wait_for(conn, timeout=1.2)
                writer.close()
                await writer.wait_closed()
                service_map = {
                    80: "http", 443: "https", 8080: "http-proxy", 8443: "https-alt",
                    3000: "node-app", 5000: "flask-app", 8000: "fastapi-app", 8888: "jupyter-app",
                    22: "ssh", 21: "ftp", 25: "smtp", 53: "dns", 110: "pop3", 143: "imap",
                    993: "imaps", 995: "pop3s", 3306: "mysql", 5432: "postgresql",
                    6379: "redis", 9000: "sonar/fastcgi", 9200: "elasticsearch", 27017: "mongodb",
                }
                service = service_map.get(port, "service")
                return {"port": port, "state": "open", "service": service}
            except Exception:
                return None

        tasks = [check_port(p) for p in COMMON_PORTS]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, dict) and r:
                open_ports.append(r)

        recon.open_ports = open_ports
        port_list = [str(p["port"]) for p in open_ports]
        await self.log(f"Port scan completed. Open ports detected: {', '.join(port_list) if port_list else 'None'}", "INFO")

    async def inspect_http_and_tech(self, recon: ReconResult):
        await self.log("Analyzing HTTP headers, security policies, and tech signatures...", "INFO")
        try:
            from core.cyber_tools import _validate_safe_target_url
            from core.scope_policy import scope_policy
            allow_lab = scope_policy.is_lab_authorized(self.base_url) or scope_policy.is_lab_target(self.base_url)
            safe_target = _validate_safe_target_url(self.base_url, allow_lab=allow_lab)
            if not safe_target:
                await self.log("Target host is invalid or points to restricted address space; skipping external HTTP inspection.", "WARN")
                return

            candidate_urls = [safe_target]
            if safe_target.startswith("https://"):
                candidate_urls.append(safe_target.replace("https://", "http://", 1))
            elif safe_target.startswith("http://"):
                candidate_urls.append(safe_target.replace("http://", "https://", 1))

            # Also check if any alternative HTTP ports were discovered open during port scanning
            open_port_nums = [p["port"] for p in getattr(recon, "open_ports", []) if isinstance(p, dict)]
            for p in open_port_nums:
                if p in (80, 8080, 8000, 3000, 5000, 8443, 8001):
                    proto = "https" if p in (443, 8443) else "http"
                    alt_url = f"{proto}://{self.domain}:{p}"
                    alt_safe = _validate_safe_target_url(alt_url, allow_lab=allow_lab)
                    if alt_safe and alt_safe not in candidate_urls:
                        candidate_urls.append(alt_safe)

            resp = None
            working_url = None
            async with httpx.AsyncClient(**tls_policy.client_kwargs(timeout=self.timeout, follow_redirects=False)) as client:
                for test_url in candidate_urls:
                    validated_url = _validate_safe_target_url(test_url, allow_lab=allow_lab)
                    if not validated_url:
                        continue
                    try:
                        r = await client.get(validated_url)
                        resp = r
                        working_url = validated_url
                        break
                    except Exception:
                        continue

            if not resp or not working_url:
                await self.log("HTTP inspection note: Target host did not respond on HTTP/HTTPS", "WARN")
                return

            if working_url != self.base_url:
                await self.log(f"Protocol auto-fallback: switched active target from {self.base_url} to responsive service at {working_url}", "SUCCESS")
                self.base_url = working_url
                recon.target = working_url
                self.parsed = urlparse(working_url)

            # Security Headers Check
                headers = dict(resp.headers)
                sec_headers = {
                    "Strict-Transport-Security": headers.get("strict-transport-security"),
                    "Content-Security-Policy": headers.get("content-security-policy"),
                    "X-Frame-Options": headers.get("x-frame-options"),
                    "X-Content-Type-Options": headers.get("x-content-type-options"),
                    "Referrer-Policy": headers.get("referrer-policy"),
                    "Permissions-Policy": headers.get("permissions-policy")
                }
                recon.security_headers = {k: v for k, v in sec_headers.items() if v}

                # Evaluate Missing Critical Headers
                missing = [k for k, v in sec_headers.items() if not v]
                if missing:
                    await self.log(f"Missing security headers: {', '.join(missing[:3])}", "WARN")
                    finding = VulnerabilityFinding(
                        scan_id=self.scan_id,
                        title=f"Missing Critical Security Headers ({', '.join(missing[:2])})",
                        severity=Severity.LOW,
                        cvss_score=4.3,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
                        cwe_id="CWE-693",
                        owasp_category="A05:2021-Security Misconfiguration",
                        endpoint=self.base_url,
                        method="GET",
                        description=f"The application does not enforce important defensive HTTP response headers: {', '.join(missing)}.",
                        poc_curl=f"curl -I '{self.base_url}'",
                        poc_explanation="Inspecting the HTTP response headers shows these security directives are omitted.",
                        request_evidence=f"GET {self.base_url} HTTP/1.1",
                        response_evidence="\n".join([f"{k}: {v}" for k, v in headers.items()]),
                        remediation_advice="Configure standard security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options) in reverse proxy or web server.",
                        remediation_patch="add_header X-Content-Type-Options 'nosniff' always;\nadd_header X-Frame-Options 'SAMEORIGIN' always;\nadd_header Strict-Transport-Security 'max-age=31536000; includeSubDomains' always;"
                    )
                    self.recon_findings.append(finding)
                    try:
                        db.save_finding(finding)
                    except Exception:
                        logging.getLogger(__name__).debug("Suppressed finding persistence notice", exc_info=True)
                    await queue_manager.emit_finding(finding)

                # Tech Stack Detection
                raw_content = resp.text
                detected_tech = []
                for tech, sigs in TECH_SIGNATURES.items():
                    found = False
                    for sig in sigs:
                        if re.search(sig, raw_content, re.IGNORECASE) or any(re.search(sig, f"{k}: {v}", re.IGNORECASE) for k, v in headers.items()):
                            found = True
                            break
                    if found:
                        detected_tech.append({"technology": tech, "category": "Framework/Server"})
                
                recon.technologies = detected_tech
                tech_names = [t["technology"] for t in detected_tech]
                await self.log(f"Fingerprinted technologies: {', '.join(tech_names) if tech_names else 'Generic / Obfuscated'}", "SUCCESS")

        except Exception as e:
            await self.log(f"HTTP inspection notice: {e!s}", "WARN")

    async def inspect_ssl(self, recon: ReconResult):
        try:
            loop = asyncio.get_running_loop()

            def get_cert():
                # Certificate *inspection*: the peer is reached without
                # validation so that a broken certificate can be read at all
                # (see core/tls_policy.py).  The certificate is therefore
                # observed, not trusted -- the log message below says so.
                ctx = tls_policy.inspection_context()
                with socket.create_connection((self.domain, 443), timeout=3.0) as sock:
                    with ctx.wrap_socket(sock, server_hostname=self.domain) as ssock:
                        return ssock.getpeercert(binary_form=False)

            cert = await loop.run_in_executor(None, get_cert)
            if cert:
                recon.ssl_info = {
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "valid_until": cert.get("notAfter")
                }
                await self.log(
                    "SSL/TLS certificate observed (not chain-verified).",
                    "INFO"
                )
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

    async def discover_sensitive_paths(self, recon: ReconResult):
        await self.log("Scanning for sensitive files, backups, and config disclosures (Concurrent)...", "INFO")
        discovered = []
        sem = asyncio.Semaphore(10)

        limits = httpx.Limits(max_keepalive_connections=15, max_connections=25)
        async with httpx.AsyncClient(**tls_policy.client_kwargs(timeout=3.5, follow_redirects=False, limits=limits)) as client:
            async def probe_single_path(path: str, title: str, severity: Severity, pattern: str):
                url = f"{self.base_url}{path}"
                async with sem:
                    try:
                        resp = await client.get(url)
                        # Zero False Positive: Strict 200 check with signature validation
                        if resp.status_code == 200 and re.search(pattern, resp.text, re.IGNORECASE):
                            discovered.append({"path": path, "url": url, "status": 200, "title": title})
                            await self.log(f"Discovered: {path} ({title})", "FINDING")

                            finding = VulnerabilityFinding(
                                scan_id=self.scan_id,
                                title=title,
                                severity=severity,
                                cvss_score=8.5 if severity == Severity.CRITICAL else (7.2 if severity == Severity.HIGH else 5.0),
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                cwe_id="CWE-200",
                                owasp_category="A01:2021-Broken Access Control",
                                endpoint=url,
                                method="GET",
                                description=f"Publicly accessible sensitive asset found at {path}. Exposing this file may lead to credential theft or architecture exposure.",
                                poc_curl=f"curl -i -s -k '{url}'",
                                poc_explanation=f"A direct GET request to {url} returns HTTP 200 OK with sensitive contents matching `{pattern}`.",
                                request_evidence=f"GET {path} HTTP/1.1\nHost: {self.domain}",
                                response_evidence=resp.text[:600],
                                remediation_advice=f"Block public access to {path} in web server rules and never commit secrets to production web roots.",
                                remediation_patch=f"# Nginx rule:\nlocation = {path} {{\n    deny all;\n    return 404;\n}}"
                            )
                            self.recon_findings.append(finding)
                            try:
                                db.save_finding(finding)
                            except Exception:
                                logging.getLogger(__name__).debug("Suppressed finding persistence notice", exc_info=True)
                            await queue_manager.emit_finding(finding)
                    except Exception:
                        logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

            tasks = [probe_single_path(p, t, s, pat) for p, t, s, pat in SENSITIVE_PATHS]
            await asyncio.gather(*tasks, return_exceptions=True)

        recon.sensitive_files = discovered
