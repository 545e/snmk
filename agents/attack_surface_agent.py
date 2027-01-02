"""
SWA AI Attack Surface & API Discovery Agent
Crawls target web application, extracts HTML forms, links, script endpoints,
and discovers REST/GraphQL/OpenAPI endpoints for vulnerability probing.
"""

import logging
import asyncio
from urllib.parse import parse_qs, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from core.database import db
from core.js_intelligence import GhostJsAnalyzer
from core.models import DiscoveredEndpoint, LogEvent, Severity, VulnerabilityFinding
from core.queue_manager import queue_manager

from core import tls_policy

COMMON_API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/graphql", "/auth/login",
    "/api/users", "/api/search", "/api/data", "/api/items",
    "/api/config", "/api/upload", "/api/status", "/v1/auth"
]

class AttackSurfaceAgent:
    def __init__(self, scan_id: str, base_url: str, max_depth: int = 2, concurrency: int = 5):
        self.scan_id = scan_id
        self.base_url = base_url
        self.max_depth = max_depth
        self.concurrency = concurrency
        self.parsed_base = urlparse(base_url)
        self.visited_urls: set[str] = set()
        self.endpoints: dict[str, DiscoveredEndpoint] = {}
        self.js_analyzer = GhostJsAnalyzer(concurrency=self.concurrency)

    async def log(self, message: str, level: str = "INFO"):
        event = LogEvent(scan_id=self.scan_id, agent="AttackSurfaceAgent", level=level, message=message)
        await queue_manager.emit_log(event)

    async def run(self) -> list[DiscoveredEndpoint]:
        await self.log(f"Mapping attack surface and API routes starting from {self.base_url}...", "INFO")
        
        from core.cyber_tools import _validate_safe_target_url
        from core.scope_policy import scope_policy
        allow_lab = scope_policy.is_lab_authorized(self.base_url) or scope_policy.is_lab_target(self.base_url)
        safe_base = _validate_safe_target_url(self.base_url, allow_lab=allow_lab)
        if not safe_base:
            await self.log("Target host is invalid or points to restricted address space; skipping attack surface crawl.", "WARN")
            return []

        # 1. Crawl seed URL
        limits = httpx.Limits(max_keepalive_connections=20, max_connections=40)
        async with httpx.AsyncClient(**tls_policy.client_kwargs(timeout=4.0, follow_redirects=True, limits=limits)) as client:
            # Seed reachability check with protocol fallback
            try:
                await client.get(safe_base)
            except Exception:
                if safe_base.startswith("https://"):
                    http_seed = safe_base.replace("https://", "http://", 1)
                    safe_seed = _validate_safe_target_url(http_seed, allow_lab=allow_lab)
                    if safe_seed:
                        try:
                            await client.get(safe_seed)
                            await self.log(f"Attack surface protocol fallback: switched target to {safe_seed}", "INFO")
                            self.base_url = safe_seed
                            self.parsed_base = urlparse(safe_seed)
                        except Exception:
                            # Secondary HTTP fallback probe failed; retain original base URL
                            pass

            sem = asyncio.Semaphore(self.concurrency or 12)

            async def process_page(current_url: str, depth: int) -> list[str]:
                if current_url in self.visited_urls or len(self.visited_urls) >= 40:
                    return []
                self.visited_urls.add(current_url)
                next_links = []

                async with sem:
                    try:
                        import time as _t
                        _t0 = _t.monotonic()
                        resp = await client.get(current_url)
                        try:
                            from core.http_transactions import from_http_response
                            txn = from_http_response(
                                scan_id=self.scan_id,
                                url=current_url,
                                method="GET",
                                response=resp,
                                duration_ms=round((_t.monotonic() - _t0) * 1000, 2),
                                scanner_name="AttackSurfaceAgent",
                            )
                            db.save_http_transaction(txn)
                        except Exception:
                            logging.getLogger(__name__).debug("HTTP transaction save skipped", exc_info=True)
                        content_type = resp.headers.get("content-type", "")
                        title = ""
                        params = list(parse_qs(urlparse(current_url).query).keys())

                        if "text/html" in content_type:
                            soup = BeautifulSoup(resp.text, "html.parser")
                            title_el = soup.find("title")
                            title = title_el.text.strip() if title_el else ""

                            self.endpoints[current_url] = DiscoveredEndpoint(
                                url=current_url,
                                method="GET",
                                parameters=params,
                                status_code=resp.status_code,
                                content_type=content_type,
                                title=title,
                                is_api=False
                            )

                            forms = soup.find_all("form")
                            for f in forms:
                                action = f.get("action") or current_url
                                form_url = urljoin(current_url, action)
                                method = (f.get("method") or "GET").upper()
                                form_inputs = [inp.get("name") for inp in f.find_all(["input", "textarea", "select"]) if inp.get("name")]
                                self.endpoints[f"{method}:{form_url}"] = DiscoveredEndpoint(
                                    url=form_url,
                                    method=method,
                                    parameters=form_inputs,
                                    status_code=None,
                                    content_type="form-submission",
                                    title=f"Form on {title or current_url}",
                                    is_api=False
                                )

                            if depth < self.max_depth:
                                from core.assessment_integrity import classify_scope
                                for a in soup.find_all("a", href=True):
                                    href = a["href"].split("#")[0].strip()
                                    if not href or href.startswith(("javascript:", "mailto:", "tel:")):
                                        continue
                                    full_link = urljoin(current_url, href)
                                    link_parsed = urlparse(full_link)
                                    if (
                                        link_parsed.netloc == self.parsed_base.netloc
                                        and full_link not in self.visited_urls
                                        and classify_scope(self.base_url, full_link)["scope_status"] == "IN_SCOPE"
                                    ):
                                        next_links.append(full_link)

                        elif "application/json" in content_type:
                            self.endpoints[current_url] = DiscoveredEndpoint(
                                url=current_url,
                                method="GET",
                                parameters=params,
                                status_code=resp.status_code,
                                content_type=content_type,
                                title="JSON API Endpoint",
                                is_api=True
                            )

                        if "text/html" in content_type or "javascript" in content_type or current_url.endswith((".js", ".mjs", ".json")):
                            js_findings = self.js_analyzer.scan_content(resp.text, source_url=current_url)
                            for ep in js_findings.get("api_endpoints", []):
                                ep_url = ep.get("resolved_url") or ep.get("path")
                                if ep_url and ep_url not in self.endpoints:
                                    self.endpoints[f"JS:{ep_url}"] = DiscoveredEndpoint(
                                        url=ep_url,
                                        method="GET",
                                        parameters=[],
                                        status_code=None,
                                        content_type="js-discovered-api",
                                        title=f"Discovered via JS ({ep['path']})",
                                        is_api=True
                                    )
                                    if depth < self.max_depth and urlparse(ep_url).netloc == self.parsed_base.netloc:
                                        if ep_url not in self.visited_urls:
                                            next_links.append(ep_url)

                            for sec in js_findings.get("secrets", []):
                                sev_map = {
                                    "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
                                    "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW, "INFO": Severity.INFO
                                }
                                finding = VulnerabilityFinding(
                                    scan_id=self.scan_id,
                                    title=f"Exposed {sec['name']} in Client Code",
                                    severity=sev_map.get(sec["severity"], Severity.HIGH),
                                    cwe_id="CWE-798: Use of Hard-coded Credentials",
                                    owasp_category="A01:2021-Broken Access Control",
                                    cvss_score=8.5 if sec["severity"] == "CRITICAL" else 6.5,
                                    endpoint=current_url,
                                    method="GET",
                                    description=f"Hardcoded credential '{sec['name']}' found in {current_url} at line {sec['line']}. {sec['impact']}",
                                    poc_curl=f"curl -s '{current_url}'",
                                    request_evidence=f"Target URL: {current_url}\nLocation: Line {sec['line']}\nSnippet: {sec.get('snippet','')}",
                                    response_evidence=f"Discovered Secret Value: {sec['masked_value']}\nShannon Entropy: {sec['entropy']}",
                                    remediation_advice=sec["remediation"]
                                )
                                db.save_finding(finding)
                                await self.log(f"CRITICAL SECRET LEAK: {sec['name']} exposed in {current_url} (line {sec['line']})", "FINDING")

                    except Exception:
                        logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
                return next_links

            # Breadth-first concurrent batch crawling
            current_tier = [self.base_url]
            current_depth = 0
            while current_tier and current_depth <= self.max_depth and len(self.visited_urls) < 40:
                tier_tasks = [process_page(u, current_depth) for u in current_tier if u not in self.visited_urls]
                results = await asyncio.gather(*tier_tasks, return_exceptions=True)
                next_batch = []
                for res in results:
                    if isinstance(res, list):
                        next_batch.extend(res)
                current_tier = list(set(next_batch))[:25]
                current_depth += 1

            # 2. Probe Common API & REST Routes Concurrently
            await self.log("Probing REST and GraphQL API routes (Concurrent)...", "INFO")
            async def probe_api_route(api_path: str):
                test_url = urljoin(self.base_url, api_path)
                async with sem:
                    try:
                        api_resp = await client.get(test_url)
                        if api_resp.status_code in [200, 201, 400, 401, 403, 405]:
                            self.endpoints[f"API:{test_url}"] = DiscoveredEndpoint(
                                url=test_url,
                                method="GET",
                                status_code=api_resp.status_code,
                                content_type=api_resp.headers.get("content-type", ""),
                                title=f"API Route (Status {api_resp.status_code})",
                                is_api=True
                            )
                    except Exception:
                        logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

            api_tasks = [probe_api_route(p) for p in COMMON_API_PATHS]
            await asyncio.gather(*api_tasks, return_exceptions=True)

        endpoint_list = list(self.endpoints.values())
        await self.log(f"Attack surface mapping complete. Discovered {len(endpoint_list)} active endpoints and input vectors.", "SUCCESS")
        return endpoint_list
