"""
SNMK Scope-Enforced Web Crawler & Endpoint Discovery
====================================================
Discovers pages, links, forms, query parameters, JavaScript resources and
API-ish endpoints for an authorized target.  It is deliberately conservative:

* every URL is checked against the SNMK scope policy before it is fetched;
* only GET requests are issued - forms are recorded, never submitted;
* redirects are recorded but never followed out of scope;
* robots.txt disallow rules are respected;
* depth, URL count, concurrency and rate are bounded;
* the crawl can be cancelled cooperatively.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from collections import deque
from typing import Any, Callable
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from core import tls_policy
from core.scope_policy import scope_policy

DEFAULT_MAX_URLS = 200
DEFAULT_MAX_DEPTH = 3
DEFAULT_CONCURRENCY = 6
DEFAULT_TIMEOUT = 10.0
DEFAULT_RATE_LIMIT = 10.0  # requests per second

_SKIP_SCHEMES = {"mailto", "tel", "javascript", "data", "blob", "ftp"}
_RESOURCE_EXTENSIONS = {
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".map", ".pdf", ".zip", ".xml", ".json",
}
_API_HINTS = ("/api", "/v1", "/v2", "/graphql", "/rest", "/swagger", "/openapi", "/docs")

logger = logging.getLogger(__name__)


class CrawlRefused(Exception):
    """Raised when the seed target is outside the authorized scope."""


def _normalize(url: str) -> str:
    """Strip fragments and trailing slashes so one page is visited once."""
    clean, _ = urldefrag(url)
    parsed = urlparse(clean)
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}{query}"


class WebCrawler:
    """Bounded, scope-enforced crawler for authorized web targets."""

    def __init__(
        self,
        crawl_id: str | None = None,
        max_urls: int = DEFAULT_MAX_URLS,
        max_depth: int = DEFAULT_MAX_DEPTH,
        concurrency: int = DEFAULT_CONCURRENCY,
        timeout: float = DEFAULT_TIMEOUT,
        rate_limit: float = DEFAULT_RATE_LIMIT,
        transaction_recorder: Callable[[Any], None] | None = None,
    ):
        self.crawl_id = crawl_id or f"crawl_{uuid.uuid4().hex[:10]}"
        self.max_urls = max(1, int(max_urls))
        self.max_depth = max(0, int(max_depth))
        self.concurrency = max(1, int(concurrency))
        self.timeout = float(timeout)
        self.rate_limit = max(0.1, float(rate_limit))
        # Optional sink for every observed request/response (HTTP transaction).
        self.transaction_recorder = transaction_recorder

        self.cancel_event = asyncio.Event()
        self.visited: set[str] = set()
        self.pages: list[dict[str, Any]] = []
        self.endpoints: list[dict[str, Any]] = []
        self.resources: list[dict[str, Any]] = []
        self.errors: list[dict[str, Any]] = []
        self.disallowed_paths: list[str] = []
        self._sitemap_urls: set[str] = set()
        self._rate_lock = asyncio.Lock()
        self._last_request = 0.0

    # -- lifecycle -----------------------------------------------------------
    def cancel(self) -> None:
        self.cancel_event.set()

    @property
    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    # -- helpers -------------------------------------------------------------
    def _in_scope(self, url: str, seed_netloc: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        # Stay on the seed host: a link to another host is recorded as an
        # endpoint but is never fetched, even if it is publicly resolvable.
        return parsed.netloc.lower() == seed_netloc.lower()

    async def _throttle(self) -> None:
        async with self._rate_lock:
            now = time.monotonic()
            wait = (1.0 / self.rate_limit) - (now - self._last_request)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request = time.monotonic()

    def _record_transaction(
        self,
        url: str,
        method: str,
        response: Any,
        started_monotonic: float,
        exc: BaseException | None = None,
    ) -> None:
        """Forwards one real observation to the transaction sink, if any."""
        if self.transaction_recorder is None:
            return
        try:
            from core.http_transactions import from_http_response, from_transport_error

            duration_ms = round((time.monotonic() - started_monotonic) * 1000, 2)
            if response is not None:
                transaction = from_http_response(
                    scan_id=self.crawl_id,
                    url=url,
                    method=method,
                    response=response,
                    duration_ms=duration_ms,
                    scanner_name="SNMK-WebCrawler",
                )
            else:
                transaction = from_transport_error(
                    scan_id=self.crawl_id,
                    url=url,
                    method=method,
                    exc=exc or RuntimeError("unknown transport error"),
                    duration_ms=duration_ms,
                    scanner_name="SNMK-WebCrawler",
                )
            self.transaction_recorder(transaction)
        except Exception:  # noqa: BLE001
            logger.debug("HTTP transaction recording failed", exc_info=True)

    def _robots_allows(self, path: str) -> bool:
        for disallowed in self.disallowed_paths:
            if disallowed and path.startswith(disallowed):
                return False
        return True

    async def _fetch_auxiliary(self, client: httpx.AsyncClient, origin: str) -> None:
        """Load robots.txt (rules) and sitemap.xml (extra seeds), if present."""
        try:
            await self._throttle()
            resp = await client.get(f"{origin}/robots.txt", timeout=self.timeout)
            if resp.status_code == 200 and "text" in resp.headers.get("content-type", ""):
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path:
                            self.disallowed_paths.append(path)
                    elif line.lower().startswith("sitemap:"):
                        loc = line.split(":", 1)[1].strip()
                        if loc:
                            self._sitemap_urls.add(loc)
        except Exception as exc:  # noqa: BLE001
            self.errors.append({"url": f"{origin}/robots.txt", "error": type(exc).__name__})

        sitemaps = set(self._sitemap_urls) | {f"{origin}/sitemap.xml"}
        for sitemap_url in list(sitemaps)[:5]:
            if urlparse(sitemap_url).netloc.lower() != urlparse(origin).netloc.lower():
                continue
            try:
                await self._throttle()
                resp = await client.get(sitemap_url, timeout=self.timeout)
                if resp.status_code == 200:
                    for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", resp.text):
                        self._sitemap_urls.add(loc)
            except Exception as exc:  # noqa: BLE001
                self.errors.append({"url": sitemap_url, "error": type(exc).__name__})

    def _record_endpoint(self, url: str, method: str, source: str, **extra: Any) -> None:
        self.endpoints.append({"url": url, "method": method, "source": source, **extra})

    async def _fetch(
        self,
        client: httpx.AsyncClient,
        url: str,
        depth: int,
        seed_netloc: str,
    ) -> list[str]:
        """Fetch one URL, record it, and return in-scope links to enqueue."""
        if self.cancelled or url in self.visited:
            return []
        self.visited.add(url)

        parsed = urlparse(url)
        if not self._robots_allows(parsed.path or "/"):
            self.errors.append({"url": url, "error": "blocked_by_robots_txt"})
            return []

        await self._throttle()
        started = time.monotonic()
        try:
            # Redirects are not followed: a 3xx Location is recorded and only
            # enqueued when it stays on the seed host.
            resp = await client.get(url, timeout=self.timeout, follow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            self._record_transaction(url, "GET", None, started, exc)
            self.errors.append({"url": url, "error": type(exc).__name__})
            return []
        self._record_transaction(url, "GET", resp, started)

        content_type = resp.headers.get("content-type", "")
        page = {
            "url": url,
            "status_code": resp.status_code,
            "content_type": content_type,
            "depth": depth,
            "title": "",
            "forms": [],
            "parameters": sorted(parse_qs(parsed.query).keys()),
            "is_api": any(hint in parsed.path.lower() for hint in _API_HINTS),
        }
        links: list[str] = []

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("location", "")
            redirect_url = _normalize(urljoin(url, location)) if location else ""
            if redirect_url:
                page["redirect_to"] = redirect_url
                self._record_endpoint(redirect_url, "GET", "redirect", from_url=url)
                if self._in_scope(redirect_url, seed_netloc):
                    links.append(redirect_url)
        elif "text/html" in content_type:
            soup = BeautifulSoup(resp.text, "html.parser")
            title_el = soup.find("title")
            page["title"] = title_el.get_text(strip=True) if title_el else ""

            for form in soup.find_all("form"):
                action = form.get("action") or url
                method = (form.get("method") or "GET").upper()
                inputs = [
                    inp.get("name")
                    for inp in form.find_all(["input", "textarea", "select"])
                    if inp.get("name")
                ]
                form_record = {
                    "action": _normalize(urljoin(url, action)),
                    "method": method,
                    "inputs": inputs,
                }
                page["forms"].append(form_record)
                # Recorded only - the crawler never submits a form.
                self._record_endpoint(form_record["action"], method, "form", inputs=inputs)

            for anchor in soup.find_all("a", href=True):
                href = anchor["href"].strip()
                if not href or urlparse(href).scheme in _SKIP_SCHEMES:
                    continue
                absolute = _normalize(urljoin(url, href))
                if self._in_scope(absolute, seed_netloc):
                    links.append(absolute)
                else:
                    self._record_endpoint(absolute, "GET", "external_link")

            for script in soup.find_all("script", src=True):
                src = _normalize(urljoin(url, script["src"]))
                self.resources.append({"url": src, "type": "javascript", "found_on": url})

            for link in soup.find_all("link", href=True):
                href = _normalize(urljoin(url, link["href"]))
                if any(href.endswith(ext) for ext in _RESOURCE_EXTENSIONS):
                    self.resources.append({
                        "url": href,
                        "type": link.get("rel", ["resource"])[0] if link.get("rel") else "resource",
                        "found_on": url,
                    })

            if page["is_api"]:
                self._record_endpoint(url, "GET", "crawler")
        else:
            page["resource"] = True
            self.resources.append({"url": url, "type": content_type or "unknown", "found_on": url})

        self.pages.append(page)
        return [link for link in links if link not in self.visited]

    # -- main entry ----------------------------------------------------------
    async def crawl(self, seed_url: str) -> dict[str, Any]:
        started = time.monotonic()
        started_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        parsed_seed = urlparse(seed_url if "://" in seed_url else f"http://{seed_url}")
        seed = _normalize(parsed_seed.geturl())
        seed_netloc = urlparse(seed).netloc

        is_lab = scope_policy.is_lab_target(seed)
        verdict = scope_policy.validate_target(seed, explicit_lab_authorization=is_lab)
        if not verdict.is_allowed:
            raise CrawlRefused(f"Target refused by scope policy: {verdict.reason}")

        queue: deque[tuple[str, int]] = deque([(seed, 0)])
        queued = {seed}

        limits = httpx.Limits(max_keepalive_connections=10, max_connections=self.concurrency * 2)
        async with httpx.AsyncClient(
            **tls_policy.client_kwargs(
                timeout=self.timeout,
                follow_redirects=False,
                limits=limits,
                headers={"User-Agent": "SNMK-Crawler/1.0"},
            )
        ) as client:
            await self._fetch_auxiliary(client, f"{parsed_seed.scheme or 'http'}://{seed_netloc}")
            for sitemap_url in self._sitemap_urls:
                norm = _normalize(sitemap_url)
                if self._in_scope(norm, seed_netloc) and norm not in queued:
                    queue.append((norm, 1))
                    queued.add(norm)

            while queue and not self.cancelled and len(self.visited) < self.max_urls:
                batch: list[tuple[str, int]] = []
                while queue and len(batch) < self.concurrency and len(self.visited) + len(batch) < self.max_urls:
                    batch.append(queue.popleft())
                if not batch:
                    break
                results = await asyncio.gather(
                    *(self._fetch(client, url, depth, seed_netloc) for url, depth in batch)
                )
                for (url, depth), links in zip(batch, results):
                    if depth >= self.max_depth:
                        continue
                    for link in links:
                        if link not in queued and len(queued) < self.max_urls * 4:
                            queue.append((link, depth + 1))
                            queued.add(link)

        return {
            "crawl_id": self.crawl_id,
            "target": seed,
            "started_at": started_iso,
            "completed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "duration_seconds": round(time.monotonic() - started, 2),
            "cancelled": self.cancelled,
            "robots_disallow": self.disallowed_paths,
            "stats": {
                "visited": len(self.visited),
                "pages": len(self.pages),
                "endpoints": len(self.endpoints),
                "resources": len(self.resources),
                "errors": len(self.errors),
                "forms": sum(len(p["forms"]) for p in self.pages),
            },
            "pages": self.pages,
            "endpoints": self.endpoints,
            "resources": self.resources,
            "errors": self.errors,
        }
