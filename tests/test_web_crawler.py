"""Tests for the scope-enforced web crawler (core/web_crawler.py)."""

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from core.web_crawler import CrawlRefused, WebCrawler
from web.server import app

REQUEST_LOG: list[tuple[str, str]] = []


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence test output
        pass

    def _send(self, body: str, content_type="text/html", status=200, extra=None):
        encoded = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        REQUEST_LOG.append(("GET", self.path))
        base = f"http://{self.headers.get('Host')}"
        if self.path == "/":
            self._send('<html><title>Home</title><a href="/a">A</a>'
                       '<a href="/private/secret">P</a><a href="http://example.invalid/x">X</a>'
                       '<form action="/submit" method="POST"><input name="q"></form>'
                       '<script src="/app.js"></script></html>')
        elif self.path == "/a":
            self._send('<html><title>A</title><a href="/b">B</a></html>')
        elif self.path == "/b":
            self._send('<html><title>B</title></html>')
        elif self.path == "/private/secret":
            self._send('<html><title>Secret</title></html>')
        elif self.path == "/robots.txt":
            self._send("User-agent: *\nDisallow: /private\n", "text/plain")
        elif self.path == "/sitemap.xml":
            self._send(f"<urlset><loc>{base}/from-sitemap</loc></urlset>", "application/xml")
        elif self.path == "/from-sitemap":
            self._send('<html><title>Sitemap page</title></html>')
        elif self.path == "/app.js":
            self._send("console.log(1)", "application/javascript")
        else:
            self._send("not found", status=404)

    def do_POST(self):
        REQUEST_LOG.append(("POST", self.path))
        self._send("submitted")


@pytest.fixture(scope="module")
def fixture_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def _clear_log():
    REQUEST_LOG.clear()
    yield


def _crawl(url, **kwargs):
    crawler = WebCrawler(**kwargs)
    return crawler, asyncio.run(crawler.crawl(url))


def test_crawl_discovers_pages_and_dedupes(fixture_server):
    crawler, result = _crawl(fixture_server, max_depth=2, max_urls=50)
    urls = {page["url"] for page in result["pages"]}
    assert fixture_server + "/" in urls
    assert fixture_server + "/a" in urls
    assert fixture_server + "/b" in urls
    assert len(result["pages"]) == len(urls), "one page must be visited once"
    assert result["cancelled"] is False


def test_depth_limit_is_respected(fixture_server):
    _, result = _crawl(fixture_server, max_depth=1, max_urls=50)
    urls = {page["url"] for page in result["pages"]}
    assert fixture_server + "/b" not in urls


def test_robots_txt_disallow_is_respected(fixture_server):
    _, result = _crawl(fixture_server, max_depth=3, max_urls=50)
    fetched = [path for _, path in REQUEST_LOG]
    assert "/private/secret" not in fetched
    assert any("robots" in (e.get("error") or "") for e in result["errors"])


def test_forms_are_recorded_but_never_submitted(fixture_server):
    _, result = _crawl(fixture_server, max_depth=2, max_urls=50)
    methods = {method for method, _ in REQUEST_LOG}
    assert methods == {"GET"}, "the crawler must never submit forms"
    home = next(p for p in result["pages"] if p["url"] == fixture_server + "/")
    assert home["forms"] and home["forms"][0]["method"] == "POST"
    assert home["forms"][0]["inputs"] == ["q"]


def test_external_links_are_recorded_not_fetched(fixture_server):
    _, result = _crawl(fixture_server, max_depth=2, max_urls=50)
    from urllib.parse import urlparse

    external = [e for e in result["endpoints"] if e["source"] == "external_link"]
    assert external and urlparse(external[0]["url"]).hostname == "example.invalid"
    assert all(urlparse(p["url"]).hostname != "example.invalid" for p in result["pages"])
    assert all(path.startswith("/") for _, path in REQUEST_LOG)


def test_js_resources_are_recorded(fixture_server):
    _, result = _crawl(fixture_server, max_depth=1, max_urls=50)
    assert any(r["url"] == fixture_server + "/app.js" for r in result["resources"])


def test_sitemap_seeds_are_added(fixture_server):
    _, result = _crawl(fixture_server, max_depth=2, max_urls=50)
    assert fixture_server + "/from-sitemap" in {p["url"] for p in result["pages"]}


def test_cancellation_stops_the_crawl(fixture_server):
    crawler = WebCrawler(max_depth=5, max_urls=50)
    crawler.cancel()
    result = asyncio.run(crawler.crawl(fixture_server))
    assert result["cancelled"] is True
    assert result["pages"] == []


def test_out_of_scope_seed_is_refused():
    crawler = WebCrawler()
    with pytest.raises(CrawlRefused):
        asyncio.run(crawler.crawl("http://169.254.169.254/latest/meta-data/"))


def test_crawler_api_roundtrip(fixture_server, monkeypatch):
    from core.database import db

    recorded = []
    monkeypatch.setattr(db, "save_http_transaction", lambda txn: recorded.append(txn) or True)
    client = TestClient(app)
    start = client.post("/api/crawler/start", json={"target": fixture_server, "max_depth": 2})
    assert start.status_code == 200
    crawl_id = start.json()["crawl_id"]

    # TestClient runs background tasks before returning, so results are ready.
    results = client.get(f"/api/crawler/results/{crawl_id}")
    assert results.status_code == 200
    body = results.json()
    assert body["status"] == "COMPLETED"
    assert body["stats"]["pages"] >= 3
    assert recorded, "the crawler must forward its HTTP observations"
    assert any(t.get("http_status_code") == 200 for t in recorded)

    assert client.get("/api/crawler/results/crawl_missing").status_code == 404
    assert client.post("/api/crawler/crawl_missing/cancel").status_code == 404
