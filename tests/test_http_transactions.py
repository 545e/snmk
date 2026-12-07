"""Tests for HTTP transaction tracking (actual status codes, nullable on error)."""

import asyncio
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fastapi.testclient import TestClient

from core.database import Database
from core.http_transactions import (
    classify_transport_error,
    from_http_response,
    from_transport_error,
    status_family,
)
from core.web_crawler import WebCrawler
from web.server import app


class _FakeResponse:
    status_code = 302
    reason_phrase = "Found"
    http_version = "HTTP/1.1"
    headers = {"content-type": "text/html", "authorization": "Bearer super-secret"}
    content = b"abc"
    url = "http://127.0.0.1:9/login"


def test_from_http_response_preserves_real_status():
    txn = from_http_response(
        scan_id="scan_1", url="http://127.0.0.1:9/login", method="get",
        response=_FakeResponse(), duration_ms=12.5,
    )
    assert txn.http_status_code == 302
    assert txn.request_method == "GET"
    assert txn.reason_phrase == "Found"
    assert txn.content_type == "text/html"
    assert txn.response_size == 3
    assert txn.response_time_ms == 12.5
    assert txn.endpoint_path == "/login"
    assert txn.asset == "127.0.0.1:9"
    assert "super-secret" not in str(txn.response_headers)
    assert txn.response_headers["authorization"].startswith("[REDACTED")


def test_transport_error_has_null_status_and_error_type():
    txn = from_transport_error(
        scan_id="scan_1", url="http://127.0.0.1:1/", method="GET",
        exc=ConnectionRefusedError("refused"), duration_ms=3.0,
    )
    assert txn.http_status_code is None
    assert txn.error_type == "CONNECTION_REFUSED"
    assert txn.response_timestamp is not None


def test_error_classification():
    assert classify_transport_error(socket.gaierror("bad dns")) == "DNS_RESOLUTION_FAILURE"
    assert classify_transport_error(TimeoutError()) == "REQUEST_TIMEOUT"
    assert classify_transport_error(ssl.SSLError("handshake")) == "TLS_HANDSHAKE_FAILURE"
    assert classify_transport_error(ConnectionRefusedError()) == "CONNECTION_REFUSED"
    assert classify_transport_error(ValueError("garbage")) == "INVALID_RESPONSE"


def test_status_families():
    assert status_family(200) == "2xx"
    assert status_family(302) == "3xx"
    assert status_family(404) == "4xx"
    assert status_family(503) == "5xx"
    assert status_family(101) == "1xx"
    assert status_family(None) == "NO_RESPONSE"
    assert status_family(999) == "INVALID"


def _transaction(**overrides):
    base = {
        "id": "httptxn_test_1",
        "scan_id": "scan_db_test",
        "request_url": "http://127.0.0.1:8000/login",
        "endpoint_path": "/login",
        "request_method": "GET",
        "http_status_code": 302,
        "response_time_ms": 5.0,
        "request_timestamp": "2026-12-07T00:00:00Z",
        "created_at": "2026-12-07T00:00:00Z",
    }
    base.update(overrides)
    return base


def test_database_preserves_multiple_observations(tmp_path):
    db = Database(str(tmp_path / "transactions.db"))
    db.save_http_transaction(_transaction(id="httptxn_a", http_status_code=302))
    db.save_http_transaction(_transaction(id="httptxn_b", http_status_code=200))

    rows = db.list_http_transactions(scan_id="scan_db_test")
    assert {r["http_status_code"] for r in rows} == {200, 302}

    redirects = db.list_http_transactions(endpoint="/login", status_code=302)
    assert len(redirects) == 1
    assert redirects[0]["id"] == "httptxn_a"

    # Re-saving the same id updates rather than duplicating.
    db.save_http_transaction(_transaction(id="httptxn_a", http_status_code=200))
    assert len(db.list_http_transactions(scan_id="scan_db_test")) == 2
    assert db.get_http_transaction("httptxn_a")["http_status_code"] == 200


def test_database_stores_null_status_for_failures(tmp_path):
    db = Database(str(tmp_path / "transactions.db"))
    db.save_http_transaction(_transaction(id="httptxn_err", http_status_code=None, error_type="CONNECTION_REFUSED"))
    row = db.get_http_transaction("httptxn_err")
    assert row["http_status_code"] is None
    assert row["error_type"] == "CONNECTION_REFUSED"


class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code = 200 if self.path in ("/", "/ok") else 404
        body = b"<html><a href='/ok'>ok</a><a href='/missing'>missing</a></html>" if code == 200 else b"nope"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_crawler_records_real_observations():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    recorded = []
    try:
        crawler = WebCrawler(max_depth=1, max_urls=10, transaction_recorder=recorded.append)
        asyncio.run(crawler.crawl(f"http://127.0.0.1:{server.server_port}"))
    finally:
        server.shutdown()
        server.server_close()

    statuses = {t.http_status_code for t in recorded}
    assert 200 in statuses
    assert 404 in statuses, "a 404 page must be recorded with its real code"
    assert all(t.scanner_name == "SNMK-WebCrawler" for t in recorded)


def test_crawler_records_transport_failures_as_null():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()

    recorded = []
    crawler = WebCrawler(max_depth=0, max_urls=1, transaction_recorder=recorded.append)
    asyncio.run(crawler.crawl(f"http://127.0.0.1:{closed_port}/"))

    assert len(recorded) == 1
    assert recorded[0].http_status_code is None
    assert recorded[0].error_type in ("CONNECTION_REFUSED", "REQUEST_TIMEOUT", "UNKNOWN_TRANSPORT_ERROR")


def test_api_endpoints():
    client = TestClient(app)
    listed = client.get("/api/http-transactions?limit=5")
    assert listed.status_code == 200
    assert "transactions" in listed.json()
    assert client.get("/api/http-transactions/httptxn_missing").status_code == 404
