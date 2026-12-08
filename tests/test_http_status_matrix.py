"""HTTP status-code matrix: real responses are captured exactly.

Interim (1xx) responses and protocol upgrades (101) are not modelled here:
they are not final responses and httpx surfaces them differently.
"""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from core.http_transactions import from_http_response, from_transport_error, status_family

STATUS_CODES = [
    200, 201, 202, 204, 206,
    301, 302, 303, 304, 307, 308,
    400, 401, 403, 404, 405, 409, 413, 415, 422, 429,
    500, 501, 502, 503, 504,
]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/status/200")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/status/"):
            code = int(self.path.rsplit("/", 1)[-1])
            body = b"" if code == 204 else f"status {code}".encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture(scope="module")
def status_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("code", STATUS_CODES)
def test_status_code_is_captured_exactly(status_server, code):
    url = f"{status_server}/status/{code}"
    with httpx.Client(follow_redirects=False, timeout=10.0) as client:
        response = client.get(url)
    transaction = from_http_response(
        scan_id="scan_matrix", url=url, method="GET", response=response, duration_ms=1.5
    )
    assert transaction.http_status_code == code
    assert status_family(transaction.http_status_code) == f"{code // 100}xx"
    if code == 204:
        assert transaction.response_size == 0, "an empty body must not be replaced with content"


def test_redirect_keeps_both_observations(status_server):
    with httpx.Client(follow_redirects=False, timeout=10.0) as client:
        first = client.get(f"{status_server}/redirect")
        second = client.get(f"{status_server}{first.headers['location']}")

    redirect_txn = from_http_response(
        scan_id="scan_matrix", url=f"{status_server}/redirect", method="GET",
        response=first, duration_ms=2.0,
    )
    final_txn = from_http_response(
        scan_id="scan_matrix", url=f"{status_server}/status/200", method="GET",
        response=second, duration_ms=1.0,
    )
    assert redirect_txn.http_status_code == 302
    assert final_txn.http_status_code == 200
    assert redirect_txn.id != final_txn.id, "each observation is stored separately"


def test_transport_failure_has_null_status_and_a_type():
    transaction = from_transport_error(
        scan_id="scan_matrix",
        url="http://127.0.0.1:1/unreachable",
        method="GET",
        exc=ConnectionRefusedError("refused"),
        duration_ms=0.5,
    )
    assert transaction.http_status_code is None
    assert status_family(transaction.http_status_code) == "NO_RESPONSE"
    assert transaction.error_type == "CONNECTION_REFUSED"
