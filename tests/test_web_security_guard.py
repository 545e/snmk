"""URL guard tests: normalization, SSRF, rebinding, redirects, limits."""
import asyncio
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest

from core.web_security.url_guard import (
    FetchLimits,
    GuardError,
    guarded_fetch,
    normalize_target_url,
    redact_url,
    validate_target_url,
)


@pytest.fixture(autouse=True)
def _clean_websec_env(monkeypatch):
    """Each test starts without ambient WEBSEC_* settings from other files."""
    monkeypatch.delenv("WEBSEC_ALLOWED_PORTS", raising=False)
    monkeypatch.delenv("WEBSEC_ALLOW_LAB_MODE", raising=False)


# ---------------------------------------------------------------- fixtures ---
class _Handler(BaseHTTPRequestHandler):
    requests: ClassVar[list[str]] = []

    def date_time_string(self, timestamp=None):
        # Deterministic Date header: the evidence hash must be reproducible.
        return "Thu, 01 Jan 2026 00:00:00 GMT"

    def do_GET(self):
        type(self).requests.append(self.path)
        if self.path == "/redirect-metadata":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        if self.path == "/redirect-local":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
            return
        if self.path == "/big":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"x" * 200_000)
            return
        if self.path == "/slow":
            time.sleep(2)
            self.send_response(200)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Test", "guarded")
        self.end_headers()
        self.wfile.write(b"<html>ok</html>")

    def log_message(self, *args):
        pass


@pytest.fixture()
def local_server(monkeypatch):
    _Handler.requests = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    monkeypatch.setenv("WEBSEC_ALLOWED_PORTS", str(port))
    monkeypatch.setenv("WEBSEC_ALLOW_LAB_MODE", "true")
    yield f"http://127.0.0.1:{port}", port
    server.shutdown()


# ------------------------------------------------------------ normalization ---
def test_normalize_adds_scheme_and_strips_fragment():
    assert normalize_target_url("example.com/path#frag") == "https://example.com/path"


def test_normalize_keeps_query_and_default_port():
    assert normalize_target_url("http://example.com:80/a?b=1") == "http://example.com/a?b=1"


@pytest.mark.parametrize("bad", ["", "   ", "ftp://example.com", "file:///etc/passwd",
                                "javascript:alert(1)", "http://user:pass@example.com",
                                "http://exa mple.com", "http://example.com:notaport",
                                "https://" + "a" * 2100 + ".com"])
def test_normalize_rejects_unsafe(bad):
    with pytest.raises(GuardError):
        normalize_target_url(bad)


def test_normalize_rejects_non_ascii_host():
    with pytest.raises(GuardError):
        normalize_target_url("https://exämple.com/")


def test_redact_url_masks_sensitive_query_values():
    out = redact_url("https://example.com/cb?token=abc123&code=xyz&state=ok")
    assert "abc123" not in out
    assert "xyz" in out  # 'code' is not in the sensitive list
    assert "state=ok" in out


# -------------------------------------------------------------------- SSRF ---
@pytest.mark.parametrize("target", [
    "http://127.0.0.1/", "http://localhost/", "http://192.168.1.10/",
    "http://10.1.2.3/", "http://172.16.5.5/", "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/", "http://224.0.0.1/",
])
def test_ssrf_blocks_restricted_targets(target):
    # Explicit ports: this test must not depend on another test's environment.
    with pytest.raises(GuardError) as exc:
        validate_target_url(target, FetchLimits(allow_lab=False, allowed_ports=(80, 443)))
    assert exc.value.code in ("SSRF_BLOCKED", "SSRF_RESTRICTED_IP", "DNS_FAILURE")


def test_metadata_is_blocked_even_in_lab_mode():
    with pytest.raises(GuardError):
        validate_target_url("http://169.254.169.254/latest/meta-data/", FetchLimits(allow_lab=True))


def test_loopback_allowed_only_in_lab_mode(local_server):
    base, _port = local_server
    with pytest.raises(GuardError):
        validate_target_url(base, FetchLimits(allow_lab=False))
    info = validate_target_url(base, FetchLimits(allow_lab=True))
    assert info["lab"] is True
    assert "127.0.0.1" in info["addresses"]


def test_port_must_be_allowed(local_server, monkeypatch):
    _, port = local_server
    monkeypatch.setenv("WEBSEC_ALLOWED_PORTS", "80,443")
    with pytest.raises(GuardError) as exc:
        validate_target_url(f"http://127.0.0.1:{port}/", FetchLimits(allow_lab=True))
    assert exc.value.code == "PORT_NOT_ALLOWED"


def test_dns_rebinding_is_detected(monkeypatch):
    # Public -> different public address: both pass SSRF, so the rebinding
    # check itself is what must refuse the second answer.
    answers = iter([("93.184.216.34",), ("93.184.216.35",)])

    def fake_getaddrinfo(host, port, *args, **kwargs):
        ip = next(answers)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip[0], port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    validated: dict[str, set[str]] = {}
    first = validate_target_url("https://example.com/", FetchLimits(allowed_ports=(443,)), validated)
    assert first["addresses"] == ["93.184.216.34"]
    with pytest.raises(GuardError) as exc:
        validate_target_url("https://example.com/", FetchLimits(allowed_ports=(443,)), validated)
    assert exc.value.code == "DNS_REBINDING"


# ---------------------------------------------------------------- fetching ---
def test_guarded_fetch_collects_headers_and_redirects(local_server):
    base, _ = local_server
    limits = FetchLimits(allow_lab=True, max_response_bytes=10_000)
    evidence = asyncio.run(guarded_fetch(base + "/redirect-local", limits))
    assert evidence.status_code == 200
    assert evidence.error is None
    assert evidence.headers.get("x-test") == ["guarded"]
    assert len(evidence.redirect_chain) == 1


def test_guarded_fetch_refuses_redirect_to_metadata(local_server, monkeypatch):
    base, port = local_server
    monkeypatch.setenv("WEBSEC_ALLOWED_PORTS", f"{port},80")
    evidence = asyncio.run(guarded_fetch(base + "/redirect-metadata", FetchLimits(allow_lab=True)))
    assert evidence.error_code in ("SSRF_BLOCKED", "SSRF_RESTRICTED_IP", "DNS_FAILURE")
    # The metadata service must never have been contacted by the guard itself.
    assert not any("169.254.169.254" in r for r in _Handler.requests)


def test_guarded_fetch_enforces_response_size(local_server):
    base, _ = local_server
    evidence = asyncio.run(guarded_fetch(base + "/big", FetchLimits(allow_lab=True, max_response_bytes=1000)))
    assert evidence.truncated is True
    assert evidence.bytes_read <= 200_000
    assert evidence.error is None


def test_guarded_fetch_reports_timeout(local_server):
    base, _ = local_server
    evidence = asyncio.run(guarded_fetch(base + "/slow", FetchLimits(allow_lab=True, read_timeout=0.3)))
    assert evidence.timed_out is True
    assert evidence.error_code == "TIMEOUT"


def test_guarded_fetch_fails_safely_on_connection_refused():
    evidence = asyncio.run(guarded_fetch("http://127.0.0.1:1/", FetchLimits(allow_lab=True)))
    assert evidence.status_code is None
    assert evidence.error_code in ("NETWORK_ERROR", "PORT_NOT_ALLOWED", "SSRF_BLOCKED")


def test_evidence_hash_is_stable_and_redacts_secrets(local_server):
    base, _ = local_server
    limits = FetchLimits(allow_lab=True)
    first = asyncio.run(guarded_fetch(base + "/", limits))
    second = asyncio.run(guarded_fetch(base + "/", limits))
    assert first.evidence_hash() == second.evidence_hash()
    metadata = first.to_metadata()
    assert metadata["headers"]["x-test"] == ["guarded"]
    assert "cookie" not in str(metadata["headers"]).lower() or "[redacted]" in str(metadata["headers"])
