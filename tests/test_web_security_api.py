"""API tests for the Web Security Headers / Clickjacking endpoints.

Scans a controlled local HTTP server in authorized lab mode against an
isolated database. No external target is contacted.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from core.database import Database
from core.web_security.scan_store import WebSecurityStore
from core.web_security.service import websec_service
from web import web_security_api
from web.server import app

client = TestClient(app)


class _Target(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'self'")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Strict-Transport-Security", "max-age=600")
        self.send_header("Set-Cookie", "sid=TOPSECRET; Path=/")
        self.send_header("Server", "TargetTest/1.0")
        self.end_headers()
        self.wfile.write(b"<html>target</html>")

    def log_message(self, *args):
        pass


@pytest.fixture()
def target(monkeypatch, tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_port
    store = WebSecurityStore(database=Database(str(tmp_path / "websec_api.db")))
    monkeypatch.setattr(web_security_api, "websec_store", store)
    monkeypatch.setattr(websec_service, "store", store)
    monkeypatch.setenv("WEBSEC_ALLOW_LAB_MODE", "true")
    monkeypatch.setenv("WEBSEC_ALLOWED_PORTS", str(port))
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "1000")
    websec_service._request_times = {}
    yield f"http://127.0.0.1:{port}/", store
    server.shutdown()



def _scan_body(url, **overrides):
    body = {"target_url": url, "authorization_confirmed": True, "lab_mode": True, "profile": "standard"}
    body.update(overrides)
    return body


def test_scan_requires_authorization_confirmation(target):
    url, _ = target
    resp = client.post("/api/v1/security-headers/scans", json=_scan_body(url, authorization_confirmed=False))
    assert resp.status_code == 403


def test_scan_rejects_invalid_url(target):
    _, _store = target
    resp = client.post("/api/v1/security-headers/scans", json=_scan_body("ftp://example.com/x"))
    assert resp.status_code == 400


def test_scan_blocks_loopback_without_lab_mode(target):
    url, _ = target
    resp = client.post("/api/v1/security-headers/scans", json=_scan_body(url, lab_mode=False))
    assert resp.status_code == 400
    assert "refused" in resp.json()["detail"].lower() or "ssrf" in resp.json()["detail"].lower()


def test_headers_scan_lifecycle(target):
    url, _ = target
    resp = client.post("/api/v1/security-headers/scans", json=_scan_body(url))
    assert resp.status_code == 201
    scan = resp.json()
    scan_id = scan["scan_id"]
    assert scan["status"] == "COMPLETED"
    assert scan["status_code"] == 200
    assert scan["evidence_sha256"]
    assert scan["score"] is not None and 0 <= scan["score"] <= 100

    got = client.get(f"/api/v1/security-headers/scans/{scan_id}")
    assert got.status_code == 200
    assert got.json()["scan_id"] == scan_id

    findings = client.get(f"/api/v1/security-headers/scans/{scan_id}/findings").json()
    assert findings["total"] >= 1
    assert all("severity" in f for f in findings["findings"])

    evidence = client.get(f"/api/v1/security-scans/{scan_id}/evidence").json()
    assert evidence["evidence_sha256"] == scan["evidence_sha256"]
    assert any(entry["action"] == "SCAN_COMPLETED" for entry in evidence["audit"])

    for fmt, prefix in (("json", "application/json"), ("csv", "text/csv"),
                        ("html", "text/html"), ("pdf", "application/pdf")):
        report = client.get(f"/api/v1/security-scans/{scan_id}/report?fmt={fmt}")
        assert report.status_code == 200, fmt
        assert report.headers["content-type"].startswith(prefix)
        assert "attachment" in report.headers["content-disposition"]
        if fmt == "pdf":
            assert report.content.startswith(b"%PDF")

    compare = client.get(f"/api/v1/security-scans/{scan_id}/compare").json()
    assert compare["available"] is False  # first scan of this target

    explain = client.post(f"/api/v1/security-scans/{scan_id}/explain", json={"question": "What first?"})
    assert explain.status_code == 200
    assert explain.json()["status"] in ("not_configured", "provider_answer", "fallback_after_error")
    assert explain.json()["answer"]

    deleted = client.delete(f"/api/v1/security-scans/{scan_id}")
    assert deleted.status_code == 200
    assert client.get(f"/api/v1/security-headers/scans/{scan_id}").status_code == 404
    deleted_again = client.delete(f"/api/v1/security-scans/{scan_id}")
    assert deleted_again.status_code == 404


def test_idempotency_returns_the_same_scan(target):
    url, _ = target
    first = client.post("/api/v1/security-headers/scans", json=_scan_body(url, idempotency_key="same-key")).json()
    second = client.post("/api/v1/security-headers/scans", json=_scan_body(url, idempotency_key="same-key")).json()
    assert second["scan_id"] == first["scan_id"]
    assert second.get("idempotent_replay") is True


def test_clickjacking_scan_endpoint(target):
    url, _ = target
    resp = client.post("/api/v1/clickjacking/scans", json=_scan_body(url))
    assert resp.status_code == 201
    scan_id = resp.json()["scan_id"]
    got = client.get(f"/api/v1/clickjacking/scans/{scan_id}").json()
    assert got["clickjacking"]["verdict"] in ("PROTECTED_BY_HEADERS", "PARTIALLY_PROTECTED",
                                             "FRAMEABLE_BY_HEADERS", "NEEDS_MANUAL_VERIFICATION")
    assert got["clickjacking"]["browser_verified"] == 0


def test_history_lists_scans(target):
    url, _ = target
    client.post("/api/v1/security-headers/scans", json=_scan_body(url))
    history = client.get("/api/v1/security-scans?limit=10").json()
    assert history["total"] >= 1
    assert history["items"][0]["scan_id"]


def test_redirect_chain_is_stored_in_evidence(target):
    url, _ = target
    scan = client.post("/api/v1/security-headers/scans", json=_scan_body(url + "redirect")).json()
    chain = (scan.get("evidence_metadata") or {}).get("redirect_chain") or []
    assert chain, "redirect chain must be stored"
    assert chain[0]["status"] == 302
    assert chain[0]["location"]


def test_scan_is_rate_limited(target, monkeypatch):
    url, _ = target
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "1")
    websec_service._request_times = {}
    assert client.post("/api/v1/security-headers/scans", json=_scan_body(url)).status_code == 201
    assert client.post("/api/v1/security-headers/scans", json=_scan_body(url)).status_code == 429


def test_module_health_endpoint(target):
    resp = client.get("/api/v1/security-headers/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "HEALTHY"
