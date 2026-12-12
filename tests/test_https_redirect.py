"""
Tests for the application-level HTTP to HTTPS redirect.

The redirect must only fire when the client really used plain HTTP (or a
trusted proxy says so), never for local development or the test client, and
the redirect response must still carry the security headers.
"""

from fastapi.testclient import TestClient

from web.server import app

client = TestClient(app)


def test_plain_http_is_redirected_when_proxy_reports_http():
    response = client.get(
        "/health",
        headers={"host": "swa.example.com", "x-forwarded-proto": "http"},
        follow_redirects=False,
    )
    assert response.status_code == 301
    assert response.headers["location"] == "https://swa.example.com/health"
    # The redirect itself is hardened too.
    assert response.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert response.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert response.headers.get("Permissions-Policy")


def test_https_forwarded_request_is_not_redirected():
    response = client.get("/health", headers={"host": "swa.example.com", "x-forwarded-proto": "https"})
    assert response.status_code == 200


def test_local_and_test_hosts_are_not_redirected():
    assert client.get("/health").status_code == 200
    response = client.get("/health", headers={"host": "127.0.0.1:8000", "x-forwarded-proto": "http"})
    assert response.status_code == 200


def test_non_http_methods_use_308():
    response = client.post(
        "/api/tools/dns",
        json={"target": "127.0.0.1"},
        headers={"host": "swa.example.com", "x-forwarded-proto": "http"},
        follow_redirects=False,
    )
    assert response.status_code == 308
    assert response.headers["location"] == "https://swa.example.com/api/tools/dns"
