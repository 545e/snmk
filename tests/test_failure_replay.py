"""Tests for API failure capture, sanitization, classification and safe replay."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from core.failure_replay import (
    FailureStore,
    ReplayRefused,
    build_failure_record,
    classify_failure,
    replay_failure,
    sanitize_headers,
    sanitize_payload,
    validate_replay_target,
)
from web.server import app


def test_headers_are_redacted():
    clean = sanitize_headers({
        "Authorization": "Bearer secret-token",
        "Cookie": "sid=abc",
        "X-API-Key": "k123",
        "Accept": "application/json",
    })
    assert clean["Authorization"].startswith("[REDACTED")
    assert clean["Cookie"].startswith("[REDACTED")
    assert clean["X-API-Key"].startswith("[REDACTED")
    assert clean["Accept"] == "application/json"


def test_payload_redaction_is_recursive():
    body = {"username": "u", "password": "p@ss", "nested": {"api_key": "abc", "items": ["x", "y"]}}
    clean = sanitize_payload(body)
    assert clean["username"] == "u"
    assert clean["password"].startswith("[REDACTED")
    assert clean["nested"]["api_key"].startswith("[REDACTED")
    assert clean["nested"]["items"] == ["x", "y"]


def test_classification_mapping():
    assert classify_failure(401) == "API_AUTH_FAILURE"
    assert classify_failure(403) == "API_AUTHORIZATION_FAILURE"
    assert classify_failure(404) == "API_ROUTE_FAILURE"
    assert classify_failure(422) == "API_VALIDATION_FAILURE"
    assert classify_failure(429) == "API_RATE_LIMIT_FAILURE"
    assert classify_failure(502) == "API_EXTERNAL_SERVICE_FAILURE"
    assert classify_failure(504) == "API_TIMEOUT"
    assert classify_failure(500, "sqlite3.OperationalError: no such table") == "API_DATABASE_FAILURE"


def test_record_never_contains_secrets():
    record = build_failure_record(
        "POST", "/api/login?debug=1", 401,
        headers={"Authorization": "Bearer top-secret", "Cookie": "a=b"},
        body={"password": "hunter2"},
        detail="bad credentials",
    )
    blob = json.dumps(record)
    assert "top-secret" not in blob
    assert "hunter2" not in blob
    assert record["path"] == "/api/login"
    assert record["category"] == "API_AUTH_FAILURE"


def test_store_is_bounded():
    store = FailureStore(store=None, max_memory=3)
    for i in range(5):
        store.record(build_failure_record("GET", f"/api/x/{i}", 500))
    assert len(store.list_recent()) == 3


def test_replay_target_restrictions():
    assert validate_replay_target("http://127.0.0.1:8001", "GET")
    with pytest.raises(ReplayRefused):
        validate_replay_target("http://127.0.0.1:8001", "POST")  # state change not enabled
    with pytest.raises(ReplayRefused):
        validate_replay_target("http://169.254.169.254", "GET")  # cloud metadata
    with pytest.raises(ReplayRefused):
        validate_replay_target("", "GET")


@pytest.fixture()
def fixture_server():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            code = 500 if self.path.startswith("/boom") else 200
            body = b'{"ok": true}' if code == 200 else b'{"error": "boom"}'
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_replay_compares_status(fixture_server):
    failure = build_failure_record("GET", "/boom", 500)
    result = replay_failure(failure, fixture_server, expected_status=500)
    assert result["actual_status"] == 500
    assert result["matched"] is True

    mismatch = replay_failure(failure, fixture_server, expected_status=200)
    assert mismatch["matched"] is False


def test_replay_never_echoes_credentials(fixture_server):
    failure = build_failure_record("GET", "/ok", 401)
    result = replay_failure(
        failure, fixture_server,
        headers={"Authorization": "Bearer test-only"},
        expected_status=200,
    )
    assert result["actual_status"] == 200
    assert "test-only" not in json.dumps(result)


def test_monitoring_api_lists_and_404s():
    client = TestClient(app)
    response = client.get("/api/api-monitoring/failures")
    assert response.status_code == 200
    assert "failures" in response.json()
    assert client.get("/api/api-monitoring/failures/apifail_missing").status_code == 404
