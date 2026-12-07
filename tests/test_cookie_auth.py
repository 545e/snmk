"""Tests for httpOnly cookie authentication and CSRF protection."""

from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.requests import Request

import core.app_security as security
from web.server import app


def _config(**overrides):
    values = {
        "SWA_AUTH_ENABLED": True,
        "SWA_MASTER_API_KEY": "a-real-master-key-of-sufficient-length",
        "SWA_OPERATOR_PASSWORD": "",
        "SWA_OPERATOR_PASSWORD_HASH": "",
        "SWA_OPERATOR_TOTP_SECRET": "",
        "SWA_DEFAULT_ROLE": "auditor",
    }
    values.update(overrides)
    return patch.multiple(security, **values)


def test_login_sets_httponly_cookie():
    response = TestClient(app).post("/api/auth/login", json={})
    assert response.status_code == 200
    cookie = response.headers.get("set-cookie", "").lower()
    assert "snmk_session=" in cookie
    assert "httponly" in cookie
    assert "samesite=strict" in cookie


def test_v1_login_sets_cookie_and_logout_revokes_it():
    client = TestClient(app)
    login = client.post("/api/v1/auth/login", json={})
    assert login.status_code == 200
    token = login.json()["data"]["token"]
    assert "snmk_session" in login.headers.get("set-cookie", "")

    logout = client.post("/api/v1/auth/logout")
    assert logout.status_code == 200
    assert logout.json()["data"]["session_revoked"] is True
    assert security.verify_session_token(token) is None


def test_authenticate_request_accepts_the_cookie():
    token = security.create_session(identity="cookie-user", role="admin")
    try:
        with _config():
            scope = {
                "type": "http",
                "headers": [(b"cookie", f"snmk_session={token}".encode())],
                "query_string": b"",
            }
            ctx = security.authenticate_request(Request(scope))
        assert ctx.authenticated is True
        assert ctx.identity == "cookie-user"
        assert ctx.role == "admin"
    finally:
        security.revoke_session(token)


def test_cookie_state_change_requires_csrf_header():
    token = security.create_session(identity="csrf-user", role="admin")
    try:
        with _config():
            client = TestClient(app)
            client.cookies.set("snmk_session", token)

            blocked = client.post("/api/findings/metrics")
            assert blocked.status_code == 403
            assert "CSRF" in blocked.json()["detail"]

            allowed = client.post("/api/findings/metrics", headers={"X-Requested-With": "SNMK"})
            # Passed the CSRF/auth gate; the route itself only supports GET.
            assert allowed.status_code == 405
    finally:
        security.revoke_session(token)


def test_header_credential_does_not_need_csrf_header():
    token = security.create_session(identity="header-user", role="admin")
    try:
        with _config():
            client = TestClient(app)
            response = client.post(
                "/api/findings/metrics",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert response.status_code == 405
    finally:
        security.revoke_session(token)
