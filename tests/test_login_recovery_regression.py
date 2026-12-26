"""Regression tests for P0 unexpected login recovery, PBKDF2 password hashing, and 401/403 handling."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from core import app_security
from web.server import app

ROOT = Path(__file__).resolve().parent.parent


def test_placeholder_master_key_never_enables_auth():
    assert app_security.is_real_master_key("change_me_to_a_real_key_123456") is False
    assert app_security.is_real_master_key("your_api_key_here_123456") is False
    assert app_security.is_real_master_key("short") is False


def test_pbkdf2_password_hash_roundtrip():
    pw = "Correct-Horse-Battery-Staple-2026!"
    hashed = app_security.hash_password(pw)
    assert hashed.startswith("pbkdf2_sha256$")
    assert pw not in hashed
    assert app_security.verify_password(pw, hashed) is True
    assert app_security.verify_password("wrong-password", hashed) is False


def test_auth_status_and_frontend_403_guard():
    client = TestClient(app)
    res = client.get("/api/auth/status")
    assert res.status_code == 200
    assert "auth_enabled" in res.json()

    # V4 MAP capabilities must not be blocked by V5 step-up gate when auth is disabled
    cap = client.get("/api/map/capabilities")
    assert cap.status_code == 200

    api_client_js = (ROOT / "web" / "static" / "api-client.js").read_text(encoding="utf-8")
    assert "isDomain403" in api_client_js

    app_js = (ROOT / "web" / "static" / "app.js").read_text(encoding="utf-8")
    assert "/api/auth/status" in app_js
    assert "if (!st.auth_enabled)" in app_js
