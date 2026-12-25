"""SNMK V4.5 Email Security & Data Breach Intelligence tests (synthetic fixtures & mocked HIBP)."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.email_security import service as svc
from web.email_security_api import email_security_router


@pytest.fixture()
def client():
    app = FastAPI()
    app.include_router(email_security_router)
    with TestClient(app) as tc:
        yield tc


def test_validation_and_gamail_typo_detection():
    empty = svc.validate_email_address("")
    assert empty["status"] == "INVALID_SYNTAX"

    no_at = svc.validate_email_address("alice.example.com")
    assert no_at["status"] == "INVALID_SYNTAX"

    multi_at = svc.validate_email_address("a@b@example.com")
    assert multi_at["status"] == "INVALID_SYNTAX"

    typo = svc.validate_email_address("alice@gamail.com")
    assert typo["valid"] is True
    assert typo["status"] == "POSSIBLE_TYPO"
    assert typo["typo_suggestion"]["suggested_domain"] == "gmail.com"
    assert typo["domain"] == "gamail.com"  # never silently modified!

    valid = svc.validate_email_address("alice@example.com")
    assert valid["status"] == "VALID_SYNTAX"
    assert valid["typo_suggestion"] is None
    assert "alice@" not in valid["masked_email"]

    uni = svc.validate_email_address("user@münchen.de")
    assert uni["valid"] is True
    assert uni["normalized_domain"].startswith("xn--")


def test_hibp_gates_not_configured_consent_and_ownership(monkeypatch):
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setenv("HIBP_ENABLED", "false")
    res = asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=True, ownership_verified=True))
    assert res["status"] == "NOT_CONFIGURED"
    assert res["lookup_performed"] is False

    monkeypatch.setenv("HIBP_ENABLED", "true")
    monkeypatch.setenv("HIBP_API_KEY", "SYNTHETIC_KEY")
    no_consent = asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=False, ownership_verified=True))
    assert no_consent["status"] == "CONSENT_REQUIRED"

    no_owner = asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=True, ownership_verified=False))
    assert no_owner["status"] == "OWNERSHIP_REQUIRED"


def _mock_hibp_client(monkeypatch, response: httpx.Response):
    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, headers=None):
            return response

    monkeypatch.setenv("HIBP_ENABLED", "true")
    monkeypatch.setenv("HIBP_API_KEY", "SYNTHETIC_KEY")
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)


def test_hibp_responses_and_xss_sanitization(monkeypatch):
    # 404 -> NO_MATCHES
    _mock_hibp_client(monkeypatch, httpx.Response(404))
    r404 = asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=True, ownership_verified=True))
    assert r404["status"] == "NO_MATCHES"
    assert r404["lookup_performed"] is True

    # 401 -> INVALID_KEY
    _mock_hibp_client(monkeypatch, httpx.Response(401))
    assert asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=True, ownership_verified=True))["status"] == "INVALID_KEY"

    # 429 -> RATE_LIMITED
    _mock_hibp_client(monkeypatch, httpx.Response(429, headers={"Retry-After": "12"}))
    r429 = asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=True, ownership_verified=True))
    assert r429["status"] == "RATE_LIMITED"
    assert r429["retry_after"] == "12"

    # 503 -> SERVICE_UNAVAILABLE
    _mock_hibp_client(monkeypatch, httpx.Response(503))
    assert asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=True, ownership_verified=True))["status"] == "SERVICE_UNAVAILABLE"

    # Invalid JSON -> INVALID_RESPONSE
    _mock_hibp_client(monkeypatch, httpx.Response(200, text="not-json"))
    assert asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=True, ownership_verified=True))["status"] == "INVALID_RESPONSE"

    # Valid matches + duplicate dedupe + unsafe HTML stripped
    sample = [
        {
            "Name": "ExampleBreach",
            "Title": "Example Breach",
            "Domain": "example.org",
            "BreachDate": "2024-05-01",
            "PwnCount": 1200,
            "Description": "<script>alert(1)</script>Exposed <b>records</b>.",
            "DataClasses": ["Email addresses", "Passwords"],
            "IsVerified": True,
        },
        {
            "Name": "ExampleBreach",
            "Title": "Example Breach",
            "Domain": "example.org",
            "BreachDate": "2024-05-01",
            "PwnCount": 1200,
            "Description": "Duplicate entry",
            "DataClasses": ["Email addresses"],
            "IsVerified": True,
        },
    ]
    _mock_hibp_client(monkeypatch, httpx.Response(200, json=sample))
    r200 = asyncio.run(svc.check_hibp_breaches("alice@example.com", consent=True, ownership_verified=True))
    assert r200["status"] == "MATCHES_FOUND"
    assert r200["breach_count"] == 1
    assert "<script>" not in r200["breaches"][0]["description"]
    assert r200["priority"]["priority"] == "URGENT"
    assert len(r200["recommendations"]) >= 1


def test_headers_phishing_checklist_and_report(client):
    hdr = client.post(
        "/api/email-security/analyze-headers",
        json={
            "headers": "From: ceo@example.com\r\nReply-To: attacker@evil.test\r\nAuthentication-Results: spf=fail dkim=pass dmarc=fail\r\n"
        },
    )
    assert hdr.status_code == 200
    assert hdr.json()["spf"] == "fail"
    assert hdr.json()["dmarc"] == "fail"
    assert len(hdr.json()["warnings"]) >= 2

    ph = client.post(
        "/api/email-security/phishing-check",
        json={"message": "URGENT! Send your OTP and password immediately!"},
    )
    assert ph.status_code == 200
    codes = {i["code"] for i in ph.json()["indicators"]}
    assert "URGENCY" in codes and "OTP_REQUEST" in codes and "PASSWORD_REQUEST" in codes

    chk = client.post("/api/email-security/checklist", json={"completed_ids": ["change_pw", "enable_mfa"]})
    assert chk.status_code == 200
    assert chk.json()["completed_count"] == 2
    assert chk.headers["cache-control"] == "private, no-store"

    csv_rpt = client.post(
        "/api/email-security/report",
        json={
            "format": "csv",
            "payload": {
                "email": "alice@example.com",
                "status": "MATCHES_FOUND",
                "breaches": [{"title": "=SUM(1,2)", "domain": "bad.example", "breach_date": "2024-01-01", "pwn_count": 10, "is_verified": True, "data_classes": ["Emails"]}],
            },
        },
    )
    assert csv_rpt.status_code == 200
    assert "'=SUM(1,2)" in csv_rpt.json()["content"]
    assert "alice@example.com" not in csv_rpt.json()["content"]


def test_eml_analyze_endpoint_flags_risky_attachment_without_executing(client):
    import io

    raw_eml = (
        b"From: sender@example.com\r\n"
        b"Reply-To: spoof@evil.test\r\n"
        b"Subject: Synthetic Invoice\r\n"
        b"Authentication-Results: spf=fail dkim=none dmarc=fail\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n"
        b"--B1\r\nContent-Type: text/plain\r\n\r\nHello world\r\n"
        b"--B1\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=\"invoice.exe\"\r\n\r\nMZfake\r\n"
        b"--B1--\r\n"
    )
    res = client.post(
        "/api/email-security/eml/analyze",
        files={"file": ("synthetic.eml", io.BytesIO(raw_eml), "message/rfc822")},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ANALYZED"
    assert body["attachment_count"] == 1
    assert body["attachments"][0]["executed"] is False
    assert body["spf"] == "fail"
    assert any("invoice.exe" in w for w in body["warnings"])

    empty = client.post(
        "/api/email-security/eml/analyze",
        files={"file": ("empty.eml", io.BytesIO(b""), "message/rfc822")},
    )
    assert empty.status_code == 200
    assert empty.json()["status"] == "EMPTY"


def test_hibp_user_agent_and_local_rate_limit(monkeypatch):
    captured = []

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, headers=None):
            captured.append({"url": url, "headers": dict(headers or {})})
            return httpx.Response(404)

    svc._HIBP_RATE_EVENTS.clear()
    monkeypatch.setenv("HIBP_ENABLED", "true")
    monkeypatch.setenv("HIBP_API_KEY", "00000000000000000000000000000000")
    monkeypatch.setenv("HIBP_RATE_LIMIT", "1")
    monkeypatch.setenv("HIBP_RATE_WINDOW_SECONDS", "60")
    monkeypatch.delenv("HIBP_USER_AGENT", raising=False)
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    first = asyncio.run(
        svc.check_hibp_breaches(
            "account-exists@hibp-integration-tests.com",
            consent=True,
            ownership_verified=True,
        )
    )
    second = asyncio.run(
        svc.check_hibp_breaches(
            "account-exists@hibp-integration-tests.com",
            consent=True,
            ownership_verified=True,
        )
    )

    assert first["status"] == "NO_MATCHES"
    assert second["status"] == "RATE_LIMITED"
    assert captured[0]["headers"]["user-agent"] == "SNMK-VAPT/4.5"
    assert captured[0]["headers"]["hibp-api-key"] == "00000000000000000000000000000000"
    assert "account-exists@hibp-integration-tests.com" not in str(captured)
