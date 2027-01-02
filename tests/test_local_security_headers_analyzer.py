"""Tests for SNMK Free Local Security Headers Analyzer & Discontinued Provider Replacement."""
from __future__ import annotations

import asyncio
import json

from core.integrations.provider_metadata import enrich_provider_dict
from core.integrations.registry import KEYLESS_PROVIDER_IDS, integration_registry
from core.integrations.security_tooling import LocalSecurityHeadersAdapter, SecurityHeadersAdapter
from core.web_security.manual_import import (
    CORE_SECURITY_HEADERS,
    analyze_manual_headers,
    parse_raw_headers,
    redact_header_value,
)


def test_empty_input_returns_honest_unknown_states():
    res = analyze_manual_headers("")
    assert res["empty"] is True
    assert res["grade"] == "N/A"
    assert res["score"] is None
    assert len(res["core_summary"]) == 6
    assert all(h["state"] == "unknown" for h in res["core_summary"])


def test_malformed_lines_are_skipped_without_crashing():
    raw = "NOT A HEADER\n!!!bad: value\n\n# comment\nX-Content-Type-Options: nosniff\n"
    parsed = parse_raw_headers(raw)
    assert len(parsed["malformed_lines"]) == 2
    assert parsed["headers"]["x-content-type-options"] == ["nosniff"]

    res = analyze_manual_headers(raw)
    assert res["empty"] is False
    assert len(res["malformed_lines"]) == 2


def test_sensitive_headers_and_cookies_are_redacted_before_storage_or_display():
    raw = "\n".join([
        "HTTP/1.1 200 OK",
        "Authorization: Bearer super_secret_jwt_12345",
        "X-API-Key: sk-secret-key-99999",
        "Cookie: sid=my_private_cookie_value",
        "Set-Cookie: session_id=SECRET_COOKIE_VAL; HttpOnly; Secure; SameSite=Lax",
        "X-Content-Type-Options: nosniff",
    ])
    res = analyze_manual_headers(raw, target_url="https://synthetic.example.test/")
    serialized = json.dumps(res)
    for secret in ("super_secret_jwt_12345", "sk-secret-key-99999", "my_private_cookie_value", "SECRET_COOKIE_VAL"):
        assert secret not in serialized, f"Secret leaked in analyzer output: {secret}"
    assert res["redacted_count"] >= 4
    assert any("HttpOnly" in c and "[REDACTED]" in c for c in res["redacted_set_cookie"])
    assert redact_header_value("Proxy-Authorization", "Basic abcdef") == "[REDACTED]"


def test_all_six_core_headers_classified_accurately():
    raw = "\n".join([
        "HTTP/1.1 200 OK",
        "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "X-Frame-Options: DENY",
        "X-Content-Type-Options: nosniff",
        "Referrer-Policy: strict-origin-when-cross-origin",
        # Permissions-Policy intentionally omitted -> missing
    ])
    res = analyze_manual_headers(raw, target_url="https://synthetic.example.test/")
    states = {h["header"]: h["state"] for h in res["core_summary"]}
    assert set(states.keys()) == set(CORE_SECURITY_HEADERS)
    assert states["X-Content-Type-Options"] == "present"
    assert states["X-Frame-Options"] == "present"
    assert states["Referrer-Policy"] == "present"
    assert states["Strict-Transport-Security"] == "present"
    assert states["Content-Security-Policy"] == "misconfigured"
    assert states["Permissions-Policy"] == "missing"


def test_free_local_adapter_and_discontinued_provider_metadata():
    assert "local_security_headers" in KEYLESS_PROVIDER_IDS
    local_adapter = integration_registry.get_adapter("local_security_headers")
    assert isinstance(local_adapter, LocalSecurityHeadersAdapter)
    assert local_adapter.get_credential_fields() == []

    probe = asyncio.run(local_adapter.test_connection({}))
    assert probe["success"] is True
    assert probe["status"] == "CONNECTED"

    old_adapter = SecurityHeadersAdapter()
    assert "Discontinued" in old_adapter.display_name
    meta = enrich_provider_dict({"provider_id": "securityheaders"})
    assert meta["discontinued"] is True
    assert meta["recommended_replacement"] == "local_security_headers"
