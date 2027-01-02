"""SNMK — Comprehensive API Keys & Secrets Verification Suite (Isolated DB & Mocked Providers).

Tests all 44 registered providers, tier classifications, discontinued SecurityHeaders.com
blocking, Free Keyless Local Security Headers Analyzer, credential masking/rotation/deletion,
and mocked provider error states (missing key, invalid key, timeout, rate limit, keyless).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from core.database import Database
from core.integrations.registry import IntegrationRegistry


REQUIRED_PROVIDERS = {
    "openai", "groq", "ollama", "openrouter", "anthropic",
    "virustotal", "nvd", "osv", "hibp", "abuseipdb",
    "alienvault_otx", "urlhaus", "metadefender",
    "ipinfo", "ip2location", "ipinfodb", "rdap", "ripestat",
    "shodan", "censys",
    "aws", "azure", "gcp", "ms_sentinel", "crowdstrike",
    "elastic_security", "splunk", "wazuh",
    "defectdojo", "owasp_zap", "bettercap", "tenable",
    "slack", "securityheaders", "local_security_headers",
}


@pytest.fixture()
def isolated_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide an isolated SQLite DB and IntegrationRegistry so production DB is untouched."""
    iso_db = Database(str(tmp_path / "isolated_apikeys.db"))
    monkeypatch.setattr("core.database.db", iso_db)
    monkeypatch.setattr("core.integrations.registry.db", iso_db)
    reg = IntegrationRegistry()
    return reg


def test_all_required_providers_registered_and_classified(isolated_registry: IntegrationRegistry):
    providers = isolated_registry.list_supported_providers()
    by_id = {p["provider_id"]: p for p in providers}
    assert len(by_id) >= 44
    missing = REQUIRED_PROVIDERS - set(by_id.keys())
    assert not missing, f"Missing required providers: {missing}"

    assert by_id["local_security_headers"]["free_tier"] == "free_keyless"
    assert by_id["local_security_headers"]["keyless"] is True
    assert by_id["local_security_headers"]["discontinued"] is False

    assert by_id["securityheaders"]["discontinued"] is True
    assert by_id["securityheaders"]["free_tier"] == "discontinued"
    assert by_id["securityheaders"]["recommended_replacement"] == "local_security_headers"

    assert by_id["ipinfodb"]["free_tier"] == "legacy"
    assert by_id["ipinfodb"]["deprecated"] is True

    assert by_id["ollama"]["free_tier"] == "free_local"
    assert by_id["nvd"]["free_tier"] == "free_keyless"
    assert by_id["osv"]["free_tier"] == "free_keyless"
    assert by_id["rdap"]["free_tier"] == "free_keyless"
    assert by_id["ripestat"]["free_tier"] == "free_keyless"


def test_discontinued_securityheaders_blocked_from_new_config(isolated_registry: IntegrationRegistry):
    with pytest.raises(ValueError, match="discontinued"):
        isolated_registry.save_integration(
            provider_id="securityheaders",
            display_name="Should Fail",
            credentials={"api_key": "fake-key-12345"},
        )

    adapter = isolated_registry.get_adapter("securityheaders")
    assert adapter is not None
    res = asyncio.run(adapter.test_connection({"api_key": "fake-key-12345"}))
    assert res["success"] is False
    assert res["status"] == "DISCONTINUED"


def test_local_security_headers_keyless_self_check(isolated_registry: IntegrationRegistry):
    adapter = isolated_registry.get_adapter("local_security_headers")
    assert adapter is not None
    res = asyncio.run(adapter.test_connection({}))
    assert res["success"] is True
    assert res["status"] == "CONNECTED"


def test_credential_masking_rotation_and_deletion(isolated_registry: IntegrationRegistry):
    secret_v1 = "sk-fictional-test-secret-alpha-1111"
    secret_v2 = "sk-fictional-test-secret-beta-2222"

    saved = isolated_registry.save_integration(
        provider_id="openai",
        display_name="OpenAI Fictional Test",
        credentials={"api_key": secret_v1},
        config={"default_model": "gpt-4o-mini"},
    )
    iid = saved["id"]
    assert saved["status"] == "CONFIGURED"  # Never VERIFIED/CONNECTED just from saving
    assert secret_v1 not in str(saved)
    assert "***" in saved["masked_credentials"]["api_key"]

    rotated = isolated_registry.rotate_credential(iid, {"api_key": secret_v2})
    assert secret_v2 not in str(rotated)
    assert rotated["config_version"] >= 2
    assert rotated["status"] == "CONFIGURED"

    assert isolated_registry.delete_integration(iid) is True
    assert isolated_registry.get_integration(iid) is None


def test_mocked_provider_states_missing_invalid_timeout_ratelimit(isolated_registry: IntegrationRegistry):
    adapter = isolated_registry.get_adapter("virustotal")
    assert adapter is not None

    # 1. Missing key -> NOT_CONFIGURED
    res_missing = asyncio.run(adapter.test_connection({}))
    assert res_missing["success"] is False
    assert res_missing["status"] == "NOT_CONFIGURED"

    # 2. Invalid key (HTTP 401) -> AUTHENTICATION_FAILED
    mock_401 = httpx.Response(401, json={"error": {"message": "Wrong API key"}})
    with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=mock_401)):
        res_401 = asyncio.run(adapter.test_connection({"api_key": "vt-fictional-bad"}))
    assert res_401["success"] is False
    assert res_401["status"] == "AUTHENTICATION_FAILED"

    # 3. Rate limited (HTTP 429) -> RATE_LIMITED
    mock_429 = httpx.Response(429, json={"error": {"message": "Quota exceeded"}})
    with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=mock_429)):
        res_429 = asyncio.run(adapter.test_connection({"api_key": "vt-fictional-429"}))
    assert res_429["success"] is False
    assert res_429["status"] == "RATE_LIMITED"

    # 4. Timeout / unreachable -> UNREACHABLE
    with patch("httpx.AsyncClient.get", new=AsyncMock(side_effect=httpx.ConnectTimeout("timed out"))):
        res_to = asyncio.run(adapter.test_connection({"api_key": "vt-fictional-timeout"}))
    assert res_to["success"] is False
    assert res_to["status"] == "UNREACHABLE"


def test_manual_security_headers_api_redacts_secrets():
    from web.server import app
    client = TestClient(app)
    raw = (
        "HTTP/1.1 200 OK\n"
        "Authorization: Bearer super-secret-jwt-token-9999\n"
        "Set-Cookie: sessionid=secretcookieval123; HttpOnly; Secure; SameSite=Strict\n"
        "X-Content-Type-Options: nosniff\n"
        "Referrer-Policy: strict-origin-when-cross-origin\n"
    )
    res = client.post(
        "/api/v1/security-headers/manual-analyze",
        json={"raw_headers": raw, "target_url": "https://example.local/", "save_to_history": False},
    )
    assert res.status_code == 200
    body = res.json()
    text_dump = str(body)
    assert "super-secret-jwt-token-9999" not in text_dump
    assert "secretcookieval123" not in text_dump
    assert "[REDACTED]" in text_dump
    assert body["score"] >= 0
