"""Offline contract tests for HIBP; no real accounts or credentials."""
import asyncio
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from core.integrations.hibp import HIBPAdapter


def run_check(status, payload):
    response = httpx.Response(status, json=payload)
    with patch("core.integrations.hibp.httpx.AsyncClient") as client:
        session = client.return_value.__aenter__.return_value
        session.get = AsyncMock(return_value=response)
        result = asyncio.run(HIBPAdapter().test_connection(
            {"api_key": "synthetic-secret"}, "https://example.invalid/"
        ))
        session.get.assert_awaited_once_with(
            "https://haveibeenpwned.com/api/v3/latestBreach",
            headers={"User-Agent": "SNMK-Breach-Awareness/1.0", "Accept": "application/json"},
        )
        client.assert_called_once_with(timeout=8.0, follow_redirects=False, trust_env=False)
    return result


def test_public_metadata_only():
    adapter = HIBPAdapter()
    assert adapter.get_credential_fields() == []
    result = run_check(200, {
        "AddedDate": "2025-01-01T00:00:00Z",
        "Description": "<script>ignored</script>",
        "Name": "Example",
    })
    assert result["success"] is True
    assert result["details"]["latest_breach_added_at"] == "2025-01-01T00:00:00+00:00"
    assert result["details"]["account_compromise_confirmed"] is False
    assert "Description" not in str(result)
    assert "synthetic-secret" not in str(result)


@pytest.mark.parametrize("status", [301, 401, 403, 404, 429, 500])
def test_http_failure_is_not_success(status):
    result = run_check(status, {})
    assert result["success"] is False
    assert result["status"] == "ERROR"


@pytest.mark.parametrize("payload", [{}, [], {"AddedDate": "invalid"}, {"AddedDate": "2025-01-01"}])
def test_malformed_payload_is_not_success(payload):
    assert run_check(200, payload)["success"] is False


def test_network_failure():
    with patch("core.integrations.hibp.httpx.AsyncClient") as client:
        session = client.return_value.__aenter__.return_value
        session.get = AsyncMock(side_effect=httpx.ConnectError("private diagnostic"))
        result = asyncio.run(HIBPAdapter().test_connection({}))
    assert result["status"] == "UNREACHABLE"
    assert result["success"] is False
    assert "private diagnostic" not in str(result)
