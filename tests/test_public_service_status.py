"""Offline tests for public vendor availability checks."""
import asyncio
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from core.integrations.service_status import GitHubStatusAdapter, CloudflareStatusAdapter


@pytest.mark.parametrize("adapter", [GitHubStatusAdapter(), CloudflareStatusAdapter()])
@pytest.mark.parametrize("indicator,expected", [
    ("none", "CONNECTED"), ("minor", "DEGRADED"), ("major", "DEGRADED"),
    ("critical", "DEGRADED"), ("maintenance", "DEGRADED"), ("unknown", "ERROR"),
])
def test_vendor_status(adapter, indicator, expected):
    with patch("core.integrations.service_status.httpx.AsyncClient") as client:
        session = client.return_value.__aenter__.return_value
        session.get = AsyncMock(return_value=httpx.Response(
            200, json={"status": {"indicator": indicator, "description": "ignored external content"}}
        ))
        result = asyncio.run(adapter.test_connection(
            {"api_key": "synthetic-secret"}, "https://example.invalid/"
        ))
        assert result["status"] == expected
        assert result["success"] == (indicator == "none")
        assert adapter.get_credential_fields() == []
        assert session.get.call_args.args == (adapter.status_url,)
        assert "synthetic-secret" not in str(session.get.call_args)
        assert "ignored external content" not in str(result)


@pytest.mark.parametrize("code", [301, 403, 429, 500])
def test_http_error(code):
    with patch("core.integrations.service_status.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=httpx.Response(code)
        )
        assert asyncio.run(GitHubStatusAdapter().test_connection({}))["success"] is False


def test_network_failure():
    with patch("core.integrations.service_status.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = AsyncMock(
            side_effect=httpx.ConnectError("private diagnostics")
        )
        result = asyncio.run(CloudflareStatusAdapter().test_connection({}))
        assert result["status"] == "UNREACHABLE"
        assert "private diagnostics" not in str(result)
