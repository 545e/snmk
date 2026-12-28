"""Regression tests for keyless local Ollama integration, model discovery, inference testing, and Copilot."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from core.ai_models import ai_model_manager
from core.integrations.ai_providers import OllamaLocalAdapter
from core.integrations.registry import integration_registry
from core.llm_client import SWALLMClient
from web.server import app


def _mock_resp(status: int, json_data=None):
    res = MagicMock(spec=httpx.Response)
    res.status_code = status
    res.json.return_value = json_data if json_data is not None else {}
    return res


def test_ollama_keyless_config_and_edit_preserves_id():
    saved = integration_registry.save_integration(
        provider_id="ollama",
        display_name="Ministral Local AI",
        credentials={"base_url": "http://127.0.0.1:11435"},
        endpoint_url="http://127.0.0.1:11435",
        config={"default_model": "ministral-3:3b", "is_default": True},
    )
    iid = saved["id"]

    # Edit existing integration without creating duplicates
    edited = integration_registry.save_integration(
        provider_id="ollama",
        display_name="Ministral Local AI",
        credentials={"base_url": "http://127.0.0.1:11435"},
        endpoint_url="http://127.0.0.1:11435",
        config={"default_model": "qwen2.5-coder:3b", "is_default": True},
        integration_id=iid,
    )
    assert edited["id"] == iid
    assert edited["config"]["default_model"] == "qwen2.5-coder:3b"

    client = SWALLMClient()
    status = client.get_status()
    assert status["provider"] == "ollama"
    assert status["model"] == "qwen2.5-coder:3b"
    assert status["base_url"] == "http://127.0.0.1:11435"
    assert status["mode"] == "llm_assisted"
    assert status["requires_api_key"] is False


def test_ollama_tags_and_model_installed_vs_missing():
    adapter = OllamaLocalAdapter()

    async def _run():
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_resp(200, {"models": [{"name": "ministral-3:3b"}]})
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = None

        with patch("core.integrations.ai_providers.httpx.AsyncClient", return_value=mock_client):
            tags = await adapter.list_installed_models("http://127.0.0.1:11435")
            assert tags["success"] is True
            assert tags["status"] == "SERVER_REACHABLE"
            assert tags["models"] == ["ministral-3:3b"]

            installed = await adapter.test_connection({}, endpoint_url="http://127.0.0.1:11435", configured_model="ministral-3:3b")
            assert installed["success"] is True
            assert installed["status"] == "MODEL_INSTALLED"
            assert installed["inference_verified"] is False

            missing = await adapter.test_connection({}, endpoint_url="http://127.0.0.1:11435", configured_model="llama3.2:latest")
            assert missing["success"] is False
            assert missing["status"] == "MODEL_MISSING"
            assert missing["server_reachable"] is True
            assert missing["model_installed"] is False
            assert missing["inference_verified"] is False

    asyncio.run(_run())


def test_ollama_inference_verified_timeout_and_failure():
    adapter = OllamaLocalAdapter()

    async def _run():
        # Success
        ok_client = AsyncMock()
        ok_client.post.return_value = _mock_resp(200, {"choices": [{"message": {"content": "SNMK local inference verified."}}]})
        ok_client.__aenter__.return_value = ok_client
        ok_client.__aexit__.return_value = None
        with patch("core.integrations.ai_providers.httpx.AsyncClient", return_value=ok_client):
            res = await adapter.test_inference(endpoint_url="http://127.0.0.1:11435", model="ministral-3:3b")
            assert res["success"] is True
            assert res["status"] == "INFERENCE_VERIFIED"
            assert res["model"] == "ministral-3:3b"
            assert "SNMK local inference verified." in res["response"]

        # Timeout
        to_client = AsyncMock()
        to_client.post.side_effect = httpx.ReadTimeout("timed out")
        to_client.__aenter__.return_value = to_client
        to_client.__aexit__.return_value = None
        with patch("core.integrations.ai_providers.httpx.AsyncClient", return_value=to_client):
            res_to = await adapter.test_inference(endpoint_url="http://127.0.0.1:11435", model="ministral-3:3b", timeout_seconds=10)
            assert res_to["success"] is False
            assert res_to["status"] == "TIMEOUT"

        # HTTP 500 error
        err_client = AsyncMock()
        err_client.post.return_value = _mock_resp(500, {})
        err_client.__aenter__.return_value = err_client
        err_client.__aexit__.return_value = None
        with patch("core.integrations.ai_providers.httpx.AsyncClient", return_value=err_client):
            res_err = await adapter.test_inference(endpoint_url="http://127.0.0.1:11435", model="ministral-3:3b")
            assert res_err["success"] is False
            assert res_err["status"] == "ERROR"

    asyncio.run(_run())


def test_copilot_uses_keyless_ollama_and_falls_back_truthfully():
    integration_registry.save_integration(
        provider_id="ollama",
        display_name="Ministral Local AI",
        credentials={"base_url": "http://127.0.0.1:11435"},
        endpoint_url="http://127.0.0.1:11435",
        config={"default_model": "ministral-3:3b", "is_default": True},
    )
    client = TestClient(app)

    ok_client = AsyncMock()
    ok_client.post.return_value = _mock_resp(200, {"choices": [{"message": {"content": "Defensive guidance from local ministral-3:3b."}}]})
    ok_client.__aenter__.return_value = ok_client
    ok_client.__aexit__.return_value = None

    with patch("core.llm_client.httpx.AsyncClient", return_value=ok_client):
        r = client.post("/api/copilot/chat", json={"message": "Summarize saved findings"})
        assert r.status_code == 200
        body = r.json()
        assert body["success"] is True
        assert body["provider"] == "ollama"
        assert body["model"] == "ministral-3:3b"
        assert body["status"] == "INFERENCE_VERIFIED"
        assert "ministral-3:3b" in body["reply"]

    # Cloud provider without API key still falls back to heuristic
    cloud = SWALLMClient(provider="openai", model="gpt-4o", api_key=None)
    assert cloud.get_status()["provider"] == "heuristic"
    assert cloud.get_status()["mode"] == "heuristic_fallback"
