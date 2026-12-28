"""
SWA AI — AI Provider Adapters
Implements adapters for OpenAI, Anthropic, Google Gemini, OpenRouter, and Local/Ollama.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlparse

import httpx

from core.integrations.base import BaseIntegrationAdapter
from core.integrations.endpoint_policy import (
    EndpointPolicyError,
    validate_integration_endpoint,
)
from core.error_sanitizer import safe_error


class OpenAIAdapter(BaseIntegrationAdapter):
    provider_id = "openai"
    display_name = "OpenAI"
    category = "ai_provider"
    description = "GPT-4o, GPT-4 Turbo, GPT-3.5, and reasoning models for vulnerability triage and remediation."
    documentation_url = "https://platform.openai.com/docs/api-reference"
    required_permissions = ["Model Query / Chat Completions"]
    setup_instructions = "1. Sign in to platform.openai.com -> API keys.\n2. Create a new secret key and paste below."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "sk-..."},
            {"key": "base_url", "label": "Base URL (Optional)", "type": "text", "required": False, "placeholder": "https://api.openai.com/v1"}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        custom_base = (endpoint_url or credentials.get("base_url") or "https://api.openai.com/v1").rstrip("/")
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "OpenAI API key missing.", "latency_ms": 0}
        parsed = urlparse(custom_base)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return {"success": False, "status": "ERROR", "message": "Invalid base URL scheme.", "latency_ms": 0}
        try:
            # The provider's own key is about to be sent to this host, so the
            # endpoint has to be a public address and -- unless the operator
            # deliberately configured a gateway -- an approved OpenAI host.
            safe_base = validate_integration_endpoint(
                custom_base, provider_id=self.provider_id
            )
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "message": safe_error("Provider blocked the request.", exc), "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(base_url=safe_base, timeout=8.0) as client:
                res = await client.get("/models", headers={"Authorization": f"Bearer {api_key}"})
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    models = [m.get("id") for m in res.json().get("data", [])][:5]
                    return {"success": True, "status": "CONNECTED", "message": f"Connected. Available models: {', '.join(models)}", "latency_ms": latency}
                elif res.status_code in (401, 403):
                    return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid OpenAI API key.", "latency_ms": latency}
                return {"success": False, "status": "ERROR", "message": f"OpenAI HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class AnthropicAdapter(BaseIntegrationAdapter):
    provider_id = "anthropic"
    display_name = "Anthropic Claude"
    category = "ai_provider"
    description = "Claude 3.5 Sonnet, Claude 3 Opus, and Claude 3 Haiku for deep code analysis and security auditing."
    documentation_url = "https://docs.anthropic.com/en/api/getting-started"
    required_permissions = ["Messages API Access"]
    setup_instructions = "1. Sign in to console.anthropic.com -> Settings -> API Keys.\n2. Create key and paste below."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "sk-ant-..."}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Anthropic API key missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={"x-api-key": api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                    json={"model": "claude-3-haiku-20240307", "max_tokens": 5, "messages": [{"role": "user", "content": "ping"}]}
                )
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code in (200, 400):  # 400 with valid key means auth succeeded
                    return {"success": True, "status": "CONNECTED", "message": "Anthropic Claude API authenticated.", "latency_ms": latency}
                elif res.status_code in (401, 403):
                    return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid Anthropic API key.", "latency_ms": latency}
                return {"success": False, "status": "ERROR", "message": f"Anthropic HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class GoogleGeminiAdapter(BaseIntegrationAdapter):
    provider_id = "gemini"
    display_name = "Google Gemini"
    category = "ai_provider"
    description = "Gemini 1.5 Pro and Gemini 1.5 Flash for high-speed multi-modal threat analysis."
    documentation_url = "https://ai.google.dev/gemini-api/docs"
    required_permissions = ["Generative Language API Access"]
    setup_instructions = "1. In Google AI Studio (aistudio.google.com), click Get API Key.\n2. Paste the key below."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "AIzaSy..."}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Google Gemini API key missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://generativelanguage.googleapis.com/v1beta/models", params={"key": api_key})
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    models = [m.get("name", "").split("/")[-1] for m in res.json().get("models", [])][:4]
                    return {"success": True, "status": "CONNECTED", "message": f"Gemini API authenticated. Models: {', '.join(models)}", "latency_ms": latency}
                elif res.status_code in (400, 401, 403):
                    return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "Invalid Google Gemini API key.", "latency_ms": latency}
                return {"success": False, "status": "ERROR", "message": f"Gemini HTTP {res.status_code}", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class OpenRouterAdapter(BaseIntegrationAdapter):
    provider_id = "openrouter"
    display_name = "OpenRouter"
    category = "ai_provider"
    description = "Unified gateway to over 100+ state-of-the-art open-source and proprietary LLM models."
    documentation_url = "https://openrouter.ai/docs"
    required_permissions = ["OpenRouter Query Access"]
    setup_instructions = "1. Sign in to openrouter.ai -> Keys.\n2. Create key and paste below."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "API Key", "type": "password", "required": True, "placeholder": "sk-or-v1-..."}
        ]

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "OpenRouter API key missing.", "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                res = await client.get("https://openrouter.ai/api/v1/auth/key", headers={"Authorization": f"Bearer {api_key}"})
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    data = res.json().get("data", {})
                    return {"success": True, "status": "CONNECTED", "message": f"OpenRouter connected. Usage: {data.get('usage', 0)} USD.", "latency_ms": latency}
                return {"success": False, "status": "AUTHENTICATION_FAILED", "message": "OpenRouter key rejected.", "latency_ms": latency}
        except Exception as exc:
            return {"success": False, "status": "UNREACHABLE", "message": safe_error("Provider is unreachable.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}


class OllamaLocalAdapter(BaseIntegrationAdapter):
    provider_id = "ollama"
    display_name = "Ollama (Local LLM)"
    category = "ai_provider"
    description = "Run private, offline open-source models locally (Ministral, Llama 3, Qwen, DeepSeek)."
    documentation_url = "https://ollama.ai/"
    required_permissions = ["Localhost HTTP Connection"]
    setup_instructions = "1. Start Ollama locally ('ollama serve').\n2. Provide base URL (e.g., http://127.0.0.1:11434 or 11435). No API key required."

    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "base_url", "label": "Ollama Base URL", "type": "url", "required": True, "placeholder": "http://127.0.0.1:11434"}
        ]

    @staticmethod
    def _validate_base(custom_base: str) -> str:
        parsed = urlparse(custom_base)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise EndpointPolicyError("Invalid Ollama base URL.")
        return validate_integration_endpoint(
            custom_base,
            provider_id="ollama",
            allow_private_addresses=True,
        )

    async def list_installed_models(self, endpoint_url: str | None = None) -> dict[str, Any]:
        custom_base = (endpoint_url or "http://127.0.0.1:11434").strip().rstrip("/")
        try:
            safe_base = self._validate_base(custom_base)
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "models": [], "message": safe_error("Provider blocked the request.", exc), "latency_ms": 0}
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(base_url=safe_base, timeout=5.0) as client:
                res = await client.get("/api/tags")
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    models = [str(m.get("name")) for m in res.json().get("models", []) if m.get("name")]
                    return {
                        "success": True,
                        "status": "SERVER_REACHABLE",
                        "models": models,
                        "latency_ms": latency,
                        "message": f"Server reachable ({len(models)} installed model(s)).",
                    }
                return {"success": False, "status": "UNAVAILABLE", "models": [], "message": f"Ollama HTTP {res.status_code}", "latency_ms": latency}
        except httpx.TimeoutException:
            return {"success": False, "status": "TIMEOUT", "models": [], "message": "Timed out connecting to Ollama /api/tags.", "latency_ms": int((time.perf_counter() - start) * 1000)}
        except Exception as exc:
            return {"success": False, "status": "UNAVAILABLE", "models": [], "message": safe_error("Ollama is not running.", exc), "latency_ms": int((time.perf_counter() - start) * 1000)}

    async def test_connection(
        self,
        credentials: dict[str, str],
        endpoint_url: str | None = None,
        configured_model: str | None = None,
    ) -> dict[str, Any]:
        custom_base = (endpoint_url or (credentials or {}).get("base_url") or "http://127.0.0.1:11434").strip().rstrip("/")
        tags = await self.list_installed_models(custom_base)
        if not tags["success"]:
            return {
                "success": False,
                "status": tags["status"],
                "message": tags["message"],
                "latency_ms": tags["latency_ms"],
                "server_reachable": False,
                "model_installed": False,
                "inference_verified": False,
                "models": [],
            }
        models = tags["models"]
        if configured_model:
            installed = configured_model in models
            if installed:
                return {
                    "success": True,
                    "status": "MODEL_INSTALLED",
                    "message": f"Server reachable; model '{configured_model}' is installed (inference not yet tested).",
                    "latency_ms": tags["latency_ms"],
                    "server_reachable": True,
                    "model_installed": True,
                    "inference_verified": False,
                    "models": models,
                }
            return {
                "success": False,
                "status": "MODEL_MISSING",
                "message": f"Server reachable, but model '{configured_model}' is not installed. Installed: {', '.join(models) if models else 'none'}.",
                "latency_ms": tags["latency_ms"],
                "server_reachable": True,
                "model_installed": False,
                "inference_verified": False,
                "models": models,
            }
        return {
            "success": True,
            "status": "SERVER_REACHABLE",
            "message": f"Ollama server reachable (/api/tags OK). Installed models: {', '.join(models) if models else 'None installed'}",
            "latency_ms": tags["latency_ms"],
            "server_reachable": True,
            "model_installed": bool(models),
            "inference_verified": False,
            "models": models,
        }

    async def test_inference(
        self,
        credentials: dict[str, str] | None = None,
        endpoint_url: str | None = None,
        model: str | None = None,
        prompt: str | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        import os

        custom_base = (endpoint_url or (credentials or {}).get("base_url") or "http://127.0.0.1:11434").strip().rstrip("/")
        if not model:
            return {"success": False, "status": "NOT_CONFIGURED", "provider": "ollama", "model": None, "response": "", "latency_ms": 0, "message": "No Ollama model selected."}
        try:
            safe_base = self._validate_base(custom_base)
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "provider": "ollama", "model": model, "response": "", "latency_ms": 0, "message": safe_error("Provider blocked the request.", exc)}

        raw_timeout = timeout_seconds if timeout_seconds is not None else os.getenv("SNMK_OLLAMA_TIMEOUT_SECONDS", "90")
        try:
            bounded_timeout = max(5.0, min(float(raw_timeout), 300.0))
        except (TypeError, ValueError):
            bounded_timeout = 90.0

        v1_base = safe_base if safe_base.endswith("/v1") else f"{safe_base}/v1"
        test_prompt = (prompt or "Respond with exactly: SNMK local inference verified.").strip()
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(base_url=v1_base, timeout=bounded_timeout) as client:
                res = await client.post(
                    "/chat/completions",
                    json={
                        "model": model,
                        "messages": [{"role": "user", "content": test_prompt}],
                        "temperature": 0.1,
                        "max_tokens": 64,
                    },
                )
                latency = int((time.perf_counter() - start) * 1000)
                if res.status_code == 200:
                    data = res.json()
                    content = (
                        data.get("choices", [{}])[0].get("message", {}).get("content", "")
                    ).strip()
                    if content:
                        return {
                            "success": True,
                            "status": "INFERENCE_VERIFIED",
                            "provider": "ollama",
                            "model": model,
                            "response": content,
                            "latency_ms": latency,
                            "message": f"Inference verified with {model} in {latency} ms.",
                        }
                    return {
                        "success": False,
                        "status": "ERROR",
                        "provider": "ollama",
                        "model": model,
                        "response": "",
                        "latency_ms": latency,
                        "message": "Ollama returned an empty response.",
                    }
                if res.status_code == 404:
                    return {
                        "success": False,
                        "status": "MODEL_MISSING",
                        "provider": "ollama",
                        "model": model,
                        "response": "",
                        "latency_ms": latency,
                        "message": f"Model '{model}' not found on Ollama server.",
                    }
                return {
                    "success": False,
                    "status": "ERROR",
                    "provider": "ollama",
                    "model": model,
                    "response": "",
                    "latency_ms": latency,
                    "message": f"Ollama HTTP {res.status_code}",
                }
        except httpx.TimeoutException:
            return {
                "success": False,
                "status": "TIMEOUT",
                "provider": "ollama",
                "model": model,
                "response": "",
                "latency_ms": int((time.perf_counter() - start) * 1000),
                "message": f"Ollama inference timed out after {int(bounded_timeout)}s.",
            }
        except Exception as exc:
            return {
                "success": False,
                "status": "UNAVAILABLE",
                "provider": "ollama",
                "model": model,
                "response": "",
                "latency_ms": int((time.perf_counter() - start) * 1000),
                "message": safe_error("Ollama is unavailable.", exc),
            }
