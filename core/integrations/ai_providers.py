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


class GroqCloudAdapter(BaseIntegrationAdapter):
    """GroqCloud adapter using the official ``groq`` Python SDK.

    Cloud processing is explicit-only: a vault-configured credential or an
    enabled GROQ_API_KEY env entry must exist. The SDK client is built
    through ``client_factory`` so tests can inject a fake transport while
    production always uses ``groq.AsyncGroq`` against the approved
    https://api.groq.com/openai/v1 endpoint (endpoint-policy checked).
    """

    provider_id = "groq"
    display_name = "GroqCloud"
    category = "ai_provider"
    description = "GroqCloud high-speed cloud inference (explicit selection only; local Ollama remains the private default)."
    documentation_url = "https://console.groq.com/docs/overview"
    required_permissions = ["GroqCloud API key (server-side vault or GROQ_API_KEY env when GROQ_ENABLED=true)"]
    setup_instructions = (
        "1. Create a key at https://console.groq.com/keys.\n"
        "2. Paste it below (stored encrypted, server-side only), or set GROQ_API_KEY + GROQ_ENABLED=true in .env.\n"
        "3. Use Refresh Models to discover currently available models; no model ID is hardcoded."
    )

    def __init__(self):
        super().__init__()
        self._models_cache: dict[str, Any] = {"at": 0.0, "data": None, "base": None}
        self.usage: dict[str, Any] = {
            "requests": 0, "prompt_tokens": 0, "completion_tokens": 0,
            "rate_limited": 0, "last_latency_ms": None, "total_latency_ms": 0,
        }
        self.client_factory = self._default_client_factory

    # -- credential / endpoint resolution -----------------------------------
    def get_credential_fields(self) -> list[dict[str, Any]]:
        return [
            {"key": "api_key", "label": "Groq API Key", "type": "password", "required": True, "placeholder": "gsk_..."},
            {"key": "base_url", "label": "Base URL (Optional)", "type": "text", "required": False, "placeholder": "https://api.groq.com/openai/v1"},
        ]

    @staticmethod
    def _default_client_factory(api_key: str, base_url: str, timeout: float, max_retries: int):
        from groq import AsyncGroq

        # The groq SDK appends /openai/v1 to base_url itself; SNMK's canonical
        # base includes that suffix, so strip it to avoid /openai/v1/openai/v1/...
        sdk_base = base_url[:-len("/openai/v1")] if base_url.endswith("/openai/v1") else base_url
        return AsyncGroq(api_key=api_key, base_url=sdk_base or "https://api.groq.com", timeout=timeout, max_retries=max_retries)

    def _resolve_key(self, credentials: dict[str, str] | None) -> str:
        key = ((credentials or {}).get("api_key") or "").strip()
        if key:
            return key
        from core.integrations.groq_tools import groq_config

        if groq_config()["enabled"]:
            import os

            return (os.getenv("GROQ_API_KEY") or "").strip()
        return ""

    def _resolve_base(self, credentials: dict[str, str] | None, endpoint_url: str | None) -> str:
        from core.integrations.groq_tools import DEFAULT_BASE_URL, groq_config

        raw = (endpoint_url or (credentials or {}).get("base_url") or groq_config()["base_url"] or DEFAULT_BASE_URL).strip().rstrip("/")
        return validate_integration_endpoint(raw, provider_id=self.provider_id)

    def _client(self, api_key: str, base: str):
        from core.integrations.groq_tools import groq_config

        cfg = groq_config()
        return self.client_factory(api_key, base, float(cfg["timeout_seconds"]), int(cfg["max_retries"]))

    @staticmethod
    def _map_error(exc: Exception) -> tuple[str, str]:
        """Map SDK/network errors to safe user-facing statuses (no secret echo)."""
        name = type(exc).__name__
        if name == "AuthenticationError":
            return "AUTHENTICATION_FAILED", "Groq rejected the API key (401). Check the configured credential."
        if name == "PermissionDeniedError":
            return "AUTHENTICATION_FAILED", "Groq denied access for this credential (403)."
        if name == "RateLimitError":
            return "RATE_LIMITED", "Groq rate limit reached (429). Retry later; SNMK will not retry indefinitely."
        if name == "APITimeoutError":
            return "UNREACHABLE", "Groq request timed out."
        if name == "APIConnectionError":
            return "UNREACHABLE", "Groq endpoint is unreachable."
        if name == "NotFoundError":
            return "ERROR", "Groq model or endpoint not found (404). Refresh the model catalog."
        if name in ("BadRequestError", "UnprocessableEntityError"):
            return "ERROR", "Groq rejected the request (400). Check model and parameters."
        return "ERROR", safe_error("Groq request failed.", exc)

    def _record_usage(self, latency_ms: int, usage: Any = None, rate_limited: bool = False) -> None:
        self.usage["requests"] += 1
        self.usage["last_latency_ms"] = latency_ms
        self.usage["total_latency_ms"] += latency_ms
        if rate_limited:
            self.usage["rate_limited"] += 1
        if usage is not None:
            self.usage["prompt_tokens"] += int(getattr(usage, "prompt_tokens", 0) or 0)
            self.usage["completion_tokens"] += int(getattr(usage, "completion_tokens", 0) or 0)

    @staticmethod
    def model_kind(model_id: str) -> str:
        """Classify a Groq model by API surface (chat vs non-chat specialty models)."""
        mid = (model_id or "").lower()
        if "safeguard" in mid:
            return "chat"
        if "whisper" in mid:
            return "speech-to-text"
        if "orpheus" in mid or "playai" in mid or mid.endswith("-tts"):
            return "text-to-speech"
        if "prompt-guard" in mid:
            return "safety-classifier"
        return "chat"

    def usage_snapshot(self) -> dict[str, Any]:
        n = self.usage["requests"]
        return {
            **self.usage,
            "avg_latency_ms": round(self.usage["total_latency_ms"] / n, 1) if n else None,
        }

    async def list_models(
        self,
        credentials: dict[str, str] | None = None,
        endpoint_url: str | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Dynamic model discovery via GET /models (SDK models.list), cached 300s."""
        api_key = self._resolve_key(credentials)
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "models": [], "message": "Groq API key missing.", "latency_ms": 0}
        try:
            base = self._resolve_base(credentials, endpoint_url)
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "models": [], "message": safe_error("Provider blocked the request.", exc), "latency_ms": 0}
        now = time.time()
        cache = self._models_cache
        if not force and cache["data"] is not None and cache["base"] == base and now - cache["at"] < 300:
            return {"success": True, "status": "CONNECTED", "models": cache["data"], "latency_ms": 0, "cached": True, "message": "Cached model catalog (refresh to reload)."}
        start = time.perf_counter()
        try:
            client = self._client(api_key, base)
            listing = await client.models.list()
            latency = int((time.perf_counter() - start) * 1000)
            models = []
            for m in getattr(listing, "data", []) or []:
                models.append({
                    "id": str(getattr(m, "id", "")),
                    "owned_by": getattr(m, "owned_by", None),
                    "active": getattr(m, "active", None),
                    "context_window": getattr(m, "context_window", None),
                })
            models = [m for m in models if m["id"]]
            cache.update({"at": now, "data": models, "base": base})
            return {"success": True, "status": "CONNECTED", "models": models, "latency_ms": latency, "cached": False,
                    "message": f"Discovered {len(models)} Groq model(s)."}
        except Exception as exc:  # noqa: BLE001 - mapped below, never echoes the key
            latency = int((time.perf_counter() - start) * 1000)
            status, message = self._map_error(exc)
            self._record_usage(latency, rate_limited=(status == "RATE_LIMITED"))
            return {"success": False, "status": status, "models": [], "message": message, "latency_ms": latency}

    async def test_connection(self, credentials: dict[str, str], endpoint_url: str | None = None) -> dict[str, Any]:
        api_key = self._resolve_key(credentials)
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "message": "Groq API key missing.", "latency_ms": 0}
        res = await self.list_models(credentials, endpoint_url=endpoint_url, force=True)
        if res["success"]:
            sample = ", ".join(m["id"] for m in res["models"][:5])
            return {
                "success": True, "status": "CONNECTED",
                "message": f"GroqCloud authenticated. {len(res['models'])} model(s) available" + (f": {sample}" if sample else "."),
                "latency_ms": res["latency_ms"],
                "models": res["models"],
            }
        return {"success": False, "status": res["status"], "message": res["message"], "latency_ms": res["latency_ms"]}

    async def chat_completion(
        self,
        credentials: dict[str, str] | None = None,
        endpoint_url: str | None = None,
        *,
        messages: list[dict[str, Any]],
        model: str,
        temperature: float = 0.2,
        max_tokens: int = 1024,
        tools_enabled: bool = False,
        actor_role: str = "operator",
        workspace: str | None = None,
    ) -> dict[str, Any]:
        """Non-streaming chat completion; optional read-only tool rounds."""
        from core.integrations.groq_tools import TOOL_DEFINITIONS, execute_readonly_tool, groq_config

        api_key = self._resolve_key(credentials)
        if not api_key:
            return {"success": False, "status": "NOT_CONFIGURED", "provider": "groq", "model": model, "response": "", "latency_ms": 0, "usage": self.usage_snapshot(), "message": "Groq API key missing."}
        if not model:
            return {"success": False, "status": "ERROR", "provider": "groq", "model": None, "response": "", "latency_ms": 0, "usage": self.usage_snapshot(), "message": "No Groq model selected. Discover models first and choose one explicitly."}
        kind = self.model_kind(model)
        if kind != "chat":
            return {"success": False, "status": "NON_CHAT_MODEL", "provider": "groq", "model": model, "response": "", "latency_ms": 0, "usage": self.usage_snapshot(), "message": f"{model} is a {kind} model, not a chat model; a chat completion test does not apply (Groq would return 400). Use a chat model (e.g. openai/gpt-oss-120b) for inference tests."}
        try:
            base = self._resolve_base(credentials, endpoint_url)
        except EndpointPolicyError as exc:
            return {"success": False, "status": "BLOCKED", "provider": "groq", "model": model, "response": "", "latency_ms": 0, "usage": self.usage_snapshot(), "message": safe_error("Provider blocked the request.", exc)}
        start = time.perf_counter()
        try:
            client = self._client(api_key, base)
            use_tools = bool(tools_enabled and groq_config()["tool_calling_enabled"])
            kwargs: dict[str, Any] = {
                "model": model, "messages": list(messages),
                "temperature": temperature, "max_tokens": max_tokens,
            }
            if use_tools:
                kwargs["tools"] = TOOL_DEFINITIONS
            for _round in range(4):  # bounded tool rounds
                completion = await client.chat.completions.create(**kwargs)
                latency = int((time.perf_counter() - start) * 1000)
                self._record_usage(latency, getattr(completion, "usage", None))
                choices = getattr(completion, "choices", None) or []
                if not choices:
                    return {"success": False, "status": "ERROR", "provider": "groq", "model": model, "response": "", "latency_ms": latency, "usage": self.usage_snapshot(), "message": "Groq returned an empty completion."}
                message = choices[0].message
                tool_calls = getattr(message, "tool_calls", None) or []
                if not (use_tools and tool_calls):
                    content = (getattr(message, "content", "") or "").strip()
                    if not content:
                        return {"success": False, "status": "ERROR", "provider": "groq", "model": model, "response": "", "latency_ms": latency, "usage": self.usage_snapshot(), "message": "Groq returned an empty response."}
                    return {"success": True, "status": "INFERENCE_VERIFIED", "provider": "groq", "model": model, "response": content, "latency_ms": latency, "usage": self.usage_snapshot(), "message": f"Groq inference verified with {model}."}
                # Execute allowlisted read-only tools server-side.
                import json as _json

                kwargs["messages"].append({
                    "role": "assistant", "content": getattr(message, "content", "") or "",
                    "tool_calls": [
                        {"id": tc.id, "type": "function", "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                        for tc in tool_calls
                    ],
                })
                for tc in tool_calls:
                    try:
                        tc_args = _json.loads(tc.function.arguments or "{}")
                    except Exception:
                        tc_args = {}
                    try:
                        tool_result = await execute_readonly_tool(
                            tc.function.name, tc_args, role=actor_role, workspace=workspace
                        )
                        payload = _json.dumps(tool_result, default=str)
                    except Exception as exc:  # ToolRejected and friends: report to model as error, never execute
                        payload = _json.dumps({"error": str(exc)[:300]})
                    kwargs["messages"].append({"role": "tool", "tool_call_id": tc.id, "content": payload})
            return {"success": False, "status": "ERROR", "provider": "groq", "model": model, "response": "", "latency_ms": int((time.perf_counter() - start) * 1000), "usage": self.usage_snapshot(), "message": "Groq tool-calling exceeded the maximum rounds."}
        except Exception as exc:  # noqa: BLE001 - mapped, key never echoed
            latency = int((time.perf_counter() - start) * 1000)
            status, message = self._map_error(exc)
            self._record_usage(latency, rate_limited=(status == "RATE_LIMITED"))
            return {"success": False, "status": status, "provider": "groq", "model": model, "response": "", "latency_ms": latency, "usage": self.usage_snapshot(), "message": message}

    async def chat_completion_stream(
        self,
        credentials: dict[str, str] | None = None,
        endpoint_url: str | None = None,
        *,
        messages: list[dict[str, Any]],
        model: str,
        temperature: float = 0.2,
        max_tokens: int = 1024,
    ):
        """Async generator of text deltas. Closing early cancels the stream."""
        api_key = self._resolve_key(credentials)
        if not api_key:
            yield {"error": "Groq API key missing.", "status": "NOT_CONFIGURED"}
            return
        if not model:
            yield {"error": "No Groq model selected.", "status": "ERROR"}
            return
        try:
            base = self._resolve_base(credentials, endpoint_url)
        except EndpointPolicyError as exc:
            yield {"error": safe_error("Provider blocked the request.", exc), "status": "BLOCKED"}
            return
        stream = None
        try:
            client = self._client(api_key, base)
            stream = await client.chat.completions.create(
                model=model, messages=list(messages), temperature=temperature,
                max_tokens=max_tokens, stream=True,
            )
            async for chunk in stream:
                choices = getattr(chunk, "choices", None) or []
                if not choices:
                    continue
                delta = getattr(choices[0], "delta", None)
                text = getattr(delta, "content", None) if delta is not None else None
                if text:
                    yield {"delta": text}
        except Exception as exc:  # noqa: BLE001
            status, message = self._map_error(exc)
            yield {"error": message, "status": status}
        finally:
            aclose = getattr(stream, "aclose", None)
            if aclose is not None:
                try:
                    await aclose()
                except Exception as exc:
                    import logging
                    logging.getLogger(__name__).debug("Groq stream close skipped: %s", exc.__class__.__name__)

    async def test_inference(
        self,
        credentials: dict[str, str] | None = None,
        endpoint_url: str | None = None,
        *,
        model: str | None = None,
        prompt: str | None = None,
    ) -> dict[str, Any]:
        """Minimal harmless inference probe used by Model cards > Test."""
        return await self.chat_completion(
            credentials, endpoint_url,
            messages=[{"role": "user", "content": prompt or "Reply with SNMK GROQ CONNECTION VERIFIED."}],
            model=model or "",
            temperature=0.0,
            max_tokens=64,
        )
