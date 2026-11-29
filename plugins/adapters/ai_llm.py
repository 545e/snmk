"""
Category B: AI and LLM Plugins
Provides configurable provider adapters (OpenAI, Google Gemini, Anthropic, OpenRouter,
Ollama, LangChain, CrewAI) with timeouts, bounded retries, fallback support, and
strict credential non-exposure.
"""

from __future__ import annotations

import importlib.util
import time
from typing import Any

from core.crew_coordinator import coordinator as crew_coordinator
from core.error_sanitizer import safe_error
from core.integrations.registry import integration_registry
from core.langchain_adapter import SecurityAnalysisChain
from core.llm_client import SWALLMClient
from core.time_utils import elapsed_seconds, utc_iso
from plugins.sdk import (
    BasePlugin,
    PluginContext,
    PluginExecutionResult,
    PluginHealthStatus,
    PluginManifest,
)


class AIProviderPlugin(BasePlugin):
    """Unified adapter for SNMK's AI model providers with timeout/retry/fallback."""

    def __init__(self, manifest: PluginManifest, provider_id: str):
        super().__init__(manifest)
        self.provider_id = provider_id

    def health_check(self) -> PluginHealthStatus:
        adapter = integration_registry.get_adapter(self.provider_id)
        if not adapter:
            return PluginHealthStatus(
                plugin_id=self.plugin_id,
                healthy=False,
                status="UNAVAILABLE",
                message=f"Integration adapter '{self.provider_id}' not found",
            )
        creds = integration_registry.get_active_credential(self.provider_id) or {}
        configured = bool(creds.get("api_key")) or self.provider_id == "ollama"
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY" if configured else "DEGRADED",
            message=(
                f"{adapter.display_name} configured cleanly"
                if configured
                else f"{adapter.display_name} adapter ready (no API key configured yet)"
            ),
            details={"provider_id": self.provider_id, "configured": configured},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        cfg = (context.config if context else {}) or {}
        action = str(request.get("action") or "test").strip().lower()
        api_key = str(cfg.get("api_key") or "").strip()
        endpoint_url = str(request.get("endpoint_url") or cfg.get("endpoint_url") or "").strip() or None
        model = str(request.get("model") or cfg.get("model") or "").strip() or None
        max_retries = max(0, min(int(cfg.get("retries", request.get("retries", 1))), 3))

        if action == "test":
            adapter = integration_registry.get_adapter(self.provider_id)
            if not adapter:
                return PluginExecutionResult(
                    plugin_id=self.plugin_id,
                    status="UNAVAILABLE",
                    success=False,
                    executed=False,
                    error=f"Adapter '{self.provider_id}' unavailable",
                    duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                    started_at=started_at,
                )
            if not api_key:
                stored_creds = integration_registry.get_active_credential(self.provider_id) or {}
                creds_to_test = stored_creds
            else:
                creds_to_test = {"api_key": api_key}

            last_res: dict[str, Any] = {}
            for attempt in range(max_retries + 1):
                last_res = await adapter.test_connection(creds_to_test, endpoint_url=endpoint_url)
                if last_res.get("success"):
                    break
            ok = bool(last_res.get("success"))
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED" if ok else ("UNAVAILABLE" if last_res.get("status") == "NOT_CONFIGURED" else "FAILED"),
                success=ok,
                executed=True,
                summary=str(last_res.get("message") or f"{self.provider_id} connection test: {last_res.get('status')}"),
                data={k: v for k, v in last_res.items() if k != "credentials"},
                error=None if ok else str(last_res.get("message") or last_res.get("status")),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        # Inference / analysis action with fallback
        prompt = str(request.get("prompt") or "").strip()
        if not prompt:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=False,
                error="Missing prompt for AI execution",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        client = SWALLMClient(provider=self.provider_id, model=model, api_key=api_key or None, base_url=endpoint_url)
        try:
            response = await client.reason(prompt)
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED",
                success=True,
                executed=True,
                summary=f"AI reasoning completed via provider '{client.provider}'",
                data={"provider": client.provider, "model": client.model, "response": response},
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        except Exception as exc:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=True,
                error=safe_error("AI invocation failed.", exc),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )


class OpenAIPlugin(AIProviderPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, provider_id="openai")


class GeminiPlugin(AIProviderPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, provider_id="gemini")


class AnthropicPlugin(AIProviderPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, provider_id="anthropic")


class OpenRouterPlugin(AIProviderPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, provider_id="openrouter")


class OllamaPlugin(AIProviderPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, provider_id="ollama")


class LangChainPlugin(BasePlugin):
    """Wraps SNMK's SecurityAnalysisChain & prompt-injection guard."""

    def health_check(self) -> PluginHealthStatus:
        lc_present = bool(importlib.util.find_spec("langchain_core"))
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message=f"LangChain SecurityAnalysisChain ready (langchain_core installed={lc_present})",
            details={"langchain_core_installed": lc_present},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        target = str(request.get("target") or "https://example.invalid").strip()
        summary = str(request.get("finding_summary") or "Analyze endpoint security posture safely.")
        chain = SecurityAnalysisChain()
        output = await chain.run(endpoint=target, telemetry=summary)
        payload = output.model_dump() if hasattr(output, "model_dump") else {"result": str(output)}
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED",
            success=True,
            executed=True,
            summary="LangChain SecurityAnalysisChain completed with unverified-evidence separation",
            data=payload,
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class CrewAIPlugin(BasePlugin):
    """Wraps SNMK's honest CrewAI multi-agent coordinator."""

    def health_check(self) -> PluginHealthStatus:
        status = crew_coordinator.status()
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message=f"Crew coordinator operational (mode={status.get('mode')})",
            details=status,
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        status = crew_coordinator.status()
        target = str(request.get("target") or "localhost").strip()
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED",
            success=True,
            executed=True,
            summary=f"CrewAI coordinator checked ({status.get('mode')} mode) for {target}",
            data={"coordinator_status": status, "target": target},
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )
