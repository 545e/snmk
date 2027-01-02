"""
SWA AI — AI Model Management System
Provides centralized configuration, dynamic model discovery, availability probes,
token limit tuning, temperature adjustment, fallback chains, and default selection
for AI models across OpenAI, Anthropic, Google Gemini, OpenRouter, and Local/Ollama.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import uuid
from datetime import datetime, timezone
UTC = getattr(datetime, "UTC", timezone.utc)
from typing import Any

from core.database import db
from core.integrations.registry import integration_registry

logger = logging.getLogger("swa.ai_models")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# Curated catalog of production-tested LLM models per provider
KNOWN_PROVIDER_MODELS: dict[str, list[dict[str, Any]]] = {
    "openai": [
        {"model_id": "gpt-4o", "name": "GPT-4o (Omni)", "context_window": 128000, "description": "High-intelligence flagship model for complex exploit validation and report drafting."},
        {"model_id": "gpt-4o-mini", "name": "GPT-4o Mini", "context_window": 128000, "description": "Fast, cost-efficient model for real-time asset classification and IOC lookup."},
        {"model_id": "gpt-4-turbo", "name": "GPT-4 Turbo", "context_window": 128000, "description": "High-accuracy code inspection and OWASP triage."},
        {"model_id": "o1-preview", "name": "o1 Preview", "context_window": 128000, "description": "Advanced multi-step reasoning for deep threat architecture analysis."},
    ],
    "anthropic": [
        {"model_id": "claude-3-5-sonnet-20241022", "name": "Claude 3.5 Sonnet", "context_window": 200000, "description": "State-of-the-art reasoning for vulnerability finding verification and reverse engineering analysis."},
        {"model_id": "claude-3-opus-20240229", "name": "Claude 3 Opus", "context_window": 200000, "description": "Maximum capability for extensive forensic artifact correlation."},
        {"model_id": "claude-3-haiku-20240307", "name": "Claude 3 Haiku", "context_window": 200000, "description": "Ultra-fast response for continuous log analysis and alert triaging."},
    ],
    "gemini": [
        {"model_id": "gemini-1.5-pro", "name": "Gemini 1.5 Pro", "context_window": 1000000, "description": "1M token context window for ingesting full codebase repositories and extensive scan logs."},
        {"model_id": "gemini-1.5-flash", "name": "Gemini 1.5 Flash", "context_window": 1000000, "description": "Sub-second multi-modal analysis for rapid recon and header inspection."},
        {"model_id": "gemini-2.0-flash-exp", "name": "Gemini 2.0 Flash (Experimental)", "context_window": 1000000, "description": "Next-generation autonomous agent execution engine."},
    ],
    "openrouter": [
        {"model_id": "anthropic/claude-3.5-sonnet", "name": "Claude 3.5 Sonnet (OpenRouter)", "context_window": 200000, "description": "Routed through OpenRouter gateway."},
        {"model_id": "openai/gpt-4o", "name": "GPT-4o (OpenRouter)", "context_window": 128000, "description": "Routed through OpenRouter gateway."},
        {"model_id": "meta-llama/llama-3.3-70b-instruct", "name": "Llama 3.3 70B Instruct", "context_window": 128000, "description": "Open-weight frontier model for private enterprise analysis."},
        {"model_id": "deepseek/deepseek-chat", "name": "DeepSeek V3", "context_window": 64000, "description": "High-throughput coding and vulnerability analysis."},
    ],
    # Groq is discovery-only: model IDs are fetched live from the official
    # Models API (see discover_groq_models) and never hardcoded here.
    "groq": [],
    "ollama": [
        {"model_id": "ministral-3:3b", "name": "Ministral 3 (3B Local)", "context_window": 32000, "description": "Compact local Ministral model for offline defensive guidance."},
        {"model_id": "qwen2.5-coder:3b", "name": "Qwen 2.5 Coder (3B Local)", "context_window": 32000, "description": "Lightweight local code and vulnerability analysis."},
        {"model_id": "llama3.2:latest", "name": "Llama 3.2 (Local)", "context_window": 128000, "description": "Local offline execution with 0 external network requests."},
        {"model_id": "mistral:latest", "name": "Mistral 7B (Local)", "context_window": 32000, "description": "Private local security scanning."},
        {"model_id": "qwen2.5-coder:latest", "name": "Qwen 2.5 Coder (Local)", "context_window": 32000, "description": "Specialized local source code analysis and exploit payload inspection."},
    ]
}


class AIModelManager:
    """Manages AI model definitions, parameters, and defaults in SQLite."""

    def __init__(self):
        self._ensure_tables()
        self._seed_defaults_if_empty()

    def _ensure_tables(self):
        with db.get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_models (
                    id TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    description TEXT,
                    max_tokens INTEGER DEFAULT 4096,
                    temperature REAL DEFAULT 0.2,
                    timeout_seconds INTEGER DEFAULT 30,
                    is_default INTEGER DEFAULT 0,
                    fallback_model_id TEXT,
                    enabled INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'CONFIGURED',
                    last_tested_at TEXT,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _seed_defaults_if_empty(self):
        with db.get_connection() as conn:
            cnt = conn.execute("SELECT count(*) FROM ai_models").fetchone()[0]
            if cnt > 0:
                return

            now = _utc_now()
            default_seeds = [
                ("gpt-4o", "openai", "gpt-4o", "GPT-4o (Omni)", "Flagship multi-modal model for vulnerability verification and remediation.", 4096, 0.2, 30, 1, "claude-3-5-sonnet"),
                ("claude-3-5-sonnet", "anthropic", "claude-3-5-sonnet-20241022", "Claude 3.5 Sonnet", "High-accuracy code inspection and advanced security reasoning.", 4096, 0.2, 30, 0, "gemini-1.5-flash"),
                ("gemini-1.5-flash", "gemini", "gemini-1.5-flash", "Gemini 1.5 Flash", "High-speed multi-modal analysis and rapid reconnaissance.", 8192, 0.1, 20, 0, "openrouter-default"),
                ("openrouter-default", "openrouter", "anthropic/claude-3.5-sonnet", "Claude 3.5 Sonnet (OpenRouter)", "Universal gateway fallback model.", 4096, 0.2, 30, 0, "ollama-local"),
                ("ollama-local", "ollama", "llama3.2:latest", "Llama 3.2 (Local)", "Offline local privacy-preserving scanner.", 2048, 0.2, 45, 0, None),
            ]
            for row in default_seeds:
                conn.execute(
                    """
                    INSERT INTO ai_models (
                        id, provider, model_id, display_name, description,
                        max_tokens, temperature, timeout_seconds, is_default,
                        fallback_model_id, enabled, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'CONFIGURED', ?, ?)
                    """,
                    (*row, now, now)
                )
            conn.commit()

    @staticmethod
    def classify_model_capability(provider: str, model_id: str, description: str = "") -> str:
        """Authoritative capability classification for chat vs specialty models."""
        mid = str(model_id or "").lower().replace("_", "-")
        desc = str(description or "").lower()
        if not mid:
            return "Unknown"
        if any(t in mid for t in ("whisper", "transcribe", "stt")):
            return "Speech-to-Text"
        if any(t in mid for t in ("orpheus", "playai", "-tts", "tts-")):
            return "Text-to-Speech"
        if "embed" in mid or "bge-" in mid or "nomic-embed" in mid:
            return "Embeddings"
        if any(t in mid for t in ("prompt-guard", "llama-guard", "safeguard")):
            return "Safety Classification"
        if "moderation" in mid:
            return "Moderation"
        if "type=audio" in desc or "type=tts" in desc or "type=stt" in desc:
            return "Speech-to-Text" if "stt" in desc or "whisper" in mid else "Text-to-Speech"
        if "type=guard" in desc or "type=safety" in desc:
            return "Safety Classification"
        if any(t in mid for t in ("o1", "o3", "r1", "reasoner", "thinking")):
            return "Reasoning"
        if any(t in mid for t in ("vision", "llava", "pixtral", "4o", "gemini-1.5", "gemini-2")):
            return "Vision"
        if "type=chat" in desc or any(
            t in mid for t in (
                "gpt", "claude", "gemini", "llama", "ministral", "mistral", "qwen",
                "mixtral", "gemma", "deepseek", "kimi", "compound", "oss-20b", "oss-120b",
                "demo-chat", "command", "sonnet", "opus", "haiku",
            )
        ):
            return "Chat"
        return "Unknown"

    @classmethod
    def evaluate_copilot_eligibility(cls, row: dict[str, Any] | sqlite3.Row) -> tuple[bool, str]:
        """Single shared backend eligibility decision for Copilot default & dispatch."""
        d = dict(row) if not isinstance(row, dict) else row
        if not d.get("enabled", 1):
            return False, "Model is disabled."
        st = str(d.get("status") or "").upper()
        if st == "NON_CHAT":
            return False, "Specialty non-chat model cannot be set as the default Copilot model."
        if st in {"RETIRED", "DISABLED", "UNAVAILABLE"}:
            return False, f"Model is {st.lower()} and cannot be selected as default."
        cap = cls.classify_model_capability(d.get("provider", ""), d.get("model_id", ""), d.get("description", ""))
        if cap in {"Speech-to-Text", "Text-to-Speech", "Embeddings", "Safety Classification", "Moderation"}:
            return False, f"Specialty non-chat model ({cap}) cannot be set as the default Copilot model."
        if cap == "Unknown":
            return False, "Model capability is unknown and cannot become the default Copilot model."
        return True, ""

    @classmethod
    def _can_default(cls, row) -> bool:
        ok, _ = cls.evaluate_copilot_eligibility(row)
        return ok

    def _eligible_default(self, conn):
        rows = conn.execute(
            """SELECT * FROM ai_models WHERE enabled = 1 ORDER BY is_default DESC,
               CASE WHEN status = 'INFERENCE_VERIFIED' THEN 0
                    WHEN status IN ('CONNECTED','MODEL_INSTALLED','SERVER_REACHABLE') THEN 1
                    WHEN id = 'gpt-4o' THEN 2 ELSE 3 END, provider, display_name"""
        )
        return next((row for row in rows if self._can_default(row)), None)

    def _ensure_one_default_conn(self, conn: sqlite3.Connection) -> None:
        conn.row_factory = sqlite3.Row
        selected = self._eligible_default(conn)
        if selected and selected["is_default"]:
            return
        conn.execute("UPDATE ai_models SET is_default = 0 WHERE is_default = 1")
        if selected:
            conn.execute("UPDATE ai_models SET is_default = 1, updated_at = ? WHERE id = ?",
                         (_utc_now(), selected["id"]))
        conn.commit()

    _PROVIDER_ENV_KEYS = {
        "openai": ["OPENAI_API_KEY", "SWA_AI_API_KEY", "LLM_API_KEY"],
        "anthropic": ["ANTHROPIC_API_KEY", "SWA_AI_API_KEY", "LLM_API_KEY"],
        "gemini": ["GEMINI_API_KEY", "SWA_AI_API_KEY", "LLM_API_KEY"],
        "openrouter": ["OPENROUTER_API_KEY", "SWA_AI_API_KEY", "LLM_API_KEY"],
        "groq": ["GROQ_API_KEY"],
    }

    def _has_configured_credentials(self, provider: str) -> bool:
        """True when a vault integration or a valid env key exists for provider."""
        pid = str(provider or "").lower()
        if pid == "ollama":
            return False  # keyless local provider; its statuses are probe-driven
        try:
            integs = integration_registry.list_configured_integrations()
        except Exception:
            integs = []
        if any(str(i.get("provider_id", "")).lower() == pid for i in integs):
            return True
        for ev in self._PROVIDER_ENV_KEYS.get(pid, []):
            k = os.environ.get(ev, "").strip()
            kl = k.lower()
            if len(k) >= 8 and not (kl in ("your_api_key_here", "change_me", "none", "null")
                                    or "your_api_key" in kl or "change_me" in kl):
                return True
        return False

    def _reconcile_status(self, row: dict[str, Any]) -> dict[str, Any]:
        """A stored NOT_CONFIGURED is stale once a key exists for the provider.
        Also attaches unified capability and Copilot eligibility metadata.
        Read-only: listing never writes to the database."""
        row = dict(row)
        if str(row.get("status", "")).upper() == "NOT_CONFIGURED" and \
                self._has_configured_credentials(row.get("provider", "")):
            row["status"] = "CONFIGURED"
            row["last_error"] = ""
        cap = self.classify_model_capability(row.get("provider", ""), row.get("model_id", ""), row.get("description", ""))
        eligible, reason = self.evaluate_copilot_eligibility(row)
        row["capability"] = cap
        row["copilot_eligible"] = eligible
        row["copilot_ineligible_reason"] = reason
        return row

    def list_models(self) -> list[dict[str, Any]]:
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM ai_models ORDER BY is_default DESC, provider, display_name").fetchall()
            return [self._reconcile_status(dict(r)) for r in rows]

    def get_model(self, model_pk: str) -> dict[str, Any] | None:
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            r = conn.execute("SELECT * FROM ai_models WHERE id = ? OR model_id = ?", (model_pk, model_pk)).fetchone()
            return self._reconcile_status(dict(r)) if r else None

    def get_default_model(self) -> dict[str, Any] | None:
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            r = self._eligible_default(conn)
            return dict(r) if r else None

    def save_model(
        self,
        provider: str,
        model_id: str,
        display_name: str,
        description: str | None = None,
        max_tokens: int = 4096,
        temperature: float = 0.2,
        timeout_seconds: int = 30,
        is_default: bool = False,
        fallback_model_id: str | None = None,
        enabled: bool = True,
        model_pk: str | None = None
    ) -> dict[str, Any]:
        now = _utc_now()
        pk = model_pk or f"mod_{uuid.uuid4().hex[:10]}"
        with db.get_connection() as conn:
            if is_default:
                prior = conn.execute("SELECT status FROM ai_models WHERE id = ? AND provider = ? AND model_id = ?",
                                     (pk, provider, model_id)).fetchone()
                if not self._can_default({"enabled": enabled, "model_id": model_id,
                                          "status": prior[0] if prior else None}):
                    raise ValueError("Model cannot be a Copilot default")
                conn.execute("UPDATE ai_models SET is_default = 0")

            existing = conn.execute("SELECT id FROM ai_models WHERE id = ?", (pk,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE ai_models
                    SET provider = ?, model_id = ?, display_name = ?, description = ?,
                        max_tokens = ?, temperature = ?, timeout_seconds = ?, is_default = ?,
                        fallback_model_id = ?, enabled = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (provider, model_id, display_name, description, max_tokens, temperature,
                     timeout_seconds, 1 if is_default else 0, fallback_model_id, 1 if enabled else 0, now, pk)
                )
            else:
                conn.execute(
                    """
                    INSERT INTO ai_models (
                        id, provider, model_id, display_name, description,
                        max_tokens, temperature, timeout_seconds, is_default,
                        fallback_model_id, enabled, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CONFIGURED', ?, ?)
                    """,
                    (pk, provider, model_id, display_name, description, max_tokens, temperature,
                     timeout_seconds, 1 if is_default else 0, fallback_model_id, 1 if enabled else 0, now, now)
                )
            conn.commit()
        return self.get_model(pk)

    def delete_model(self, model_pk: str) -> bool:
        with db.get_connection() as conn:
            res = conn.execute("DELETE FROM ai_models WHERE id = ?", (model_pk,))
            conn.commit()
            deleted = res.rowcount > 0
            if deleted:
                self._ensure_one_default_conn(conn)
            return deleted

    def set_default_checked(self, model_pk: str) -> tuple[dict[str, Any] | None, str, int]:
        """Validate eligibility atomically and return (model_or_None, reason, http_status)."""
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            candidate = conn.execute("SELECT * FROM ai_models WHERE id = ?", (model_pk,)).fetchone()
            if not candidate:
                conn.rollback()
                return None, "AI Model not found.", 404
            eligible, reason = self.evaluate_copilot_eligibility(candidate)
            if not eligible:
                conn.rollback()
                return None, reason or "Model cannot be a Copilot default.", 422
            conn.execute("UPDATE ai_models SET is_default = 0")
            conn.execute("UPDATE ai_models SET is_default = 1, updated_at = ? WHERE id = ?", (_utc_now(), model_pk))
            conn.commit()
        return self.get_model(model_pk), "", 200

    def set_default(self, model_pk: str) -> dict[str, Any] | None:
        updated, _reason, _code = self.set_default_checked(model_pk)
        return updated

    async def test_model_availability(self, model_pk: str) -> dict[str, Any]:
        """Runs a live reachability test for the specified model."""
        model = self.get_model(model_pk)
        if not model:
            return {"success": False, "status": "NOT_FOUND", "message": f"Model {model_pk} not found."}

        provider = model["provider"]
        adapter = integration_registry.get_adapter(provider)
        now = _utc_now()

        if not adapter:
            return {"success": False, "status": "ERROR", "message": f"No adapter for provider '{provider}'"}

        # Look up configured integration credentials for this provider
        integs = [i for i in integration_registry.list_configured_integrations() if i["provider_id"] == provider]
        creds = {}
        endpoint = None
        if integs:
            creds = integration_registry._get_decrypted_credentials(integs[0]["id"])
            endpoint = integs[0].get("endpoint_url")
        else:
            # Check environment variables
            def _is_valid(k: str) -> bool:
                if not k or len(k.strip()) < 8:
                    return False
                kl = k.strip().lower()
                return not (kl in ("your_api_key_here", "change_me", "none", "null") or "your_api_key" in kl or "change_me" in kl)

            env_map = {
                "openai": ["OPENAI_API_KEY", "SWA_AI_API_KEY", "LLM_API_KEY"],
                "anthropic": ["ANTHROPIC_API_KEY", "SWA_AI_API_KEY", "LLM_API_KEY"],
                "gemini": ["GEMINI_API_KEY", "SWA_AI_API_KEY", "LLM_API_KEY"],
                "openrouter": ["OPENROUTER_API_KEY", "SWA_AI_API_KEY", "LLM_API_KEY"],
                # Deliberately no SWA_AI_API_KEY fallback: that generic key is
                # bound to its configured base URL provider (e.g. OpenRouter)
                # and must never be sent to api.groq.com.
                "groq": ["GROQ_API_KEY"],
            }
            if provider in env_map:
                for ev in env_map[provider]:
                    k = os.environ.get(ev, "").strip()
                    if _is_valid(k):
                        creds = {"api_key": k}
                        break

        if not creds and provider != "ollama":
            res = {
                "success": False,
                "status": "NOT_CONFIGURED",
                "message": f"No API credentials configured for {provider}. Configure in Settings -> API Keys & Integrations.",
                "latency_ms": 0,
            }
        elif provider == "ollama":
            res = await adapter.test_connection(creds, endpoint_url=endpoint, configured_model=model["model_id"])
        elif provider == "groq":
            # Real (minimal) inference, not just auth: sets INFERENCE_VERIFIED.
            res = await adapter.test_inference(creds, endpoint_url=endpoint, model=model["model_id"])
        else:
            res = await adapter.test_connection(creds, endpoint_url=endpoint)

        if provider == "ollama":
            new_status = res.get("status", "UNAVAILABLE")
        elif provider == "groq":
            new_status = res.get("status", "FAILED")
        else:
            new_status = "CONNECTED" if res.get("success") else res.get("status", "FAILED")
        if res.get("status") == "NON_CHAT_MODEL":
            # Expected for specialty (TTS/STT/guard) models: not an error condition.
            new_status = "NON_CHAT"
            last_error = ""
        else:
            last_error = "" if res.get("success") else res.get("message", "Test failed")

        with db.get_connection() as conn:
            conn.execute(
                """
                UPDATE ai_models
                SET status = ?, last_tested_at = ?, last_error = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_status, now, last_error, now, model["id"])
            )
            conn.commit()

        res["model_id"] = model["model_id"]
        res["display_name"] = model["display_name"]
        return res

    async def discover_groq_models(self, *, force: bool = False) -> dict[str, Any]:
        """Discover Groq models via the official Models API and upsert cards.

        Never selects a default implicitly: discovered models are stored
        non-default, so the operator's existing default (e.g. Ollama local)
        is preserved. Returns a truthful status when no credential exists.
        """
        adapter = integration_registry.get_adapter("groq")
        if not adapter:
            return {"success": False, "status": "ERROR", "models": [], "message": "Groq adapter is not registered."}
        creds: dict[str, str] = {}
        endpoint = None
        integs = [i for i in integration_registry.list_configured_integrations() if i["provider_id"] == "groq"]
        if integs:
            creds = integration_registry._get_decrypted_credentials(integs[0]["id"])
            endpoint = integs[0].get("endpoint_url")
        res = await adapter.list_models(creds, endpoint_url=endpoint, force=force)
        if not res.get("success"):
            return {**res, "models": [], "upserted": 0}
        now = _utc_now()
        upserted = 0
        with db.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            for m in res["models"]:
                existing = conn.execute(
                    "SELECT id FROM ai_models WHERE provider = 'groq' AND model_id = ?", (m["id"],)
                ).fetchone()
                kind = adapter.model_kind(m["id"]) if hasattr(adapter, "model_kind") else "chat"
                status = ("NON_CHAT" if kind != "chat" else "AVAILABLE") if m.get("active") else "UNAVAILABLE"
                description = (
                    f"Discovered via Groq Models API. owned_by={m.get('owned_by') or 'n/a'}, "
                    f"active={m.get('active')}, context_window={m.get('context_window') or 'n/a'}, type={kind}."
                )
                if existing:
                    conn.execute(
                        "UPDATE ai_models SET display_name = ?, description = ?, "
                        "status = CASE WHEN status = 'INFERENCE_VERIFIED' AND ? = 'AVAILABLE' "
                        "THEN status ELSE ? END, updated_at = ? WHERE id = ?",
                        (m["id"], description, status, status, now, existing["id"]),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO ai_models (
                            id, provider, model_id, display_name, description,
                            max_tokens, temperature, timeout_seconds, is_default,
                            fallback_model_id, enabled, status, created_at, updated_at
                        ) VALUES (?, 'groq', ?, ?, ?, 4096, 0.2, 45, 0, NULL, 1, ?, ?, ?)
                        """,
                        (f"groq-{uuid.uuid4().hex[:10]}", m["id"], m["id"], description, status, now, now),
                    )
                upserted += 1
            conn.commit()
        return {**res, "upserted": upserted, "models": self.list_models()}

    def get_known_catalog(self) -> dict[str, list[dict[str, Any]]]:
        return KNOWN_PROVIDER_MODELS


ai_model_manager = AIModelManager()
