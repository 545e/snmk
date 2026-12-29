# 79 — Groq Architecture

GroqCloud is integrated through the existing SNMK AI abstraction — no parallel system was created:

- **Provider adapter**: `GroqCloudAdapter` in `core/integrations/ai_providers.py`, registered in `IntegrationRegistry` (`core/integrations/registry.py`) alongside OpenAI/Anthropic/Gemini/OpenRouter/Ollama. Registration automatically surfaces it in Platform > API Keys with the existing Configure/Test/Rotate/Disable/Remove flows and encrypted vault storage.
- **Model registry**: `core/ai_models.py` gained a discovery-only `groq` catalog (empty — no hardcoded/obsolete model IDs), `discover_groq_models()` upsert, and real inference testing for Groq model cards.
- **Routing**: `core/llm_client.py` delegates explicit `provider="groq"` calls to the adapter. Auto mode never selects Groq silently.
- **Agent/Copilot catalog**: `web/ai_agent_api.py` PROVIDER_CATALOG + test dispatch.
- **Endpoint policy**: `groq` host suffix `groq.com` added; base URL always validated before any credential is sent.
- **Read-only tools**: `core/integrations/groq_tools.py` (allowlist, strict schemas, role/workspace checks, bounded output).
- **Status/health**: existing health center now understands `DEGRADED`; `llm-status` exposes `groq_usage` counters and `groq_configured`.

Preserved: Ollama local default (Ministral), heuristic engine, all prior providers, Digital Forensics/MAP/Malware workspaces.
