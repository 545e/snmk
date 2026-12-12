# SNMK AI Integration Status

**Date:** 2026-12-12 · Runtime source of truth: `core/agent_registry.py` and `core/integrations/`

## 1. Agent inventory (runtime registry, not hardcoded)

`agent_registry.get_summary()` reports **94 agents across 6 tiers**:

| Tier | Count |
|---|---|
| Specialist workforce | 17 |
| Offensive recon | 9 |
| OWASP plugins | 10 |
| Core engines | 32 |
| Tool adapters | 17 |
| Network intelligence (MAP) | 9 |

All 94 are registered and available. The count comes from the registry at
runtime; no number is hardcoded in the API or UI (the deprecated
`execute_all_85_agents` name now aliases `execute_all_agents`).

## 2. AI providers

| Provider | Adapter | Live status |
|---|---|---|
| OpenAI | `core/integrations/ai_providers.py` | NOT CONFIGURED (no key) |
| Anthropic | same | NOT CONFIGURED |
| Google Gemini | same | NOT CONFIGURED |
| OpenRouter | same | NOT CONFIGURED |
| Local Ollama | same | NOT CONFIGURED (no local server) |

`GET /api/ai/status` reports `NOT_CONFIGURED` on this host, which is the honest
state. No AI call was made in this pass, so no AI output is claimed.

## 3. Orchestration and safety (verified in code)

- Provider/model registry with availability probes and fallback routing
  (`core/llm_client.py`, `web/ai_agent_api.py`).
- Agent dispatch, execution history and per-agent timeout via
  `agent_registry.dispatch_agent_by_id`.
- LLM results cannot set a finding's verified status, severity or CVSS: the
  finding lifecycle (`NEEDS_VALIDATION` → `CONFIRMED`/`FALSE_POSITIVE`) is
  written by deterministic validation and analyst review.
- Credentials are encrypted at rest (Fernet/AES) with the master key stored
  outside the database (`.swa_master.key`) and masked in API responses.

## 4. Improvements in this pass

- Agent count fully registry-driven in the enterprise context API and scan
  summary (previously a hardcoded 85 in both).
- No new AI capability was added; there are no credentials to verify one.

## 5. Not verified

| Item | Status |
|---|---|
| Live model calls, token accounting, cost tracking | NOT TESTED (no credentials) |
| CrewAI / LangChain live orchestration | NOT TESTED |
| Prompt-injection defences against a live model | NOT TESTED (unit-level defences exist) |
| Local Ollama inference | NOT TESTED (no server) |

## Classification

| Feature | Status |
|---|---|
| Agent registry | PASS |
| Provider adapters present | PASS (code) |
| Provider connectivity | BLOCKED (needs credentials) |
| AI-assisted analysis in practice | NOT TESTED |
