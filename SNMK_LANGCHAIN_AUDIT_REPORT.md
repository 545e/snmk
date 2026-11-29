# SNMK LangChain & LLM Integration Audit Report

**Date:** 2026-11-29  
**Scope:** `core/langchain_adapter.py`, `core/llm_client.py`, `core/ai_models.py`, `core/rag_engine.py`  
**Verification Status:** VERIFIED (`test_langchain_adapter.py` 5 passed; honest non-fabrication boundary enforced)

---

## 1. Architecture & Findings

- **Model Providers Supported (`core/ai_models.py` + `core/integrations/ai_providers.py`):** OpenAI, Anthropic, Google Gemini, OpenRouter, Ollama (local), plus Deterministic Heuristic Engine fallback.
- **Prompt Injection Defense (`core/langchain_adapter.py`):** `SecurityPromptTemplate` and `SNMKChatModel` strip `PROMPT_INJECTION_PATTERNS` (`[FLAGGED_INJECTION_NEUTRALIZED]`).
- **Honest Non-Fabrication Boundary:** Preserved updated `core/langchain_adapter.py` wiring calling `self._client.reason(sanitized_prompt)` and assigning `severity="UNVERIFIED"`, `confidence="UNVERIFIED"`, `cvss_score=0.0` so AI posture narratives are strictly separated from verified scanner PoC evidence.
- **`langchain-core` Package State:** `is_langchain_installed` checks `importlib.util.find_spec("langchain_core")`; when absent, `SNMKChatModel` uses `SWALLMClient` directly without failing or introducing unnecessary heavyweight dependencies.

---

## 2. Tests Executed & Results

- `tests/test_langchain_adapter.py`: **5 passed** (prompt injection neutralization, structured output schema, `SNMKChatModel.ainvoke`, LangChain tool, and `SecurityAnalysisChain`).
- `tests/test_rag_and_memory_engine.py`: **4 passed** (in baseline full run).
