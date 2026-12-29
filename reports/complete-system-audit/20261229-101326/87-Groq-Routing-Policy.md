# 87 — Groq Routing Policy

Modes implemented in `core/llm_client.py`:
1. **LOCAL_PRIVATE** — Ollama/heuristic. Default and unchanged (Ministral remains the active engine).
2. **GROQ_CLOUD** — only when Groq is explicitly selected (agent provider, vault default, or provider param) with a vault/direct credential; env-only credentials additionally require `GROQ_ENABLED=true` **and** `GROQ_EXTERNAL_DATA_ENABLED=true`.
3. **MANUAL** — operator picks any configured model in AI Models / agent form (Groq option added).
4. **APPROVED_AUTOMATIC** — auto mode selects Groq only under the same two opt-in env switches; `GROQ_AUTO_FALLBACK_ENABLED` gates auto-fallback concepts and defaults off.

No silent external fallback: failures return a labelled notice and the existing deterministic heuristic path, and the UI/comparison explicitly states cloud use is explicit-only. Previous keyless/health repairs (B7/B8 batches) were regression-run (97 tests pass).
