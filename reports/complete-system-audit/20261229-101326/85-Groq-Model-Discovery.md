# 85 — Groq Model Discovery

- `GET /models` through the SDK (`models.list()`), cached 300s per base URL, `force=true` refresh from the UI button.
- Discovered models are upserted into `ai_models` as non-default cards with status AVAILABLE/UNAVAILABLE (active flag), context window recorded in the description. Discovery never changes the operator's default model.
- Empty catalog, auth failure (401/403), and rate limit (429) are reported truthfully and cache nothing.
- States are kept separate in reporting: AVAILABLE (in catalog) / CONFIGURED (vault row) / REACHABLE+AUTHORIZED (connection test) / INFERENCE_VERIFIED (real minimal completion).
