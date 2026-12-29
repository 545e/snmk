# 97 — Groq Usage Management

Adapter usage counters (in-process): requests, prompt/completion tokens (from API usage when returned), rate-limited count, last/avg latency. Exposed read-only at `GET /api/ai/llm-status` as `groq_usage` and rendered in the Ollama-vs-Groq comparison panel. Limits: timeout clamped 5-120s (default 45), SDK retries clamped 0-5 (default 2), provider 429 mapped without indefinite retry. No pricing data is displayed (not verified — see unresolved issues). Counters reset on restart; no persistent billing ledger is claimed.
