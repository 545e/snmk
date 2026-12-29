# 82 — Groq Configuration Guide

Configuration precedence (highest first): per-request/agent credential > encrypted vault (Platform > API Keys) > environment (only when `GROQ_ENABLED=true`).

Environment placeholders are in `.env.example` (empty values only; `.env` was not overwritten):
`GROQ_API_KEY=`, `GROQ_ENABLED=false`, `GROQ_BASE_URL=https://api.groq.com/openai/v1`, `GROQ_DEFAULT_MODEL=`, `GROQ_TIMEOUT_SECONDS=45` (validated/clamped 5-120), `GROQ_MAX_RETRIES=2` (0-5), `GROQ_STREAMING_ENABLED=true`, `GROQ_TOOL_CALLING_ENABLED=false`, `GROQ_REMOTE_MCP_ENABLED=false`, `GROQ_EXTERNAL_DATA_ENABLED=false`, `GROQ_AUTO_FALLBACK_ENABLED=false`.

To configure securely: Platform > API Keys > GroqCloud > + Configure > paste the key from https://console.groq.com/keys > Save > Test. Never paste keys into chat, tickets, or screenshots.
