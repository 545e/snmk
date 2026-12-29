# 94 — Groq Privacy Validation

- No key configured on this machine; no Groq traffic occurred during verification except one mocked-transport suite and one upstream-docs check.
- Cloud calls require explicit selection + permission gate (87-Groq-Routing-Policy.md). Auto mode does not silently route to Groq (tested G34).
- Credentials: encrypted server-side vault only; masked in APIs; absent from logs/screenshots/reports/ZIP (verified G33; a placeholder env key test row was created and deleted, never a real secret).
- Evidence/photos/documents/GPS/phone data: no transmission code paths added (G35-G37 schema-level rejection tests).
- Remaining risk to review: the in-process usage counters (llm-status) are session-scoped and reset on restart — intentional, no prompt content stored.
