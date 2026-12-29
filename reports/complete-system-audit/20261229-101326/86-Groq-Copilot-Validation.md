# 86 — Groq Copilot Validation

- Copilot resolves an explicit Groq agent/provider through the existing `SWALLMClient(provider="groq")` path, now delegated to the GroqCloud adapter.
- Mocked chat completion verified (G19/G20); streaming verified at adapter level with a fake async stream incl. cancellation cleanup (G21/G22). The existing Copilot HTTP transport remains request/response (no SSE endpoint was added) — streaming is proven in the adapter, not yet wired into the Copilot UI transport.
- No heuristic response is ever presented as Groq-generated: provider/model/status fields in Copilot responses come from the actual client used.
- Conversation history is only forwarded when the operator explicitly selected Groq for that request (existing Copilot behavior, now gated by the Groq routing policy).
