# 98 — Groq Error Handling

Mapping (adapter `_map_error`): missing key NOT_CONFIGURED; 401/403 AUTHENTICATION_FAILED; 429 RATE_LIMITED; timeout/connection UNREACHABLE; 404 model ERROR ("refresh catalog"); 400/422 ERROR; empty/malformed ERROR; policy-blocked endpoint BLOCKED. All user-facing messages are fixed strings; SDK exceptions are sanitized (no key/header/body echo). Local Ollama/heuristic functionality is unaffected during cloud outages (verified G23-G26, G38).
