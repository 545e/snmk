# 90 — Groq MCP Validation

Existing SNMK MCP configuration was inspected: no MCP server/client configuration exists in `core/` or the server (grep for mcp/MCP in core returned no integration code). Therefore:

- No MCP server was registered, installed, or altered.
- `GROQ_REMOTE_MCP_ENABLED=false` (default) keeps any future remote MCP off.
- The approved read-only functions in 89-Groq-Function-Calling.md are the controlled surface any future MCP exposure must reuse (server allowlist = this module's allowlist, role/workspace checks reused).
- Status: **NOT IMPLEMENTED as a live MCP bridge** — honestly disabled, nothing to validate live. Test G30 asserts the default-off posture.
