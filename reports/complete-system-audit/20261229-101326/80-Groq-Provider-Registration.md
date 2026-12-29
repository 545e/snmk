# 80 — Groq Provider Registration

- Adapter: `GroqCloudAdapter` (`provider_id="groq"`, category `ai_provider`, display "GroqCloud").
- Registered in `IntegrationRegistry._register_defaults()`; visible in `/api/integrations/providers` with `keyless=false`, `requires_credentials=true` (server-authoritative classification).
- Credential fields: `api_key` (required, password) and optional `base_url` (approved `api.groq.com` host only, via endpoint policy).
- NOT_CONFIGURED until the operator saves a key in the encrypted vault (or sets GROQ_ENABLED=true + GROQ_API_KEY). No provider row was created with a dummy/placeholder key.
