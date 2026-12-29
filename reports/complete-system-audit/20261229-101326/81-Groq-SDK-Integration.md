# 81 — Groq SDK Integration

- Official SDK installed into the project venv: `groq 1.7.0` (`pip install groq`), pinned in `requirements.txt` as `groq>=1.7.0,<2.0.0`.
- Production client: `groq.AsyncGroq(api_key=..., base_url=..., timeout=..., max_retries=...)` built via the adapter's `client_factory` (injectable for tests).
- Verified against current official docs (Context7 /groq/groq-python + console.groq.com): `models.list()`, `chat.completions.create(stream=True)` async iteration, typed errors `AuthenticationError` (401), `PermissionDeniedError` (403), `NotFoundError` (404), `RateLimitError` (429), `APIConnectionError`/`APITimeoutError`.
- Application startup verified after installation (server restarted on 127.0.0.1:8000; providers + llm-status endpoints OK).
