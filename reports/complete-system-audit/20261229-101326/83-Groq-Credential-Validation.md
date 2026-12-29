# 83 — Groq Credential Validation

- Missing key: `NOT_CONFIGURED` ("Groq API key missing.").
- Invalid key (mocked 401): `AUTHENTICATION_FAILED`.
- Forbidden (403): `AUTHENTICATION_FAILED`; rate limited (429): `RATE_LIMITED`; timeout/connection: `UNREACHABLE`; malformed/empty: `ERROR`. Messages are fixed strings — the key is never echoed into responses or logs.
- Storage: existing encrypted vault (masked at rest; never returned to browsers; no localStorage/sessionStorage use).
- Verified by tests G03-G11 (masking, rotation fixture, removal fixture, disable/enable, persistence). No real Groq key exists on this machine, so live validation is **not** claimed.
