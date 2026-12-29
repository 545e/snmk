# 96 — Groq Structured Outputs

`validate_structured_output(raw, schema_model)` in `groq_tools.py` parses model JSON and validates with the application's pydantic schemas; malformed JSON or schema violations raise ValueError and must be rejected by callers. Model output is treated as untrusted text everywhere (existing Copilot rendering unchanged). Test G27 covers valid, malformed-JSON, and schema-failure cases.
