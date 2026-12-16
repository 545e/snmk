# Location diagnostics API and AI advisor

Open the **Location diagnostics & AI help** link from the MAP local location page. This is a separate same-origin page. The original location page remains disconnected from APIs and keeps coordinates only in page memory.

Authenticated admin/operator endpoints:

- GET `/api/network/local-location/help/capabilities` returns feature and configuration status without exposing keys or provider URLs.
- POST `/api/network/local-location/help/advise` accepts a fixed diagnostic topic and an optional boolean `use_ai`. Extra fields are rejected. The only supported topics are secure context, denied permission, unavailable location, accuracy, calling code, and privacy.

The optional AI advisor uses the existing configured model client when explicitly selected. Its input contains only a fixed diagnostic topic and approved help choices. It cannot run tools or access user location, numbers, arbitrary prompts, RAG or session memory. Model output must validate as a permitted choice; invalid or unavailable output returns explicitly labelled local guidance. No API key is embedded. Real provider connectivity depends on existing configuration.

Run `python -m unittest discover -s tests -p test_location_help_api.py` from the repository root. Tests use an injected provider stand-in; they do not verify a live provider call.
