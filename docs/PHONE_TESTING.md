# Mobile Intelligence - Testing

All tests use synthetic numbers and isolated databases. No real phone-number
lookup is performed, and no external provider is called.

## Automated suites

| Suite | File | Covers |
|---|---|---|
| Validation | `tests/test_phone_validation.py` | Indian and international formats, missing country code, invalid input, E.164, normalization notes, masking. |
| Providers | `tests/test_phone_providers.py` | Local provider, unconfigured providers, secret non-exposure, fixture-based response mapping, HTTP 401, invalid JSON. |
| Service | `tests/test_phone_service.py` | Authorization, rate limit, rejection without provider calls, persistence, conflicts, fallback, AI labelling and failure fallback, fraud-risk classification, no coordinates, agent tasks. |
| API | `tests/test_phone_api.py` | Validate/lookup/history/delete, provider endpoints, agents, all report formats, location consent/share/revoke/expiry and coordinate validation. |
| Browser | `tests/e2e_mobile_intel_browser_test.py` | Desktop and Pixel 7: providers panel, validation, lookup, result cards, AI summary, agent pills, country reference on the map, history masking, no JS errors. |

## Running

```powershell
.\venv\Scripts\python.exe -m pytest tests/test_phone_validation.py tests/test_phone_providers.py tests/test_phone_service.py tests/test_phone_api.py -v
.\venv\Scripts\python.exe tests\e2e_mobile_intel_browser_test.py
```

## What is NOT tested here

- **Live provider integrations: NOT CONFIGURED.** No API keys exist in the
  development environment. The adapters are verified with documented response
  fixtures and error paths; a real round trip must be re-verified once keys are
  configured.
- **AI provider calls**: the LLM is faked in unit tests; the unconfigured path
  is the real default behavior.
- **Physical mobile devices**: the Pixel 7 viewport is browser emulation.
- **MySQL backend**: the phone tables target SQLite only.

## Fixtures

Provider fixtures in `test_phone_providers.py` mirror the documented JSON
shape of each service and are explicitly labelled `FIXTURE`. They are never
presented as live results.
