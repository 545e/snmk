# AI Mobile Intelligence Center

The Mobile Intelligence Center turns an authorized phone number into validated,
honestly-labelled telecom metadata. It never derives a subscriber's identity,
address, call records, messages or live device location.

## Workflow

```
authorization -> local validation -> provider selection -> provider lookup
   -> response validation -> normalization -> cross-provider correlation
   -> confidence -> risk indicators -> numbering-plan geography
   -> AI summary -> independent verification -> SQLite persistence
   -> dashboard / report
```

## Layers

| Layer | File | Responsibility |
|---|---|---|
| Validation | `core/phone/validation.py` | Google libphonenumber parsing, E.164/national/international formats, number type, allocation carrier, timezone, masking. |
| Providers | `core/phone/providers.py` | Modular adapters (local, Twilio, Numverify, IPQS, Vonage, Telnyx, Telesign, Abstract). Unconfigured providers report `Not configured` and are skipped. |
| Agents | `core/phone/agents.py` | 22 permission-bounded agents; every step is persisted as a structured task. |
| Service | `core/phone/service.py` | Authorization, rate limits, provider selection, fallback, circuit breaker, cache, confidence, risk, AI summary, verification. |
| Storage | `core/phone/store.py` | Additive SQLite tables on the platform database; retention and deletion. |
| API | `web/phone_api.py` | REST endpoints (see `/docs`) for lookups, providers, agents, jobs, reports and consent-based location sharing. |

## What is reported

Available: validity, country, calling code, ISO code, number type (mobile,
landline, VoIP, toll-free, ...), original (allocation) carrier, current carrier
when a provider returns it, numbering-plan region, timezone, portability
metadata where supported, provider-reported fraud/abuse signals, confidence
with reasons, and risk indicators classified as verified / potential /
unverified / unsupported / conflicting.

Always labelled unavailable or unsupported: SIM-swap risk, line status and
portability unless a configured provider actually returns them.

Never derived: subscriber name or identity, private address, Aadhaar or any
national ID, call detail records, SMS content, current device location.

## Key distinctions

- **Original carrier** comes from libphonenumber's allocation mapping and can
  be stale after mobile number portability. **Current carrier** is only shown
  when a provider returns it.
- **Numbering-plan geography** is approximate. For Indian numbers a prefix does
  not identify the user's current state or city.
- **Risk indicators are signals, not conclusions.** VoIP, prepaid status or a
  region never classify a person as fraudulent.
- **Confidence** describes metadata reliability only, never location certainty.

## Configuration

See `PHONE_API_SETUP.md` and the "SNMK MOBILE INTELLIGENCE" section of
`.env.example`. The module works fully offline with the local validator; paid
providers are optional.

## API summary

| Endpoint | Purpose |
|---|---|
| `POST /api/phone/validate` | Offline validation only |
| `POST /api/phone/lookup` | Authorized multi-stage lookup |
| `GET /api/phone/results/{lookup_id}` | Stored result (masked) |
| `GET /api/phone/history` | Paginated history |
| `DELETE /api/phone/results/{lookup_id}` | Delete a stored result |
| `GET /api/phone/providers` (+`/health`, `POST /providers/test`) | Provider status |
| `GET /api/phone/agents` (+`/status`) | Agent workforce and task records |
| `GET /api/phone/jobs/{job_id}`, `POST .../cancel` | Background job state |
| `GET /api/phone/reports/{lookup_id}?fmt=json\|csv\|markdown\|html` | Reports |
| `/api/location/consent`, `/share`, `/session/{id}`, `/revoke` | Consent-based location sharing (disabled by default) |
