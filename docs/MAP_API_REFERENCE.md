# SNMK MAP V5 API Reference

Base path: `/api/map/v5`. All routes require platform authentication
(`require_role(["admin","operator"])`). Protected data routes additionally
require a valid MAP unlock session (`require_map_unlocked`).

All request/response bodies are JSON. Errors use a consistent structure:

```
{
  "success": false,
  "error": { "code": "<CODE>", "message": "<human message>" },
  "request_id": "<generated identifier>"
}
```

## Access control

| Method | Endpoint | Description |
|---|---|---|
| GET | `/access/status` | MAP access state |
| POST | `/access/setup` | Initialize passcode (201) |
| POST | `/access/unlock` | Verify passcode, issue session |
| POST | `/access/lock` | Manually lock MAP |
| POST | `/access/change-pin` | Change passcode (requires unlock) |
| POST | `/access/revoke` | Revoke all sessions (admin) |

## Mobile number intelligence

| Method | Endpoint | Description |
|---|---|---|
| POST | `/mobile/analyze` | Local E.164 validation & metadata |

## Authorized contacts

| Method | Endpoint | Description |
|---|---|---|
| GET | `/contacts` | List contacts (paginated) |
| POST | `/contacts` | Create contact (201) |
| GET | `/contacts/{contact_id}` | Get contact |
| PATCH | `/contacts/{contact_id}` | Update contact fields |
| DELETE | `/contacts/{contact_id}` | Remove contact (204) |
| GET | `/contacts/{contact_id}/phones` | List masked phones |
| POST | `/contacts/{contact_id}/phones` | Add phone (201) |
| GET | `/contacts/{contact_id}/addresses` | List addresses |
| POST | `/contacts/{contact_id}/addresses` | Add address (201) |
| GET | `/contacts/{contact_id}/consent` | List consents |
| POST | `/contacts/{contact_id}/consent` | Grant consent (201) |
| POST | `/contacts/{contact_id}/revoke-consent` | Revoke consent |

## Verification (optional provider flow)

| Method | Endpoint | Description |
|---|---|---|
| POST | `/verification/request` | Request possession verification |
| POST | `/verification/confirm` | Confirm with provider code |
| GET | `/verification/status` | Verification status |

## Geography

| Method | Endpoint | Description |
|---|---|---|
| GET | `/geography/providers` | List configured geography providers |
| POST | `/geography/geocode` | Geocode an address (explicit consent) |
| POST | `/geography/reverse-geocode` | Reverse-geocode coordinates |

## Location sharing (consent-based)

| Method | Endpoint | Description |
|---|---|---|
| POST | `/location/share` | Create time-limited share |
| GET | `/location/shared` | List active shares |
| DELETE | `/location/shared/{share_id}` | Revoke a share |

## Cases

| Method | Endpoint | Description |
|---|---|---|
| GET | `/cases` | List cases (paginated) |
| POST | `/cases` | Create case (201) |
| GET | `/cases/{case_id}` | Get case |
| PATCH | `/cases/{case_id}` | Update case |

## Evidence

| Method | Endpoint | Description |
|---|---|---|
| GET | `/evidence` | List evidence (paginated) |
| POST | `/evidence` | Create evidence record (201) |

## Reports

| Method | Endpoint | Description |
|---|---|---|
| POST | `/reports` | Generate redacted report (201) |
| GET | `/reports/{report_id}` | Get report |

## Provider health

| Method | Endpoint | Description |
|---|---|---|
| GET | `/providers` | List providers |
| GET | `/providers/status` | Aggregate health |
| POST | `/providers/{provider_id}/test` | Test provider (admin) |

## Audit

| Method | Endpoint | Description |
|---|---|---|
| GET | `/audit` | List privacy-safe audit events (paginated) |

## Status codes

200 success · 201 created · 400 invalid request · 401 authentication required ·
403 permission denied · 404 record unavailable · 409 conflict · 422 validation
error · 423 MAP locked · 429 rate limited · 503 provider unavailable.

Never return stored PIN hashes or authentication secrets. Personal data never
appears in URLs, logs, or error messages.
