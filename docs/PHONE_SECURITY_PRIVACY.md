# Mobile Intelligence - Security & Privacy

This module handles personal data (phone numbers). It is built for authorized,
minimized and auditable use. **No legal compliance is claimed**: evaluate your
own obligations, including India's Digital Personal Data Protection framework
and other jurisdiction-specific rules, with qualified advice.

## Controls implemented

| Area | Control |
|---|---|
| Authorization | `PHONE_LOOKUP_REQUIRE_AUTHORIZATION` requires an authorization reference; it is recorded in `phone_authorization_records` and in the audit log. |
| Access control | All endpoints sit behind the platform's `require_role(["admin", "operator"])` dependency. |
| Rate limiting | Per-operator limit (`PHONE_LOOKUP_RATE_LIMIT`, default 10/min) plus the platform's HTTP rate limiter. |
| Bulk enumeration | The API accepts one number per request; bulk mode is off by default (`PHONE_ALLOW_BULK_LOOKUP=false`). |
| Data minimization | Raw numbers are never persisted by default; history and reports use a masked number (`+*********210`). |
| Encryption | If raw-number storage is explicitly enabled, the value is encrypted with the credential vault. Provider fields are metadata, not identifiers. |
| Secret handling | API keys live only in the environment; the API returns `configured`/`missing`, never values. Logs contain no keys or numbers. |
| Retention | `PHONE_DATA_RETENTION_DAYS`, `expires_at`, purge, and immediate deletion via the API. |
| Audit | Every lookup start/completion/failure, read, delete and report is appended to `phone_lookup_audit_logs`. |
| Input validation | Numbers are length/charset limited and parsed by libphonenumber; Pydantic validates API bodies; coordinates are range-checked. |
| SQL safety | All queries are parameterized; table names come from fixed tuples. |
| XSS safety | The frontend escapes every backend and provider value before inserting HTML. |
| Untrusted data | Provider responses are parsed defensively and sanitized before being included in an AI prompt; the prompt states they are data, not instructions. |
| SSRF | Provider calls use fixed HTTPS endpoint templates; users cannot supply a URL. |
| Permissions policy | `camera`, `microphone`, `payment`, `usb` are disabled. `geolocation` is allowed for this origin only, because the consent-sharing module needs it, and the browser still prompts the user. |

## What this module will not do

- Infer or display a subscriber's identity, address, Aadhaar/national ID, call
  records, messages or current device location.
- Track a device in the background, generate tracking links, or activate
  location sharing when a number is entered.
- Treat VoIP, prepaid or a particular region as evidence of fraud.

## Consent-based location sharing

A separate module, disabled by default (`LOCATION_SHARING_ENABLED=false`). A
consenting participant creates a consent record, shares one temporary reading
through the browser's own geolocation permission, and can revoke it
immediately. Sessions expire after `LOCATION_SESSION_TTL_MINUTES`. Background
tracking is rejected by the API even if requested. Location data is stored in
separate tables and is never joined to phone-number lookups.

## Operator checklist

1. Use only numbers you are authorized to assess.
2. Keep `SNMK_AUTH_ENABLED=true` and a real API key outside loopback.
3. Prefer the smallest useful retention window.
4. Review the audit log before exporting reports.
5. Do not paste real customer numbers into AI prompts outside this module -
   the module sanitizes provider data, but operator input is still data.
