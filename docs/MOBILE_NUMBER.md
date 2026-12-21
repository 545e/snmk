# SNMK MAP - Mobile Number & Geolocation

**Where:** MAP workspace -> **Mobile Number** (the first tab, selected by default).
**Code:** `core/map_mobile_store.py`, `web/map_mobile_api.py`,
`web/static/mobile_intel_map.js`, `viewMap` / `tabPane_mobile` in
`web/static/index.html`.

## Features

- Local libphonenumber metadata: validity, E.164/national/international
  formats, number type (mobile, landline, VoIP, toll-free, fixed-or-mobile),
  allocation carrier, numbering-plan region, time zone, masked display.
- The Mobile Number workflow is strictly local: no map, tile fetch, provider,
  Telegram, IP lookup or GPS permission follows number entry or validation. The
  right panel explains why a phone number has no location, with a separate GPS
  workspace.
- Six compact number cards (pattern status, country/region, type, original
  carrier, numbering area, possible time zones) in the Mobile Number workflow.
  Location, consent and directory state live in their own workflows.
- Authorized contact directory with consent checks, encrypted personal fields
  and a keyed HMAC number index.
- Consent-based location sharing (once / 5 / 15 / 30 / 60 minutes, precision
  choice, immediate revocation, expiring sessions).
- Browser GPS ("Use My Location") in the separate **GPS Location** workspace,
  manual coordinate validation and saved authorized locations on the existing
  Leaflet map. The map and its tiles are created lazily; external tiles require
  an explicit approval button.
- Reports: JSON, CSV and PDF (redacted).
- All requests are audited without logging numbers or personal values, and
  sensitive responses are sent with `Cache-Control: no-store`.

## Installation

Windows PowerShell:

```powershell
.\scripts\setup-mobile.ps1
```

Linux / macOS:

```bash
chmod +x scripts/setup-mobile.sh && ./scripts/setup-mobile.sh
```

The scripts reuse an existing `venv`/`.venv`, install `requirements.txt`, create
`.env` only when it is missing, verify the module imports and print the startup
command.

## Configuration

See the "SNMK MAP - MOBILE NUMBER & GEOLOCATION" section of `.env.example`.

| Variable | Default | Meaning |
|---|---|---|
| `MOBILE_MODULE_ENABLED` | true | Master switch for the panel |
| `MOBILE_DEFAULT_COUNTRY` | IN | Default parsing region |
| `MOBILE_DIRECTORY_ENABLED` | false | Authorized contact directory |
| `CONTACT_LOOKUP_HMAC_KEY` | empty | Required by the directory (never commit) |
| `LOCATION_SHARING_ENABLED` | false | Consent-based sharing |
| `LOCATION_SESSION_TTL_MINUTES` | 15 | Consent window |
| `LOCATION_MAX_EXPIRY_SECONDS` | 3600 | Hard cap per sharing session |
| `MAP_PROVIDER` / `MAP_TILE_URL` | leaflet / OSM | Basemap |
| `MOBILE_RATE_LIMIT_PER_MINUTE` | 20 | Per-operator limit |

Only optional keys are listed; local validation needs none. Generate the HMAC
key with `python -c "import secrets; print(secrets.token_urlsafe(48))"` and put
it in `.env` - never in the repository.

## Usage

1. Open MAP; **Mobile Number** is already selected.
2. Choose a country, type a number (Enter submits) and press **Analyze Number**.
3. Open **GPS Location** for browser location. **Use My Location** asks for
   permission only on click.
4. **Preview My Location** acquires one reading and shows it locally. Nothing is
   sent until **Confirm Share**. Choose precision and duration first.
   **Stop Sharing** / **Revoke Access** ends an active session.
5. The **Authorized Contacts** tab saves directory records only when
   `MOBILE_DIRECTORY_ENABLED=true` and an HMAC key exists. A successful number
   format check never grants directory access.

## Privacy and limitations

- A valid pattern does not prove the number is active, reachable or owned.
- Allocation carrier data can be stale after mobile number portability.
- Numbering-plan geography is approximate and does **not** represent the
  device's or owner's current location. A number never produces a map marker;
  the GPS workspace is separate and permission-based.
- Authorized records are owner-scoped, consent-checked and masked by default;
  revealing sensitive fields requires the admin role.
- Unknown and unauthorized numbers receive the same generic answer.
- Raw numbers are not stored in the contact directory (HMAC index + masked
  display only); personal fields are encrypted with the platform vault.
- Location sessions expire and can be revoked; there is no background tracking.
- Local metadata works offline; external providers remain **Not configured**
  until credentials are supplied.

## Data retention

Contact records are soft-deleted and remain auditable. Location sessions expire
after the chosen duration (`LOCATION_MAX_EXPIRY_SECONDS` cap) or on revocation.
Audit rows contain actions and outcomes only - never numbers, coordinates or
personal values.

## Testing

```powershell
.\venv\Scripts\python.exe -m pytest tests/test_map_mobile_api.py tests/test_map_workflow_isolation.py tests/test_email_validation.py tests/test_map_email_api.py tests/test_breach_service.py tests/test_map_breach_api.py tests/test_telegram_link.py tests/test_osint_public.py -v
.\venv\Scripts\python.exe tests\e2e_map_mobile_browser_test.py
```

The E2E suite runs against a real local server in Chromium at desktop and Pixel 7
viewports. Provider tests use mocked responses only; no real breach, Telegram,
SMS or email traffic is generated.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Authorized directory is disabled` | Missing flag or HMAC key | Set `MOBILE_DIRECTORY_ENABLED=true` and `CONTACT_LOOKUP_HMAC_KEY` |
| `Location sharing is disabled` | `LOCATION_SHARING_ENABLED=false` | Enable deliberately |
| `Location permission declined` | Browser denied geolocation | Grant permission; use `http://127.0.0.1` or HTTPS |
| Map is blank | Tiles blocked | Check access to the tile host and the browser console |
| No authorized record | Not owned by you or consent expired | Check consent expiry; records are owner-scoped |

## Email workflow

**Where:** MAP -> **Email** (second tab). **Code:** `core/email_validation.py`,
`web/map_email_api.py`, `web/static/map_email.js`.

- `POST /api/map/email/validate` checks exactly one mailbox with
  `email-validator` while explicitly disabling deliverability checks. It performs
  no DNS, MX, SMTP, HIBP, provider or account lookup and sends no email.
- Input is bounded (254 characters), control characters and header-injection
  sequences are rejected, and multiple recipients or display names are refused.
- Local-part case, dots and plus tags are preserved. The domain is normalized and
  the ASCII (A-label) form is shown for internationalized domains.
- The result is masked and explicitly labels mailbox existence, deliverability
  and ownership as **Not checked**.
- `GET /api/map/email/me` reports the signed-in account's real registered-mailbox
  state. This checkout has no account-email registry or authenticated mail
  transport, so it reports **No registered email** and disables verification
  rather than simulating a message. Typed addresses are never used here.

## Telegram workflow

**Where:** MAP -> **Telegram**. **Code:** `core/telegram_link.py`,
`web/map_mobile_api.py` (`/api/map/telegram/*`), `web/static/map_telegram.js`.

- Linking uses a 32-byte base64url start parameter, stored only as a digest with
  a five-minute expiry. The private chat claims the challenge, then the original
  signed-in SNMK account must confirm it.
- Linking proves control of the chat for this interaction. It is not identity,
  number ownership, presence or location consent.
- The service callback `/api/map/telegram/webhook` validates Telegram's secret
  header, bounds the body, deduplicates `update_id` and is idempotent. Operator
  endpoints keep normal SNMK authentication.
- **Test Connection** calls `getMe` only on explicit click and never returns the
  token. No message is sent to a typed number.
- Requires `TELEGRAM_ENABLED=true`, a BotFather token in
  `TELEGRAM_BOT_TOKEN`, and (for webhooks) a separately generated
  `TELEGRAM_WEBHOOK_SECRET` on a public HTTPS endpoint. Never use the bot token
  as the webhook secret.

## Public OSINT workflow

**Where:** MAP -> **OSINT Information**. **Code:** `core/osint_public.py`,
`web/map_osint_api.py`, `web/static/map_osint.js`.

- Independent input for a public organization, official reference or geographic
  place. It is never prefilled from a phone number, email, contact or Telegram
  identity.
- Phone-number-like strings (leading `+`, seven or more digits), email addresses
  and control characters are rejected before any provider request.
- Allowlisted providers only: Wikidata (`WIKIDATA_ENABLED=true`) and GeoNames
  (`GEONAMES_ENABLED=true` plus `GEONAMES_USERNAME`). No arbitrary URL is fetched
  by the server.
- Facts show subject, value, provider, a constructed provider source link, query
  type, retrieval time, verification basis and retention. Conflicting provider
  records are displayed side by side without invented confidence scores.
- Coordinates from place records are not plotted on the device map. Results are
  transient and sent with `Cache-Control: no-store`.

## Breach Exposure workflow

**Where:** MAP -> **Breach Exposure**. **Code:** `core/breach_service.py`,
`web/map_breach_api.py`, `web/static/map_breach.js`.

- Three separate scopes: **Public Breach Notices**, **My Verified Email** and
  **Verified Organization Domain**.
- Opening the tab fetches only local capability/account state. The public
  catalogue is fetched only after **Refresh Public Catalogue**, from the fixed
  `https://haveibeenpwned.com/api/v3/breaches` origin with a descriptive
  User-Agent, no redirects, a timeout and a 5 MB response cap. The request carries
  no account, email, phone, contact, coordinate or Telegram data.
- Public incident data is untrusted text: HTML is stripped and rendered as plain
  text. Incidents that report phone numbers as a category never identify which
  number was involved and never create an individual match, contact or pin.
- Account checks require the signed-in account's verified mailbox; domain
  summaries require a locally authorized tenant domain. Neither exists here, so
  both actions are disabled and explained. `HIBP_API_KEY` alone grants no
  cross-tenant rights.
- Failures are distinct: rate limited (with `Retry-After`), access denied,
  temporarily unavailable and malformed. They are never shown as zero matches.
- Only the in-memory public catalogue is cached. No personal match history is
  stored, and no breach data is sent to Telegram or an AI prompt.
- Attribution: **Source: Have I Been Pwned** (https://haveibeenpwned.com/).
  Breach summaries are CC BY 4.0; summaries in SNMK are shortened plain text.

## Known limitations

- Country reference rings/rectangles are coarse extents, not borders.
- External telecom providers (Twilio, IPQS, ...) are not configured by default.
- Browser emulation was used for mobile verification; physical device testing is separate.
- Provider-reported portability/SIM-swap data depends on the configured provider.
- Account-email verification, personal HIBP checks and verified-domain summaries are
  **blocked** in this checkout because no account mailbox verification, HIBP
  subscription or tenant-domain authorization registry exists. The public catalogue
  is the only breach scope implemented end to end.
- The Telegram poller/webhook delivery worker is not started automatically; the
  link-challenge API, callback and UI are implemented, and an explicit deployer
  action is required to run delivery.
