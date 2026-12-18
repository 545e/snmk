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
- 12 KPI cards (number status, country, type, carrier, region, timezone,
  record status, data source, location source, GPS accuracy, consent, updated).
- Authorized contact directory with consent checks, encrypted personal fields
  and a keyed HMAC number index.
- Consent-based location sharing (once / 5 / 15 / 30 / 60 minutes, precision
  choice, immediate revocation, expiring sessions).
- Browser GPS ("Use My Location"), manual coordinate validation and saved
  authorized locations, plotted on the existing Leaflet map with a legend.
  The map is created lazily, only on an explicit location action.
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
3. **Use My Location** asks the browser for permission only on click.
4. **Share My Location** explains the purpose, lets you choose precision and
   duration, then shares one reading. **Stop Sharing** / **Revoke Access** ends it.
5. The directory saves records for the analyzed number only when
   `MOBILE_DIRECTORY_ENABLED=true` and an HMAC key exists.

## Privacy and limitations

- A valid pattern does not prove the number is active, reachable or owned.
- Allocation carrier data can be stale after mobile number portability.
- Numbering-plan geography is approximate and does **not** represent the
  device's or owner's current location; the map shows a country reference area,
  never a phone-number position marker.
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
.\venv\Scripts\python.exe -m pytest tests/test_map_mobile_api.py -v
.\venv\Scripts\python.exe tests\e2e_map_mobile_browser_test.py
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Authorized directory is disabled` | Missing flag or HMAC key | Set `MOBILE_DIRECTORY_ENABLED=true` and `CONTACT_LOOKUP_HMAC_KEY` |
| `Location sharing is disabled` | `LOCATION_SHARING_ENABLED=false` | Enable deliberately |
| `Location permission declined` | Browser denied geolocation | Grant permission; use `http://127.0.0.1` or HTTPS |
| Map is blank | Tiles blocked | Check access to the tile host and the browser console |
| No authorized record | Not owned by you or consent expired | Check consent expiry; records are owner-scoped |

## Known limitations

- Country reference rectangles are coarse extents, not borders.
- External telecom providers (Twilio, IPQS, ...) are not configured by default.
- Browser emulation was used for mobile verification; physical device testing is separate.
- Provider-reported portability/SIM-swap data depends on the configured provider.
