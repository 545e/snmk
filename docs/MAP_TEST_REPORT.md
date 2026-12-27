# SNMK MAP V5 Test Report

## Summary

MAP V5 + Mobile Intelligence was implemented as an additive, secure workspace
alongside the existing SNMK VAPT dashboard and MAP V4. All new functionality
was verified with automated tests against an isolated temporary SQLite database
(never the production/local database).

## Test modules added

| Test module | Coverage |
|---|---|
| `tests/test_map_access_control.py` | Setup, unlock, lock, status, change-pin, revoke, lockout |
| `tests/test_map_session_expiry.py` | Session expiry, idle/max timeouts, expired-cookie rejection |
| `tests/test_map_pin_security.py` | Salted hashing, invalid-PIN rejection, remaining attempts, lockout |
| `tests/test_mobile_number_validation.py` | Local analysis, E.164, masking, international, invalid input, limits |
| `tests/test_authorized_contacts.py` | Contact CRUD, masked E.164, addresses, consent, revocation, isolation |
| `tests/test_map_api_contracts.py` | Error shapes, status codes, input validation, case/evidence/report/provider |
| `tests/test_map_provider_health.py` | Provider registry, truthful health status, unknown provider 404 |
| `tests/test_map_feature_preservation.py` | VAPT dashboard, branding, MAP V4, no legacy SOC restored |
| `tests/test_map_dashboard_regression.py` | Full app mounts V4 + V5 side by side, health OK |

## Verified results

- 61 MAP V5 tests passed, 0 failed.
- Existing feature preservation tests pass (7/7).
- Existing MAP V4 / phone validation tests pass (65/65).
- Backend: status/setup/unlock/lock/change-pin/revoke, mobile analyze,
  contacts CRUD (phones/addresses/consent), verification, geography, location
  share, cases, evidence, reports, provider health, audit all verified.
- Frontend: lock screen, workspace, inspector tabs, phone-number input with
  country selector, Leaflet map, markers, GPS, responsive layout implemented
  and syntax-checked.
- No passcodes, API keys, private records, or databases committed.

## Existing features preserved

- VAPT dashboard, branding, and all navigation views preserved.
- MAP V4 preserved (`map-v4.js`, `map-v4-panels.js`, `map_v4_api.py`).
- Existing authentication/authorization preserved.
- No legacy SOC interface restored.
- Main branch unchanged; all work on `feature/snmk-map-v5-mobile-intelligence`.

## Limitations

- Optional external providers (Twilio Verify, Google Maps Platform, Mapbox)
  require credentials and report truthfully via provider health; an untested
  provider is never reported healthy.
- Full browser/visual regression testing (Playwright) and Android Capacitor
  build verification were not executed in this environment.
