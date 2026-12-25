# SNMK MAP V5 Architecture

Secure geographic investigation and authorized contact workspace, additive to
SNMK MAP V4. Mounted at `/api/map/v5/*`; does not replace or modify MAP V4.

## Scope

MAP V5 provides a protected, server-side passcode-gated workspace for
authorized geographic investigation and mobile intelligence. It keeps three
information sources independent:

- **SOURCE A — Number intelligence** (local `phonenumbers` metadata): formatting,
  country, number type, calling code, numbering region, original carrier,
  possible time zones. Works offline without a paid API key.
- **SOURCE B — Authorized personal records** (first-party, consented): name,
  permitted contact information, authorized address, optional consented family
  information, organization, consent, verification.
- **SOURCE C — Location information** (device GPS, voluntary shared GPS,
  user-entered coordinates, authorized saved address, authorized geographic
  evidence).

A value from one source is never inferred from another.

## Frontend

- `web/static/map-v5.css` — design tokens and layout, scoped to `.snmk-map-v5`.
- `web/static/map-v5.js` — lock screen, workspace, phone-number input, inspector
  tabs (Number / Authorized Profile / GPS), Leaflet map, markers, API client.
- Mounted into `web/static/index.html` as `#viewMapV5`; routed via
  `navToView('map-v5')` in `web/static/app.js`.

### Layout (desktop)

- Header: SNMK VAPT logo, MAP breadcrumb, workspace/project/case selectors,
  provider status, Lock MAP button, notifications, settings, user profile.
- Main: interactive map (left, ~68%) + inspector (right, ~32%).
- Inspector: resizable, collapsible, sticky title, sticky action footer,
  independently scrollable content.

### Approved design tokens

Background `#071426`, sidebar `#081A30`, inspector `#0D213B`, card `#112B48`,
primary cyan `#00D9FF`, primary blue `#2478FF`, verified green `#22C98B`,
warning amber `#F5B942`, critical red `#F05262`, advanced purple `#A879FF`,
primary text `#F1F5F9`, secondary text `#AABED4`, border `#294765`.

## Backend

- `web/map_v5_api.py` — `map_v5_router` (prefix `/api/map/v5`), mounted in
  `web/server.py` alongside the V4 routers.
- All routes require the platform's normal authentication/role dependency
  (`require_role(["admin","operator"])`). Protected data additionally requires
  a valid server-side MAP unlock session (`require_map_unlocked`).
- SQLite WAL (same database file as the platform), backward-compatible schema
  creation with column migration for pre-existing tables.

### Access control

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/map/v5/access/status` | GET | MAP access state (setup required, unlocked, expiry) |
| `/api/map/v5/access/setup` | POST | Initialize the MAP passcode (admin, once) |
| `/api/map/v5/access/unlock` | POST | Verify passcode, issue time-limited unlock session (httpOnly cookie) |
| `/api/map/v5/access/lock` | POST | Manually lock MAP, revoke the unlock session |
| `/api/map/v5/access/change-pin` | POST | Change passcode (requires unlock; invalidates sessions) |
| `/api/map/v5/access/revoke` | POST | Revoke all MAP sessions (admin recovery) |

Passcodes are salted-hashed (PBKDF2-SHA256 via `core.app_security`); never
stored, returned, or logged in plaintext.

## Security

- Server-side session expiration, configurable max-failed-attempts lockout,
  idle timeout, and maximum session duration.
- Rate limiting, progressive retry delays, secure httpOnly cookies, CSRF
  (`X-Requested-With: SNMK`), logout/password-change/workspace/role-change
  invalidation, manual locking, session revocation, security audit events.
- Direct URL and API access protected; private data never rendered behind a
  visual overlay.
- Personal data never appears in URLs, logs, or error messages.

## Preservation

- VAPT dashboard and branding preserved.
- MAP V4 preserved (`web/static/map-v4.js`, `web/static/map-v4-panels.js`,
  `web/map_v4_api.py`).
- Existing authentication and authorization preserved.
- No hardcoded passcodes; no committed API keys; no fabricated data.

## Operating notes

- Core MAP V5 works without paid API keys (local numbering metadata, Leaflet
  OSM tiles, browser geolocation).
- Optional providers (Twilio Verify, Google Maps Platform, Mapbox) require
  credentials and are reported truthfully via provider health; an untested
  provider is never reported healthy.
