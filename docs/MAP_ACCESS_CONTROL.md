# SNMK MAP Access Control

Server-side protection for the MAP workspace. MAP access requires, in order:

1. Valid existing account authentication (platform session / API key).
2. Appropriate MAP permission (operator role).
3. A valid additional MAP unlock session (passcode).
4. Appropriate workspace and record permissions.

## Endpoints

All endpoints are under `/api/map/v5/access/*` and require the platform's
normal authentication. Protected data endpoints additionally require
`require_map_unlocked` (a valid, non-expired unlock session).

| Endpoint | Method | Status codes | Purpose |
|---|---|---|---|
| `/access/status` | GET | 200 | Returns authenticated, map_permission, map_unlocked, setup_required, expires_at. |
| `/access/setup` | POST | 201, 400, 409 | Initialize the MAP passcode (administrator, once). Requires passcode + confirm (6+ digits or strong passphrase). |
| `/access/unlock` | POST | 200, 401, 423 | Verify passcode and issue a time-limited unlock session (httpOnly cookie `snmk_map_session`). |
| `/access/lock` | POST | 200 | Manually lock MAP and revoke the unlock session. |
| `/access/change-pin` | POST | 200, 400, 401, 423 | Change passcode (requires unlock; invalidates all sessions). |
| `/access/revoke` | POST | 200, 403 | Revoke all MAP sessions for an owner (administrator recovery). |

## Passcode setup (administrator)

1. Open MAP → you are presented with the Secure MAP Workspace lock screen.
2. If `setup_required` is true, enter a passcode (6+ digits or a strong passphrase) and confirm it.
3. Submit via "Set MAP passcode". This is a one-time initialization; later changes use Change PIN.
4. Never use a previously disclosed PIN as a production default. Never store the passcode in `.env`, source, browser storage, or logs.

## Session behavior

- Maximum failed attempts: 5 (configurable `SNMK_MAP_MAX_FAILED_ATTEMPTS`).
- Temporary lockout: 15 minutes (configurable `SNMK_MAP_LOCKOUT_MINUTES`).
- Idle timeout: 10 minutes (configurable `SNMK_MAP_IDLE_TIMEOUT_MINUTES`).
- Maximum unlock session: 30 minutes (configurable `SNMK_MAP_SESSION_MAX_MINUTES`).
- On lock: clear sensitive rendered data, remove markers, cancel pending requests,
  stop location subscriptions, clear sensitive client memory, preserve saved DB
  records, synchronize lock status across browser tabs.

## Security properties

- Passcode is salted-hashed (PBKDF2-SHA256); never stored or returned in plaintext.
- Unlock sessions use secure random identifiers, server-side expiration, and
  httpOnly cookies.
- Rate limiting, progressive retry delays, CSRF protection (`X-Requested-With:
  SNMK`).
- Logout invalidation, credential-change invalidation, workspace-switch
  invalidation, role-change invalidation, manual locking, session revocation.
- Security audit events are recorded (privacy-safe, no raw personal data).

## Configuration

All values are configurable via environment variables (see `.env.example`):
`SNMK_MAP_LOCK_ENABLED`, `SNMK_MAP_IDLE_TIMEOUT_MINUTES`,
`SNMK_MAP_SESSION_MAX_MINUTES`, `SNMK_MAP_MAX_FAILED_ATTEMPTS`,
`SNMK_MAP_LOCKOUT_MINUTES`. The MAP passcode is never placed in `.env.example`.
