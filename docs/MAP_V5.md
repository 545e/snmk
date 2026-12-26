# Secure MAP on desktop and Android

Use the current SNMK server over HTTPS. The Android companion checks the configured server and opens its hosted MAP in the system browser. The browser has its own login session. The companion never receives the PIN. For local desktop development use loopback.

## Setup

1. Enable SNMK authentication with SNMK_AUTH_ENABLED=true and configure the existing login securely, for example with SNMK_OPERATOR_PASSWORD_HASH. Use an operator or admin session. For a dedicated operator instance SNMK_DEFAULT_ROLE=operator applies to **all** password logins. Do not elevate a shared instance to give one person access.
2. In the same Python environment, working directory and SNMK_DB_PATH as the service, run `python -m web.map_access`. Enroll the exact login name with a unique 6–12 digit PIN. Repeat to reset and revoke sessions. There is no default PIN. Names are self-declared at login, so never reassign an enrolled name to a different person. Reset retains that name's saved contacts.
3. For private profiles provision SNMK_MAP_PROFILE_KEY with a Fernet key from `cryptography.fernet.Fernet.generate_key()` in the server's secret store. Keep a secure backup. Key loss makes saved profiles unreadable. No key is needed for local number validation. Restart after configuration changes.
4. Open /?mapTab=phone#/map and unlock. On Android check the HTTPS connection first and select Open secure MAP. Allow browser location access only for intentional GPS readings.

## Behavior and compatibility

Secure MAP requires a signed-in browser and a separate session-bound cookie. API-key-only clients, unauthenticated local installations and read-only roles cannot unlock. This affects MAP, phone, location and case API subpaths, including integrations using them independently. The legacy syntax-only email validator keeps its original access policy. Missing grants return 423 after authentication. State changes require the existing X-Requested-With SNMK header.

Five failed attempts trigger a 15 minute cooldown. Grants expire after 10 minutes without MAP requests or 30 minutes total. Use Lock MAP before handing over a device. Mobile browsers with a coarse pointer also request a lock on backgrounding. Offline revocation may wait for reconnect or expiry.

Profiles are private to the enrolled login across its projects. Store only consented data. Phone suffixes are two digits, never proof of identity. A saved coordinate is manually supplied and distinct from device GPS and numbering-plan metadata. Delete the record when consent ends.

## Verification and rollback

Run python -m pytest tests/test_map_v5_access.py tests/test_feature_preservation.py and the existing MAP tests. Check invalid PIN, logout, direct API access, contact isolation, phone, GPS permission denial and browser back. Verify the Android debug build on a device before release. Back up SQLite before rollout. Reverting code leaves the additive tables intact and removes the new access gate, so restrict access before rollback.
