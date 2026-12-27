# SNMK MAP Privacy

MAP V5 is designed around consent, data minimization, and three independent
information sources. Personal data is never inferred across sources.

## Three independent sources

1. **SOURCE A — Number intelligence**: local numbering metadata only. Never
   treated as live location, ownership, or activity proof.
2. **SOURCE B — Authorized personal records**: first-party, explicitly
   consented records only. No data from unauthorized reverse-phone databases
   or leaked datasets. Family information is optional and restricted.
3. **SOURCE C — Location information**: device GPS, voluntary shared GPS,
   user-entered coordinates, authorized saved address. GPS is never collected
   automatically; explicit permission is required.

## Consent

- Location sharing requires explicit approval, a purpose, a requesting
  organization, and an expiration; the user can stop sharing or revoke at any
  time. Opening a share link does not automatically collect location.
- Contact consent is purpose-specific and revocable.
- Device GPS requires browser/OS permission and is kept local unless the user
  chooses to save or share it.

## Data minimization

- Telephone numbers are masked by default; raw E.164 is never returned via the
  API and never appears in URLs or logs.
- Authorized contact phone numbers are stored masked (only trailing digits
  visible); the raw E.164 is never returned.
- Complete contact profiles are never sent to external geocoding providers.
- Audit events are privacy-safe and never contain raw personal data.

## Reporting

- Reports are redacted by default (masked numbers, no raw passcodes/OTP/tokens).
- Explicit permission is required for sensitive exports.
- Unsafe HTML rendering and spreadsheet formula injection are prevented.

## AI

- Optional AI assistance is gated behind explicit approval.
- Raw telephone numbers, private addresses, passcodes, and exact personal GPS
  coordinates are never included in ordinary AI requests.
- AI never invents identities, guesses relationships, or predicts addresses.

## Data retention & deletion

- Records support deletion/revocation. Revoked information is no longer
  accessible. Soft deletes preserve audit integrity.
