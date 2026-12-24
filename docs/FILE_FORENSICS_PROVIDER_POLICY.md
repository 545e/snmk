# SNMK File Forensics Provider Policy

## Jimpl integration status

Jimpl (https://jimpl.com) is an external/manual EXIF viewer. SNMK does **not** configure a `JIMPL_API_KEY` because Jimpl does not publish a supported public API-key integration.

The SNMK File Forensics panel must therefore:

- Keep the local `exiftool` engine as the primary metadata provider.
- Extract hashes, file signatures, EXIF fields, timestamps, camera data, and embedded GPS locally.
- Label embedded GPS as `EXIF / embedded metadata`; it is not verified device GPS and may be edited.
- Preserve the original evidence file and create separate sanitized copies for metadata removal.
- Provide an optional `Open in Jimpl` link only after explicit user confirmation.
- Never upload evidence to Jimpl automatically.
- Display a third-party upload/privacy warning before opening Jimpl.
- Never put a Jimpl credential in browser JavaScript, source code, logs, screenshots, findings, or Git history.
- Show provider health as `Jimpl: external/manual only — no API configured`.

## Provider configuration

No Jimpl secret is required:

```env
# Do not add JIMPL_API_KEY: Jimpl has no supported public API-key integration.
```

If a future official Jimpl API is published, integrate it only after verifying the vendor documentation, authentication method, retention policy, rate limits, and legal/privacy requirements. Until then, SNMK must not scrape or reverse-engineer Jimpl endpoints.

## UI acceptance criteria

The File Forensics panel must show:

1. Local metadata engine status (for example, `exiftool — HEALTHY`).
2. A clearly separated `External review` section.
3. `Open in Jimpl` as a manual action, disabled until a file is selected and the user confirms the warning.
4. A source label on every result: `local metadata`, `embedded EXIF`, or `external/manual Jimpl review`.
5. A truthful empty/unconfigured state; never a fabricated Jimpl API status.

## Security and test requirements

- Test local upload, URL input validation, file-size limits, MIME/signature checks, hashing, EXIF extraction, GPS labeling, and metadata sanitization.
- Test that no Jimpl request is made automatically.
- Test that the external-review warning is shown and cancellation prevents navigation.
- Test that `JIMPL_API_KEY` is rejected/ignored rather than logged or exposed.
- Keep all existing forensic routes, evidence custody controls, and security middleware unchanged.
