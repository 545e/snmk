# SNMK Android starter

This is a **starter companion**, not a finished Android port. It does not embed a scanning engine or expose privileged Android packet-capture capabilities. Its first screen verifies an HTTPS SNMK backend using `GET /api/health/live`, then opens the existing SNMK dashboard through the system browser/Capacitor Browser plugin.

## Build locally

Requires Node.js, Android SDK / Android Studio, and a compatible JDK.

```bash
cd mobile/android
npm install
npx cap add android
npx cap sync android
cd android
./gradlew assembleDebug
```

On Windows, use `gradlew.bat assembleDebug` rather than `./gradlew`. Debug APK: `mobile/android/android/app/build/outputs/apk/debug/app-debug.apk`.

## GitHub Actions

Run the **SNMK Android debug APK** workflow or open a pull request modifying `mobile/android/**`. The workflow generates the Android native project using Capacitor and uploads a debug APK artifact. This is **not** a signed production release.

## Backend access and security

The default SNMK server may bind only to `127.0.0.1`; a phone cannot reach that address on your laptop. Provide a separately hosted HTTPS URL or securely configured network access. Verify backend CORS includes the Capacitor Android origin `https://localhost` before expecting fetch calls from the app to work. Do not broadly enable wildcard CORS with credentials. Never embed API keys in the app, pass credentials in query strings, or disable TLS verification.

Future phases: authenticated session handling with secure device storage, mobile-friendly read-only dashboard and reports, then authorized scan job submission and progress monitoring. Keep privileged scan execution on the server.

For production, validate plugin behavior and Android requirements against the selected Capacitor major version and test on a physical device.

## Verified status and limits

The debug APK build for commit `acf1e8ae1fbce121ed858c2ce0e110faac5b850e` succeeded in [Actions run 49794765469](https://github.com/545e/snmk/actions/runs/49794765469). This verifies compilation and artifact creation, not operation on a physical phone.

| Capability | Status |
| --- | --- |
| HTTPS connection check and dashboard launcher | Implemented; physical-device verification pending |
| Debug APK build | Passed for the commit linked above |
| Backend account access | Depends on the backend's authentication configuration |
| Local encrypted findings storage / AES-256-GCM vault | Not implemented in this starter |
| Passphrase protection and application locking | Not implemented in this starter |
| Encrypted backup and restore | Not implemented in this starter |
| Automatic desktop synchronization | Not implemented |
| Offline backend access | Unavailable; backend connectivity is required |
| Physical Android testing | Pending |

There is no **Enable storage** control in this starter. Chrome's **Add to Home screen** is not the installation method for this APK. No claim of “16/16 security tests passed” applies to this starter.

## Install and test on a physical phone

1. Open the successful Actions run above and download the `snmk-android-debug-apk` artifact.
2. Extract the ZIP and transfer `app-debug.apk` to a test phone. Install only the artifact from your trusted repository; allow installation from the chosen source if Android requests it, then disable that permission afterward.
3. Launch SNMK and enter the root HTTPS URL of a backend you administer.
4. Tap **Check connection**. Confirm a reachable backend succeeds and an invalid or unreachable address fails clearly.
5. Tap **Open dashboard** and confirm the expected dashboard opens and its account authentication works.
6. Confirm changing the server address disables **Open dashboard** until the new connection is checked.
7. Repeat after closing and reopening the app. Record the phone model, Android version, artifact commit, and pass/fail results before marking the PR ready.

Use only authorized accounts and systems. Do not put passwords, API keys, or tokens in findings or URLs. Keep the PR in draft until device testing is recorded.

## Automated behavior test results — 2026-12-16

Tested `www/app.js` blob `759d69b40bc4a98ed56afd6ec389aded291b5674` using Node.js 24.24.0's test runner and VM, with mocked DOM elements, fetch responses, timers, and browser-launch APIs. **15 passed, 1 failed.** These are JavaScript behavior checks, not Android instrumentation tests or a security certification.

| Checks | Result |
| --- | --- |
| Reject HTTP, embedded credentials, non-root path, query parameters, fragments, and malformed URL (6 cases) | Passed |
| Valid HTTPS health response and CORS/credential options | Passed |
| HTTP error, network error, invalid JSON, and missing status field (4 cases) | Passed |
| Timeout abort leaves dashboard disabled | Passed |
| Editing address after success invalidates connection | Passed |
| Mock Capacitor launcher and browser fallback (2 cases) | Passed |
| Editing address during pending request invalidates old response | **Failed** |

### Known blocker: stale connection response

Reproduction: begin checking server A, change the address to server B before A responds, then let A return a successful health response. The app enables **Open dashboard** and retains A as the destination even though the input displays B. Expected: the old response is ignored and the dashboard stays disabled until B has been checked. A request-generation check or equivalent cancellation/invalidation is needed before this case can pass.

These tests did not contact a real backend or verify TLS, actual CORS enforcement, Android WebView behavior, native plugin integration, installation, device lifecycle, or backend authentication. No Android emulator or connected device was available in the test environment. Physical-device testing and this regression fix remain required before marking the PR ready.
