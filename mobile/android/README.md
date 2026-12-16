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
