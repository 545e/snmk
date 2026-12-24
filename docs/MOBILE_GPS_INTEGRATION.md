# SNMK Mobile GPS Integration

## Safe capability boundary

SNMK supports explicit, user-initiated device geolocation and voluntary, expiring location sharing. It does not silently track a phone, infer GPS from a phone number, use IP/Wi-Fi as a GPS substitute, or run background tracking.

Steghide/steganography is intentionally not used as a tracking mechanism. A hidden GPS payload or hidden link would conceal a location request from the device owner and cannot provide a legitimate live tracking channel. If an analyst needs an evidence package, SNMK preserves the original file, records a custody event, and keeps source/consent/accuracy fields visible.

## Existing mobile APIs

| Endpoint | Purpose | Consent / safety |
|---|---|---|
| GET /api/map/mobile-geo/status | Sharing policy and active counts | Truthful enabled/disabled state |
| GET /api/map/mobile-geo/devices | List enrolled mobile devices | Authenticated operator |
| POST /api/map/mobile-geo/devices | Enroll Android/iOS/tablet device | Explicit owner consent required |
| POST /api/map/mobile-geo/devices/{device_id}/report | Submit one device GPS reading | Device must be enrolled, active, and consented |
| POST /api/map/mobile-geo/devices/{device_id}/revoke | Revoke device permission | Immediate revocation |
| GET /api/map/mobile-geo/sessions | List temporary sharing sessions | Expiry and revocation shown |
| POST /api/map/mobile-geo/sessions | Create an expiring consent session | Explicit approval required; maximum TTL bounded |
| POST /api/map/mobile-geo/sessions/{session_id}/revoke | Revoke a session | Immediate stop |
| GET /api/map/phone/location-qr | Generate the static mobile-location helper QR | Does not encode coordinates, destination, or hidden payload |

The mobile page uses the browser Geolocation API with high accuracy, fresh readings, visible permission prompts, a bounded foreground watch, and a visible Stop/Clear action. It reports latitude, longitude, accuracy radius, timestamp, source, and permission state. The map fits the reported accuracy circle and does not claim a street-level exact position when accuracy is broad.

## Safe mobile link behavior

1. Open the visible mobile-location.html page over trusted HTTPS.
2. The phone owner presses Get location or Start live view.
3. The browser asks for device permission.
4. The owner sees the reading, radius, timestamp, and source.
5. The owner chooses Share once or copies the reading.
6. The recipient imports the visible snapshot; it is labelled unverified until independently confirmed.
7. The owner can stop, clear, or revoke sharing.

No page silently starts tracking, requests a hidden location permission, or sends a reading without the owner action.

## Provider/API configuration

- Browser GPS: built-in browser API; no provider key.
- Map tiles: configured MapTiler key remains server-side and is used only for licensed map layers.
- HIBP: separate server-side HIBP_API_KEY; never mixed with GPS or file-forensics credentials.
- File forensics: local ExifTool/metadata engine; embedded EXIF GPS is labelled as historical embedded evidence.
- QR: local qrcode package; QR contains only the visible helper URL.
- No STEGHIDE_TRACKING_KEY, hidden beacon, covert pixel, or secret GPS payload is supported.

## Test and release gates

Test permission denial, HTTPS requirement, stale readings, timeout, cancellation, broad accuracy, device revocation, session expiry, QR origin validation, no-coordinate QR payloads, and no-background-tracking behavior. Capture a running UI screenshot showing the Mobile Number Intelligence header, My Device GPS controls, Shared Mobile GPS consent controls, source, accuracy, timestamp, and revoke/stop actions before approving PR #62.
