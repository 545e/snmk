# SNMK Mobile GPS Tracker Tool

## What is implemented

The SNMK MAP phone workspace provides a visible Mobile GPS Tracker Tool with:

- My Device GPS
- Shared Mobile GPS
- Get Current GPS
- Improve Accuracy / foreground watch
- Visible accuracy radius, timestamp, source, and permission state
- Stop and Clear controls
- Recenter, Copy, and Save to Case
- Expiring consent sessions
- Device enrollment and immediate revoke
- Visible mobile helper link and QR
- Foreground-only operation with automatic stop on timeout, page hide, or navigation

The tool never derives a device position from a phone number, IP address, Wi-Fi name, or carrier metadata.

## Safe tracking-link behavior

The link opens the visible mobile-location page over trusted HTTPS. The device owner must:

1. Open the link.
2. Press Get location or Start live view.
3. Approve the browser permission prompt.
4. Review the location, accuracy radius, timestamp, and source.
5. Choose Share once or stop the watch.

No location is transmitted merely because a link was opened.

## Steghide boundary

SNMK does not hide tracking links, GPS payloads, pixels, scripts, or beacons inside images using steghide or any other steganography tool. A hidden tracking payload would conceal collection from the device owner and is not an acceptable VAPT-platform behavior.

For authorized evidence packaging, SNMK may preserve an original file, calculate hashes, record custody, and attach a visible consent/source/accuracy record. Any QR or link must remain visible and user-approved.

## API and provider inventory

Core API routes:

- GET /api/map/mobile-geo/status
- GET /api/map/mobile-geo/devices
- POST /api/map/mobile-geo/devices
- POST /api/map/mobile-geo/devices/{device_id}/report
- POST /api/map/mobile-geo/devices/{device_id}/revoke
- GET /api/map/mobile-geo/sessions
- POST /api/map/mobile-geo/sessions
- POST /api/map/mobile-geo/sessions/{session_id}/revoke
- GET /api/map/phone/location-qr
- POST /api/map/observations

Provider/plugin boundaries:

- Browser Geolocation API: actual device reading; HTTPS/localhost and user permission required.
- Leaflet: map display and accuracy-circle viewport.
- MapTiler: optional licensed street, satellite, and hybrid tiles; key stays server-side.
- qrcode: local QR matrix generation for the visible helper URL.
- psutil: local interface and host measurements only.
- scapy/Npcap: optional authorized packet capture only after explicit analyst start.
- dnspython: DNS intelligence.
- ExifTool/pyvips/piexif: local file metadata and embedded-GPS evidence; never live device tracking.
- HIBP: separate email-breach provider; never used for GPS.

## Security and privacy gates

- Explicit consent is mandatory for shared location.
- Sessions are short-lived and revocable.
- Background tracking is disabled.
- The server stores only the latest permitted reading for a device/session.
- Accuracy is never rewritten or improved cosmetically.
- Readings wider than the configured threshold remain marked low accuracy.
- GPS, network-origin, Wi-Fi, phone-number metadata, and EXIF GPS remain separate observation sources.
- API keys belong only in server-side secrets; never in browser code, Git, logs, screenshots, or evidence.

## Release checks

Before PR #62 is approved, test:

- permission granted and denied
- HTTPS failure
- timeout and cancellation
- stale readings
- Improve Accuracy watch stop
- accuracy-circle fitting
- session expiry and revoke
- device revoke
- QR origin validation and no-coordinate payload
- no background tracking
- provider unavailable states
- actual UI screenshot with Mobile Number, My Device GPS, Shared Mobile GPS, source, accuracy, timestamp, and revoke/stop controls
