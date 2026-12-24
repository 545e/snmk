# MAP V4 Architecture (`web/static/map-v4.js` & `web/map_v4_api.py`)

## Frontend Architecture

- **Map Core (`web/static/map-v4.js`)**:
  - Creates a single persistent map instance reused across all tabs.
  - Controls: `#v4ZoomIn`, `#v4ZoomOut`, `#v4Recenter`, `#v4MyLocation`, `#v4Fullscreen`, `#v4CopyCenter`.
  - Contextual inspector: `#v4Tabs`, `#v4InspectorResize`, `#v4PanelArea`, `#v4Panel`.
  - Marker & layer system: `NS.addMarker`, `NS.clearLocation`, `NS.fitMapToAccuracy`, `MARKER_STYLES` mapped to inspector tabs (`location`, `wifi`, `shared`, `network`, `file`).
- **Investigation Panels (`web/static/map-v4-panels.js`)**:
  - Registers `NS.panels` in `NS.panelOrder = ["phone", "email", "location", "wifi", "shared", "network", "file", "more"]`.
  - Each panel exposes `render` and `bind(root)` handlers with explicit loading (`busy(...)`), error (`.v4-error`), and clear/reset states.

## Backend API Architecture (`web/map_v4_api.py`)

- **`map_router` (`/api/map/v4/*`)**:
  - Configuration & Health: `GET /config`, `GET /providers/status`, `GET /capabilities`, `GET /providers`, `GET /health`
  - Markers & Observations: `GET /markers`, `GET /markers/{marker_id}`, `POST /observations`, `DELETE /markers/{marker_id}`
  - Phone & Location: `POST /locations/resolve`, `GET /phone/location-qr`, `POST /phone/validate`
  - Network & Files: `POST /ip/inspect`, `POST /assets/summary`, `POST /files`, `GET /jobs/{job_id}`, `POST /jobs/{job_id}/cancel`, `POST /reputation/hash`, `GET /network/topology`
  - Consented Mobile Geo: `GET/POST /mobile-geo/devices`, `POST /mobile-geo/devices/{device_id}/report|revoke`, `GET/POST /mobile-geo/sessions`, `POST /mobile-geo/sessions/{session_id}/revoke|submit`
- **`case_router` (`/api/cases/*`)**:
  - Evidence & Custody: `GET/POST /{case_id}/evidence`, `GET /{case_id}/custody/{evidence_id}`
  - Verification & Export: `POST /{case_id}/compare`, `POST /{case_id}/verify`, `POST /{case_id}/exports`, `GET /{case_id}/exports/{export_id}`
  - AI Summary: `POST /{case_id}/ai/summary`
