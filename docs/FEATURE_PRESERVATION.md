# SNMK Feature Preservation Specification

This document defines the mandatory preservation baseline for SNMK VAPT and MAP V4. Every feature below must remain functional, reachable, and tested across changes.

## 1. Authorized VAPT Dashboard (`web/static/index.html`)

| Feature | Purpose | Frontend Component | Backend API | Status |
|---|---|---|---|---|
| Executive Dashboard | Overall posture, findings, and quick launch | `#navItemDashboard` (`navToView('dashboard')`) | `/api/v1/*`, `/api/health` | Preserved |
| MAP V4 Workspace | Interactive GIS, OSINT, and location forensics | `#navItemMap` (`navToView('map')`) | `/api/map/*`, `/api/cases/*` | Preserved |
| Projects & Scope | Workspace and authorized target management | `#navItemProjects`, `#navItemAssessments` | `/api/v1/*`, `enterprise_router` | Preserved |
| Assets, Findings & Evidence | Inventory, vulnerabilities, and custody | `#navItemAssets`, `#navItemVulnerabilities`, `#navItemEvidence` | `evidence_router`, `risk_router` | Preserved |
| Assessment Comparison | Baseline vs current assessment diffing | `#navItemCompare` | `comparison_router` | Preserved |
| Scanners & Workbenches | Universal scanner, crypto, PCAP, correlation | `#navItemUniversalScanner`, `#navItemCryptoWorkbench`, `#navItemPcapAnalyzer`, `#navItemCorrelation` | `crawler_router`, `network_router` | Preserved |
| Security Domains | Web, headers, network, API, code security | `#navItemWebSecurity`, `#navItemWebSecurityHeaders`, `#navItemNetworkSecurity`, `#navItemApiSecurity`, `#navItemCodeSecurity` | `websec_router`, `api_security_router`, `infrastructure_router` | Preserved |
| AI & Automation | AI agents, kill chain, investigation, approvals | `#navItemAgents`, `#navItemAiAutomation`, `#navItemKillChain`, `#navItemInvestigation`, `#navItemApprovals` | `ai_agent_router`, `kill_chain_router`, `autofix_router` | Preserved |
| Tool Health & Platform | Truthful component/tool health diagnostics | `#navItemTools`, `#navItemAllTools`, `#navItemPlatform` | `/api/map/health`, `/api/map/providers/status`, `/api/email-security/status` | Preserved |

## 2. MAP V4 Investigation Tabs (`web/static/map-v4-panels.js`)

`NS.panelOrder = ["phone", "email", "location", "wifi", "shared", "network", "file", "more"]`

| Tab Key | Purpose | Backend Endpoints | Privacy / Accuracy Rule |
|---|---|---|---|
| `phone` | Mobile number validation, carrier/region lookup, QR handoff | `POST /api/map/phone/validate`, `GET /api/map/phone/location-qr` | Never fabricate GPS from a phone number; distinguish numbering region from device location |
| `email` | Email syntax/typo validation, header/phishing analysis, HIBP breach check | `/api/email-security/*`, `email_compat_router` | Require consent & ownership verification for HIBP lookups; no raw exception exposure |
| `location` | Browser Device Geolocation (`requestDeviceLocation`) | `POST /api/map/locations/resolve` | Explicit browser permission required; never substitute IP geolocation for device GPS |
| `wifi` | Wi-Fi & ISP inspection | `POST /api/map/ip/inspect` | Truthful source attribution and accuracy radius |
| `shared` | Consented mobile/shared location sessions | `/api/map/mobile-geo/*` | Explicit session consent and revocation support |
| `network` | Network geolocation, topology, and asset summary | `GET /api/map/network/topology`, `POST /api/map/assets/summary` | Separate network-origin IP geolocation from EXIF GPS |
| `file` | File & metadata forensics (hashes, signature, EXIF, damaged check) | `forensics_router`, `metadata_router`, `POST /api/map/files` | Preserve original evidence; produce separate sanitized copies |
| `more` | Offline distance/bearing, hash reputation, case evidence & exports | `POST /api/map/reputation/hash`, `/api/cases/{case_id}/*` | Offline-capable utilities; explicit evidence custody |

## 3. MAP V5 — Secure Geographic Investigation & Mobile Intelligence

MAP V5 is an additive workspace mounted at `/api/map/v5/*` alongside MAP V4. It is
protected by a server-side passcode and does not modify or replace MAP V4.

| Feature | Purpose | Frontend Component | Backend API | Status |
|---|---|---|---|---|
| MAP V5 access control | Passcode setup/unlock/lock, sessions, lockout | `web/static/map-v5.js` (lock screen) | `POST /api/map/v5/access/{setup,unlock,lock,change-pin,revoke}`, `GET /api/map/v5/access/status` | Implemented |
| Mobile number intelligence | Local E.164 validation, masked metadata | `web/static/map-v5.js` (#number panel) | `POST /api/map/v5/mobile/analyze` | Implemented |
| Authorized contacts | First-party consented profiles, phones, addresses, consent | `web/static/map-v5.js` (#contacts panel) | `GET/POST/PATCH/DELETE /api/map/v5/contacts/*` | Implemented |
| Device & shared GPS | Consented device location, voluntary shares | `web/static/map-v5.js` (#gps panel) | `POST /api/map/v5/location/share`, `GET/DELETE /api/map/v5/location/shared/*` | Implemented |
| Provider health | Provider registry & status | `web/static/map-v5.js` | `GET /api/map/v5/providers`, `GET /api/map/v5/providers/status`, `POST /api/map/v5/providers/{id}/test` | Implemented |
| Cases / Evidence / Reports | Investigation cases, evidence drafts, redacted reports | `web/static/map-v5.js` | `POST/GET /api/map/v5/cases/*`, `/api/map/v5/evidence/*`, `/api/map/v5/reports/*` | Implemented |

## 3. Dependency & Build Preservation

- **Image & PDF stack:** `pyvips[binary]>=3.2.0`, `piexif==1.1.3`, `typst>=0.15.2,<0.16`, `pypdf>=6.0`, `qrcode>=8.2,<9`.
- **Forbidden legacy packages:** `Pillow` and `ReportLab` must remain absent from `requirements.txt` and installed environments.
- **Snyk policy:** `.snyk` must use a valid 3-part semver (`version: v1.25.0`).

## Secure MAP

Keep number metadata, consented private profiles and voluntary GPS readings separate. Test locked direct requests, passcode rotation, expiry, contact isolation and the HTTPS companion link. See MAP_V5.md for deployment requirements.
