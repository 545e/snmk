# SNMK MAP Network Intelligence & Forensics UI

This is the preserved Network Intelligence workspace shown in the SNMK MAP review screen.

## Required visible layout

- Header: SNMK MAP — Network Intelligence & Forensics.
- Status badge: ON-DEMAND IDLE, RUNNING, STOPPED, or ERROR based on the actual scanner state.
- Interface and packet-capture driver status.
- Assessment ID and last-updated timestamp.
- Controls: Start Analysis, Stop, Refresh, Back to Dashboard.
- Authorized scope input for network, IP, CIDR, or domain.
- Primary host interface selector.
- Analysis profile selector.
- Explicit authorization checkbox before an assessment starts.
- Clear Results and Generate Report actions.
- KPI cards for:
  - Public IP (WAN)
  - Local IP (LAN)
  - ISP
  - ASN
  - Approximate network location
  - Discovered devices
  - Download and upload throughput
  - Ping/latency
  - Packets and active flows
  - Network health
- Secondary tabs:
  - Network Overview
  - Packet Analyzer
  - Traffic Flows
  - Network Origin
  - Geolocation & Coordinates
  - Device Discovery
  - Network Topology
  - DNS Intelligence
  - Metadata
  - Routing & Path
  - Performance & Speed
  - Wi-Fi Intelligence

## Truthful data rules

- Dash, NOT_CONFIGURED, UNAVAILABLE, or NOT_MEASURED must be shown when a value was not observed.
- Public-IP geolocation is approximate network-origin data, never device GPS.
- Local IP and Wi-Fi information must not be presented as a person's exact location.
- Device counts must come from an authorized local-subnet discovery result; never use demo counts in production.
- Throughput, latency, packet, flow, and health cards must be derived from actual measurements or clearly marked unavailable.
- Network scans and packet capture require an authorized scope and explicit analyst start action.
- Do not capture, retain, or export unrelated third-party traffic.
- Generated reports must include source, collection time, authorization scope, provider status, limitations, and evidence custody.

## Provider and plugin boundaries

- psutil: local interface and host statistics.
- scapy/Npcap: packet capture and active network measurements when installed and explicitly started.
- dnspython: DNS intelligence.
- Configured IP/ASN provider: approximate public network-origin enrichment only.
- MapTiler or another licensed tile provider: map rendering only; tiles do not improve GPS accuracy.
- Optional providers must show truthful READY, NOT_INSTALLED, NOT_CONFIGURED, or ERROR states.
- No provider may silently substitute for browser/device GPS.

## API contract

Use the existing authenticated MAP APIs without replacing routes:

- GET /api/map/config
- GET /api/map/health
- GET /api/map/providers/status
- POST /api/map/ip/inspect
- POST /api/map/assets/summary
- GET /api/map/network/topology
- POST /api/map/observations
- Case evidence and report routes under /api/cases/{case_id}

## Release acceptance

Before PR #62 is approved, capture a real running screenshot showing the complete workspace, actual provider statuses, the authorization control, empty/unavailable states where measurements are absent, and at least one authorized test assessment. Never use fabricated IPs, ISP, device counts, coordinates, packet totals, or health ratings in the screenshot.
