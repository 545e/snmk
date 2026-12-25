# UI Feature Inventory (`web/static/index.html`)

## Primary VAPT Sidebar Navigation (`id` / `navToView(...)`)

1. `navItemDashboard` → `dashboard` (Executive Dashboard)
2. `navItemMap` → `map` (MAP V4 Workspace)
3. `navItemProjects` → `projects` (Workspace & Project Management)
4. `navItemAssessments` → `assessments` (Assessment Lifecycle)
5. `navItemAssets` → `assets` (Asset Inventory)
6. `navItemVulnerabilities` → `vulnerabilities` (Vulnerability Management)
7. `navItemEvidence` → `evidence` (Evidence Management)
8. `navItemCompare` → `compare` (Assessment Comparison)
9. `navItemUniversalScanner` → `universal_scanner` (Universal Scanner)
10. `navItemSecurityFlags` → `security_flags` (Security Flags)
11. `navItemCryptoWorkbench` → `crypto_workbench` (Crypto Workbench)
12. `navItemPcapAnalyzer` → `pcap_analyzer` (Packet Analyzer)
13. `navItemCorrelation` → `correlation` (Correlation)
14. `navItemAllTools` / `navItemTools` / `navItemSecurityModules` → Tool & Module Centers
15. `navItemWebSecurity` / `navItemWebSecurityHeaders` / `navItemNetworkSecurity` / `navItemApiSecurity` / `navItemCodeSecurity` → Security Workspaces
16. `navItemAgents` / `navItemMobileIntel` / `navItemCompliance` / `navItemPlatform` / `navItemAiAutomation` / `navItemKillChain` / `navItemInvestigation` / `navItemRemediation` / `navItemDrift` / `navItemApprovals` → Intelligence, Governance & Operations
17. `navItemSecurityTesting` / `navItemApiTesting` / `navItemWebTesting` / `navItemNetworkTesting` → Active Testing Modules

## MAP V4 Tab & Control Inventory

- **Tabs (`#v4Tabs`)**: `v4Tab-phone`, `v4Tab-email`, `v4Tab-location`, `v4Tab-wifi`, `v4Tab-shared`, `v4Tab-network`, `v4Tab-file`, `v4Tab-more`
- **Map Toolbar Controls**: `v4ZoomIn`, `v4ZoomOut`, `v4Recenter`, `v4MyLocation`, `v4Fullscreen`, `v4CopyCenter`
- **Deep Forensics Button (`#v45ForenDeepBtn`)**: Triggers `/api/forensics/analyze/upload` for read-only hash, signature, entropy, and integrity checks.

## Network Intelligence & Forensics Workspace

- **Workspace contract:** [docs/NETWORK_INTELLIGENCE_UI.md](NETWORK_INTELLIGENCE_UI.md)
- **Visible cards:** WAN/LAN IP, ISP, ASN, approximate network origin, authorized device inventory, throughput, latency, packet/flow counts, and network health.
- **Visible tabs:** Network Overview, Packet Analyzer, Traffic Flows, Network Origin, Geolocation & Coordinates, Device Discovery, Network Topology, DNS Intelligence, Metadata, Routing & Path, Performance & Speed, and Wi-Fi Intelligence.
- **Safety:** Network-origin location is approximate and separate from device GPS. Active discovery and packet capture require explicit authorization and analyst start action.

## Mobile GPS Tracker Tool

- **Contract:** [docs/MOBILE_GPS_TRACKER_TOOL.md](MOBILE_GPS_TRACKER_TOOL.md)
- **Modes:** My Device GPS and Shared Mobile GPS.
- **Controls:** Get Current GPS, Improve Accuracy, Stop, Clear, Recenter, Copy, Save to Case, expiry, and Revoke.
- **Safety:** Foreground-only, explicit consent, visible HTTPS link/QR, truthful accuracy/source/timestamp, and no hidden steghide tracking payload.
