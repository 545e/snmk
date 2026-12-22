# SNMK Recovery Inventory (first pass)

Generated: 2026-12-21 on branch `recovery/enterprise-hardening-20261221`
Base commit: `65923ee` (main, in sync with origin/main)

Status is based on code evidence: the 1,343-test suite (all passing), 254 registered
API routes, static asset wiring and installed tool detection. It is not a manual
exercise of every screen.

## Evidence summary

| Signal | Result |
|--------|--------|
| Python test suite | 1343 passed, 0 failed (14m34s) |
| Node/CJS test suite | 45 passed, 0 failed |
| Registered API routes | 254, no duplicate path+method |
| `index.html` asset references | 21, all files exist |
| Duplicate element ids in `index.html` | none |
| Python compile (core/web/agents/services/plugins) | clean |
| JavaScript syntax (17 static modules) | clean |
| Database | `swa_data.db` integrity ok, 110 tables; `snmk_evidence.db` present |
| Import cost | `import web.server` = 12.19s (cold-start bottleneck) |

## Feature inventory

### WORKING (wired in the app and covered by passing tests)

| Feature | Evidence |
|---------|----------|
| Dashboard / Workspace | `/api/context`, `/api/findings/metrics`, dashboard tests |
| Projects & scope | project APIs, `/api/scope/check`, scope tests |
| Assessments & review | assessment routers, review tests |
| Asset inventory | `/api/assets`, discovery tests |
| Vulnerability records / findings | `/api/findings`, findings tests |
| Evidence management | evidence router + tests |
| Assessment comparison | comparison router |
| MAP (phone, email, GPS, coordinates, network overview, reports) | MAP tests incl. browser tests |
| Security tool catalogue | `/api/tools` (39 routes), tool registry tests |
| Integration management / API keys | `/api/integrations` (12), settings tests |
| Reports & PDF generation | `/api/reports` (11), report tests |
| Notifications | `/api/notifications`, alert tests |
| Authentication & authorization | `/api/auth`, auth/authorization tests |
| Settings | `/api/settings` |
| Backup & restore | `/api/database`, backup tests |
| Application updates | `update_snmk.py`, updater tests |
| Logging & observability | `/api/observability`, `/api/metrics` |
| Web security analysis (headers, clickjacking, WAF) | websec routers + tests |
| Forensics, SCA, hardening, compliance routers | registered + tests |
| Responsive layout / browser rendering | Playwright browser tests at multiple widths |
| Child-console suppression | `core/console_guard.py` + tests |

### STANDALONE PAGES (re-checked 2026-12-22 - the earlier "orphaned" label was wrong)

| Feature | Module | Entry point (verified) |
|---------|--------|------------------------|
| Manual assessment review UI | `web/static/assessment-review.js` | `web/static/assessment-review.html` (`defer` script) + `assessment-review.webmanifest` (installable PWA, has its own browser test) |
| My Location reference panel | `web/static/map-location.js` | `web/static/map-location.html`; linked from `web/static/map.js` (`/static/map-location.html`) |
| Location diagnostics / constrained AI advisor | `web/static/map-location-help.js` | `web/static/map-location-help.html`; linked from `map-location.html` |

The earlier note said these modules were "never referenced by any tracked file
at HEAD". That is false: each is loaded by its own HTML entry point, and
`map-location.html` is reachable from the MAP workspace. They are standalone
pages, not regressions, so no wiring needs to be restored.

### DEPENDENCY MISSING (external binaries not installed)

| Tool | Required by | Status |
|------|-------------|--------|
| Nikto | web server scanning | missing (`nikto.bat` not in tools/bin) |
| TShark / Wireshark | packet capture analysis | missing |
| ClamAV | antivirus scanning | missing |
| OWASP ZAP | dynamic web probing | missing |
| Wazuh agent | EDR monitoring | missing |

Available: Nuclei, Semgrep, Bandit, Trivy, Gitleaks, SQLmap, Subfinder,
SNMK fast scanner, Nmap (`C:\Program Files (x86)\Nmap`), REA (npm), Defender.
Missing optional tools must degrade gracefully, not break startup.

### CONFIGURATION REQUIRED (integration keys)

Placeholders exist in `.env.example` (values never committed). Groups:
IP intelligence (IP2Location, IPinfo, IPQualityScore), Slack,
Snyk, map providers (Google Maps/Geocoding, Mapbox, Geoapify, OSM/Nominatim),
AI providers (OpenAI, Gemini, Anthropic, Groq, OpenRouter, Ollama),
phone providers (Twilio, NumVerify, Abstract, Vonage, Telnyx, Telesign),
SMTP email and Bettercap.

### UNVERIFIED

| Item | Reason |
|------|--------|
| Android hardware behaviour | only browser viewport sizes were tested; no device |
| Linux/macOS startup & installers | primary environment here is Windows |
| Live third-party integrations | require real credentials (simulated tests only) |
