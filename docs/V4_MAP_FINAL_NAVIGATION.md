# SNMK V4 MAP - final primary navigation

Last updated: 2026-12-23
Owner: local OpenCode implementation session (`ses_d5c3b8afaffehJlRvoT6urmyqZ`)

## Primary navigation

The MAP sidebar item opens the V4 workspace (`#/map` and the compatible
`#/map_v4`). The nine primary options are rendered in this order:

Traffic Flows is backed by the authenticated `/api/network/flows` capture endpoint and is empty until an authorized capture or PCAP provides conversations.

| # | Option | Panel key | What it does |
|---|---|---|---|
| 01 | Mobile Number | `phone` | Numbering-plan validation (country, type, carrier, area, possible time zones). Default selection. |
| 02 | Email | `email` | Syntax, IDN normalization and domain routing status. No mailbox checks. |
| 03 | My Location | `location` | One-shot browser location (only after a click), shared coordinates or an authorized address. |
| 04 | Wi-Fi & ISP | `wifi` | Local posture, Wi-Fi link, public address and approximate ISP/ASN region, each labelled by source. |
| 05 | Shared Location | `shared` | User-supplied coordinate parsing, plotting, measurement and session case notes. |
| 06 | Network Geolocation | `network` | Authorized asset record plus local IPv4/IPv6 classification. No URL is fetched. |
| 07 | File Forensics | `file` | Bounded intake, hashes, metadata, privacy findings and evidence preservation. |
| 08 | More Tools | `more` | Threat Intelligence, Digital Evidence and launchers for the rest of the platform. |

Telegram is not present in the MAP interface.

## Routing and deep links

- `#/map` and `#/map_v4` both open the V4 MAP.
- `#/map_legacy` keeps the original network workspace reachable.
- `?mapTab=<key>` selects a panel. Old keys are mapped: `website`/`ip` ->
  `network`, `threat_intel`/`evidence` -> `more` (the tool is opened).
- `Alt+1` ... `Alt+8` select the eight primary panels; `\` toggles the inspector.

## Map imagery and honest states

- No miniature world outline is drawn on the large map panel.
- With no tile consent, the map shows an explicit empty state with
  "Load street imagery" and "Provider settings" actions.
- Street tiles are only marked rendered after Leaflet reports a successful
  tile load. Tile failures show "Map imagery unavailable" with a retry action.
- Satellite, terrain, GeoIP, VirusTotal and AI remain disabled until a provider
  is configured; the UI says so instead of showing a fabricated success.

## Related code

- `web/static/map-v4.js` - shell, map lifecycle, layers, markers, status bar.
- `web/static/map-v4-panels.js` - the twelve panel implementations.
- `web/static/map-v4.css`, `web/static/snmk-v4.css` - V4 design tokens and layout.
- `web/map_v4_api.py` - `/api/map/*` and `/api/cases/*` services.
- `web/static/map-workspace.js` - legacy MAP (now `#/map_legacy`).

## Verification

See `reports/v4-full-suite-final2.txt`, `reports/pip-audit-final.txt` and the
browser screenshots captured under `reports/screenshots/`. Status labels used in
the final report are PASS, FAIL, BLOCKED, NOT TESTED, NOT CONFIGURED and
NOT APPLICABLE; a blocked check is never reported as passed.
