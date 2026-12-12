# SNMK Extended Security Modules

This document describes the tool integrations added to SNMK and how to
configure and verify them. Every integration reports real state: a tool is
never shown as connected, installed or healthy unless the backend verified it.

## API surface

| Module | Endpoints | Notes |
|---|---|---|
| Snort IDS | `GET /api/snort/status`, `POST /api/snort/analyze`, `GET /api/snort/alerts/latest` | Detection mode only; bounded PCAP analysis, JSON alert parsing, optional persistence as findings |
| Password audit (Hashcat) | `GET /api/hashcat/status`, `POST /api/hashcat/identify`, `POST /api/hashcat/audit`, `GET /api/hashcat/jobs`, `POST /api/hashcat/jobs/{id}/cancel` | Offline only; explicit authorization; masked output; potfile stays in the protected work dir |
| Authentication audit (Hydra) | `GET /api/hydra/status`, `POST /api/hydra/plan`, `POST /api/hydra/audit`, `GET /api/hydra/jobs`, `POST /api/hydra/jobs/{id}/cancel` | Lab-only execution; requires authorization, lab target, attempt budget, delay and optional time window |
| SCA / SBOM | `GET /api/sca/tools`, `POST /api/sca/inventory`, `POST /api/sca/sbom`, `POST /api/sca/scan`, `GET /api/sca/snyk/status`, `POST /api/sca/snyk/test` | Real manifest/lockfile parsing, CycloneDX 1.5, OSV/Trivy/Dependency-Check/Snyk normalization |
| OSINT dorking | `GET /api/osint/dork/templates`, `POST /api/osint/dork/build`, `GET /api/osint/dork/history` | Builds reviewable queries for an authorized domain; never scrapes Google |
| Clickjacking | `POST /api/hardening/clickjacking`, `POST /api/hardening/security-headers/native` | Passive header assessment; cookie values are never returned |
| IP intelligence | `GET /api/ip-intelligence/providers`, `POST /api/ip-intelligence/lookup` | IP2Location when configured, otherwise the native geo engine; always labelled approximate |
| Slack | `GET /api/notifications/status`, `GET/POST/PATCH/DELETE /api/notifications/rules`, `POST /api/notifications/dispatch-test`, `GET /api/notifications/log` | Rules are redacted before dispatch; unconfigured Slack is reported, not faked |
| Bettercap | `GET /api/bettercap/status`, `POST /api/bettercap/session`, `GET /api/bettercap/events`, `GET /api/bettercap/events/history` | Passive only; events are redacted and persisted |
| Edge agents | `GET /api/edge/status`, `POST /api/edge/enroll`, `POST /api/edge/heartbeat`, `GET /api/edge/jobs/next`, `POST /api/edge/jobs/{id}/result`, admin worker/job endpoints | Enrolment-token gated; encrypted worker secrets; signed jobs and results; revocation |
| OWASP ZAP | `GET /api/zap/status`, `GET /api/zap/alerts`, `POST /api/zap/spider`, `GET /api/zap/spider/{id}`, `POST /api/zap/active-scan` | Real ZAP JSON API; active scan needs authorization and a lab target |
| Pipeline verification | `GET /api/verification/pipeline`, `GET /api/verification/database` | Checks registry -> handler -> executable -> API route -> persistence |

## Configuration (`.env`)

```
METADATA_URL_ALLOWED_HOSTS=        # required for metadata URL import
IP2LOCATION_API_KEY=
IPINFO_API_KEY=
SLACK_WEBHOOK_URL=
SLACK_BOT_TOKEN=
SECURITY_HEADERS_API_KEY=
SNYK_TOKEN=
SNORT_CONFIG=
SNORT_SENSOR_ID=local
HASHCAT_WORK_ROOT=
SCA_ALLOWED_ROOTS=
BETTERCAP_ENDPOINT=http://127.0.0.1:8081
BETTERCAP_USERNAME=
BETTERCAP_PASSWORD=
SNMK_EDGE_ENROLLMENT_TOKEN=
ZAP_API_URL=
ZAP_API_KEY=
```

Credentials are stored on the backend (encrypted in the integration vault when
configured through the Integrations page) and are never returned by the API.

## UI

The sidebar entry **Extended Modules** (`navToView('security_modules')`) shows
live status cards for Snort, Hashcat, Hydra, SCA scanners, Edge workers, Slack
and Bettercap, plus interactive panels for the OSINT builder, clickjacking
assessment, Snort PCAP analysis, hash identification, SCA inventory,
pipeline verification, edge-worker listing/revocation and Slack rule
management (create / enable / disable / delete).

## Deployment and CI

- `migrations/versions/0002_extended_security_modules_schema.py` mirrors the
  extended-module tables into the MySQL persistence backend.
- `.github/workflows/ci.yml` has a `supply-chain` job that runs the extended
  module tests, generates a CycloneDX SBOM artifact with the native SCA engine
  and runs Gitleaks (pinned `go install`, using `.gitleaks.toml`).
- The OWASP ZAP adapter is registered in the unified Integrations registry
  (`owasp_zap`), alongside IP2Location, IPInfoDB, Slack, Bettercap, Security
  Headers and Snyk.

## Safety rules enforced in code

- No shell execution: every external process is started with an argument list.
- Plain-HTTP requests are redirected to HTTPS by the application itself
  (301 for GET/HEAD, 308 otherwise) when the client really used HTTP or a
  trusted proxy reports `X-Forwarded-Proto: http`; loopback proxies and local
  development are never redirected into a loop. The redirect response carries
  the same hardening headers as normal responses.
- Snort runs in detection mode only.
- Hydra execution requires an authorized lab target, an owner-approved test
  account, a bounded attempt budget and a minimum delay; credentials are
  masked.
- Hashcat audits are offline, require explicit authorization, and never return
  plaintext.
- Bettercap active modules are not exposed; captured credentials are redacted.
- ZAP active scanning requires explicit authorization and a lab-authorized
  target.
- Edge workers authenticate with encrypted-at-rest secrets; jobs are
  structured JSON, never shell commands.

## Testing

The integration tests live in `tests/`:

```
python -m pytest tests/test_snort_engine.py tests/test_hashcat_engine.py \
  tests/test_hydra_engine.py tests/test_sca_engine.py \
  tests/test_osint_dork_builder.py tests/test_clickjacking_assessor.py \
  tests/test_edge_agents.py tests/test_notification_rules.py \
  tests/test_bettercap_api.py tests/test_pipeline_verification.py \
  tests/test_zap_client.py tests/test_security_modules_ui.py -q
```

Tests that need an external binary either mock the process boundary or assert
the honest `NOT_INSTALLED` state; no test produces fake scanner output.

## Known limitations

- External tools must be installed on the host (or an edge worker) to execute.
  On a host without them the adapters return `NOT_INSTALLED`.
- Autopsy is a desktop GUI: SNMK imports its exports instead of embedding it.
- Dumpster has no documented public API: files exported from the app are
  imported manually with provenance `dumpster`.
- IP geolocation is approximate and is kept separate from image EXIF GPS.
- The edge-agent control plane is implemented; the agent daemon that runs on
  the worker is not part of this repository.
