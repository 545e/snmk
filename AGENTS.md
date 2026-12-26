# SNMK Engineering & Feature Preservation Instructions (`AGENTS.md`)

All coding agents and contributors MUST review this file and the documents below before modifying `snmk`.

## Mandatory Reading Before Editing

1. [docs/FEATURE_PRESERVATION.md](docs/FEATURE_PRESERVATION.md)
2. [config/feature_inventory.json](config/feature_inventory.json)
3. [docs/MAP_V4_ARCHITECTURE.md](docs/MAP_V4_ARCHITECTURE.md)
4. [docs/MAP_V5_ARCHITECTURE.md](docs/MAP_V5_ARCHITECTURE.md)
5. [docs/MAP_ACCESS_CONTROL.md](docs/MAP_ACCESS_CONTROL.md)
6. [docs/UI_FEATURE_INVENTORY.md](docs/UI_FEATURE_INVENTORY.md)
7. [docs/API_COMPATIBILITY.md](docs/API_COMPATIBILITY.md)
8. [docs/REGRESSION_CHECKLIST.md](docs/REGRESSION_CHECKLIST.md)

## Required Agent Workflow

1. Inspect the application and `config/feature_inventory.json` before editing.
2. Review `docs/FEATURE_PRESERVATION.md`.
3. Check the active Git branch and identify uncommitted changes.
4. Review affected features and dependencies.
5. Reproduce the reported issue and identify the confirmed root cause.
6. Implement the smallest reliable correction.
7. Run `python -m pytest tests/test_feature_preservation.py -q` and relevant module tests.
8. Verify actual behavior, update documentation, and report limitations honestly.

## Rollback Procedure

- Never use `git reset --hard`, `git clean -fd`, or `git push --force` on user branches.
- Revert individual commits safely using `git revert <commit_sha>`.

## Non-Negotiable Preservation Rules

1. **Never remove, hide, or downgrade existing working features** during UI redesigns, bug fixes, refactors, or merges.
2. **Preserve the VAPT Dashboard (`web/static/index.html`)**: Keep all core VAPT navigation views (`dashboard`, `map`, `projects`, `assessments`, `assets`, `vulnerabilities`, `evidence`, `compare`, `universal_scanner`, `security_flags`, `crypto_workbench`, `pcap_analyzer`, `correlation`, `all_tools`, `tools`, `security_modules`, `web_security`, `web_security_headers`, `network_security`, `api_security`, `code_security`, `agents`, `mobile_intel`, `compliance`, `platform`, `ai_automation`, `kill_chain`, `investigation`, `remediation`, `drift`, `approvals`, `security_testing`, `api_testing`, `web_testing`, `network_testing`). Never restore the legacy SOC interface.
3. **Preserve MAP V4 (`web/static/map-v4.js`, `web/static/map-v4-panels.js`, `web/map_v4_api.py`)**:
   - Keep Mobile Number first and preserve the V4 panel order: `NS.panelOrder = ["phone", "email", "location", "wifi", "shared", "network", "flows", "file", "more"]`.
   - Keep the interactive map as the primary visual element, with zoom, fullscreen, recenter, coordinate copy, offline fallback, and evidence draft controls.
   - Never fabricate precise GPS coordinates from a phone number; actual device location sharing requires explicit user consent.
4. **Preserve MAP V5 (`web/map_v5_api.py`, `web/static/map-v5.js`, `web/static/map-v5.css`)**:
   - MAP V5 is an additive, secure workspace mounted alongside V4 at `/api/map/v5/*`; it does not replace V4.
   - Never hardcode or commit the MAP passcode; it is salted-hashed server-side only.
   - Never weaken the MAP unlock session, lockout, or rate-limit controls.
   - Keep personal records permission-controlled; require consent for GPS.
5. **Preserve Email Security (`core/email_security/service.py`, `web/email_security_api.py`)**:
   - Maintain `/api/email-security/*` routes and `/api/v1/email/*` compatibility.
   - Never expose raw exception tracebacks (`str(exc)`) or sensitive credentials in API responses.
   - Never run live external breach lookups in automated unit tests; use mocked `httpx` clients.
5. **Preserve Dependency & Security Policy (`requirements.txt`, `.snyk`)**:
   - Keep Pillow and ReportLab removed; use `pyvips[binary]`, `typst`, `pypdf`, `piexif`, and `qrcode`.
   - Keep `.snyk` `version` as a valid 3-part semver (e.g., `v1.25.0`) so Snyk CLI and SCM checks parse without error.
   - Never suppress advisories, skip failing tests, or add `continue-on-error` to hide CI failures.
6. **Verify Before Claiming Completion**:
   - Run `python -m pytest tests/test_feature_preservation.py -q` and relevant module tests before committing.
   - Never commit `.env` files, private databases, secrets, or unrequested screenshots.

## Secure MAP

Preserve server-side MAP authorization and the Android secure MAP entry. Follow docs/MAP_V5.md and run tests/test_map_v5_access.py alongside feature preservation tests. Never commit credentials or contact data.
