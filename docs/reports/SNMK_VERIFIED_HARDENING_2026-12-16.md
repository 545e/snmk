# SNMK – verified hardening checkpoint (2026-12-16)

This is a **partial engineering checkpoint**, not a certification of the whole platform. Base: `a96f8c45fdb66f4cd45afabbe13c0603bc817eb7`, branch `audit/verified-hardening-20261216`.

## Changes

- Load the optional Scapy PCAP dependency only when a valid capture is submitted. Restricted-host import failures no longer disable unrelated routes. Use private unique temporary files and clean them up; avoid logging exception contents or untrusted filenames.
- In environment diagnostics, completely mask connection URLs/URIs/DSNs and webhook values; malformed AI URLs produce a generic warning rather than leaking a credential or raising a parsing exception.
- Integration health distinguishes installed tools and registered agents from verified execution. Disabled integrations cannot retain stale healthy state; provider details no longer return stored exception text. Preserve `last_success`, add `last_tested`, and only set success timestamp for a connected check.
- Preserve the SQLite liveness response contract and add `integrity_checked` to distinguish real deep checking from a normal liveness query. Health center does not claim an integrity pass from liveness alone.
- In the Copilot UI, unknown and disabled selected agents no longer show a fabricated connected indicator. Escape the displayed masked key as text.

## Verification evidence

- Original tracked files: 1,089; original Python AST parse: 366/366; baseline Node tests: 29/29.
- Initial combined pytest collection failed on 3 modules: importing `scapy.all` initialized restricted host networking and raised `PermissionError`. A smaller baseline executed 74 tests (72 passed, 2 failed because they imported the same app).
- Updated selected Python regression suite: **185 passed**, no failures; 18 test modules from environment loading, integration health, persistence, deployment, local location help, UI contracts, reporting, optional PCAP behavior, authentication, auto-fix, observability, route mapping, refresh controls, exception handling and pipeline verification.
- JavaScript: **32 passed**, including three new selected-agent status tests.
- Actual in-process ASGI startup and shutdown succeeded; `/`, `/health`, `/ready`, `/api/integrations/health-center`, `/static/assessment-review.html` and `/static/map-location-help.html` all returned 200. Deep SQLite integrity check: `ok`. Existing backup and report tests ran.
- Dependency resolution: `pip check` reported no broken requirements. Python 3.12.16; pytest 9.2.0; FastAPI 0.166.0; SQLite development backend.
- Static API map: 614 registered method/route entries; 288 of 288 extracted frontend URL literals matched at least one route template. This is path matching, not verified authorization, HTTP-method correctness or network execution of every route.
- Browser-only checks are **BLOCKED**: the system Chromium launcher was present but its executable was missing; Playwright browser download also failed. Do not treat Node tests as browser E2E.
- Tests ran with isolated temporary SQLite databases and synthetic/local test data. No public security assessment or production operation was initiated. No changes to authentication policies, actual `.env`, production databases, or GitHub `main`.

## Reproduction

Create an isolated virtual environment and test database. In development only, ensure credentials and automated schedulers are not configured for real systems. Example POSIX commands:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-dev.txt -r requirements-enterprise.txt
export SNMK_DB_PATH="$(mktemp -d)/snmk-test.db"
export SWA_DB_BACKEND=sqlite
export SNMK_AUTOMATION_SCHEDULER=0
python -m pytest -q tests/test_env_loader.py tests/test_env_security_and_loader.py tests/test_health_center.py tests/test_persistent_store.py tests/test_deployment_readiness.py tests/test_location_help_api.py tests/test_ui_polish.py tests/test_report_engine.py tests/test_optional_pcap_startup.py tests/test_auth_consistency_and_responsiveness.py tests/test_auth_hardening.py tests/test_cookie_auth.py tests/test_auto_fix_engine.py tests/test_observability.py tests/test_api_dependency_map.py tests/test_refresh_button.py tests/test_exception_info_exposure.py tests/test_pipeline_verification.py
node --test tests/*.test.cjs
python -m pip check
```

## Outstanding gates

- Review the isolated patch before merging. No database migration or credential rotation is included.
- Existing SQLite remains authoritative; the optional existing MySQL mirror/outbox is preserved. New MongoDB/MongoDB Atlas storage requires schema/retention and cross-database write design, explicit authorization for any cloud transmission, and live database integration tests. Redis and PostgreSQL remain optional future work; no claim that either is installed or configured.
- Preserve local-only development mode. Before public deployment, review the existing authentication defaults and configure production credentials securely. Review `.github/workflows/autonomous-audit.yml` scope and approval policy before allowing scheduled security assessments. This checkpoint does not modify those security policies.
- Real SonarQube, ZAP, Nmap, database providers, AI models, external API providers and full browser E2E were not verified. Do not infer operational status from inventory or mocks. Full file-by-file semantic review and full regression/OS matrix remain incomplete.
