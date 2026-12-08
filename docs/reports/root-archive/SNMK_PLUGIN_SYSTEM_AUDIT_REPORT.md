# SNMK Plugin System Audit Report

**Date:** 2026-11-29  
**Repository:** `C:\Users\krish\snmk` (`https://github.com/545e/snmk.git`, branch `main`)  
**Verification Status:** VERIFIED (`bandit rc=0`, `flake8 rc=0`, `node --check rc=0`, `pytest` 18 passed including Chromium UI & subprocess isolation)

---

## 1. Existing Plugin Architecture Discovered

- Prior state in `plugins/` consisted strictly of `BaseSecurityPlugin` (`plugins/base_plugin.py`), `SecurityPluginManager` (`plugins/plugin_manager.py`), and 10 hardcoded OWASP Top 10 classes (`plugins/owasp_plugins.py`), with 5 OWASP FastAPI routes in `web/server.py` and `#pluginsModal` in `web/static/index.html` + `app.js`.
- All existing OWASP Top 10 security plugins worked in-memory and integrated cleanly with `agent_registry.py` (`tier="owasp_plugins"`) and `POST /api/scans`.

## 2. Missing Functionality Identified

- No manifest specification (`plugin.json` / `plugin.yaml`), package discovery, integrity checksum checks, or version compatibility validation.
- No SQLite database persistence (`plugins`, versions, encrypted configs, dependencies, permissions, execution logs, or install history).
- No subprocess sandbox isolation or explicit approval gating for third-party / untrusted plugins.
- No plugin event system, dependency/cycle resolver, update/uninstall lifecycle, or multi-category integration across Network/Security Tools, AI/LLM, Database, Reporting, External APIs, Automation, and Notifications.
- No dedicated Plugin Management dashboard view (`#viewPlugins`).

## 3. Implemented Plugin Manager & SDK

- **Unified SDK (`plugins/sdk.py`):** Added `BasePlugin` (`initialize`, `validate_config`, `health_check`, `execute`, `shutdown`), `PluginManifest`, `PluginContext`, `PluginExecutionResult`, `PluginHealthStatus`, `PluginState`, `PluginCategory`, and `_LegacyOwaspPluginBridge` so all 10 existing OWASP classes remain 100% compatible.
- **Manager (`plugins/plugin_manager.py`):** Expanded `SecurityPluginManager` (`plugin_manager` singleton) with `discover_plugins`, `validate_package`, `register_package`, `install_plugin`, `enable_plugin`, `disable_plugin`, `configure_plugin`, `check_health`, `execute_plugin`, `update_plugin`, `uninstall_plugin`, and `get_overview` while preserving `list_plugins()`, `toggle_plugin()`, `run_single_plugin()`, and `run_all_enabled_plugins()`.

## 4. Supported Plugin Categories (37 Active Registered Plugins)

| Category | Count | Real Adapter Implementations |
|---|---|---|
| `owasp` | 10 | `owasp_a01_access_control` .. `owasp_a10_ssrf` (`plugins/owasp_plugins.py`) |
| `security` & `network` | 9 | `security_nmap`, `security_zap`, `security_nuclei`, `security_nikto`, `security_subfinder`, `security_httpx`, `security_testssl`, `security_theharvester`, `security_burp` (`plugins/adapters/security_tools.py`) |
| `ai` | 7 | `ai_openai`, `ai_gemini`, `ai_anthropic`, `ai_openrouter`, `ai_ollama`, `ai_langchain`, `ai_crewai` (`plugins/adapters/ai_llm.py`) |
| `database` | 4 | `db_sqlite`, `db_backup_restore`, `db_postgresql`, `db_migrations` (`plugins/adapters/database_ops.py`) |
| `reporting` | 1 | `report_exporter` across JSON, CSV, XML, HTML, PDF, Markdown, SARIF 2.1.0 with real content verification (`plugins/adapters/reporting_export.py`) |
| `api` | 2 | `external_threat_intel`, `external_rest_monitor` (`plugins/adapters/external_services.py`) |
| `automation` | 1 | `automation_workflows` (`plugins/adapters/automation_ops.py`) |
| `auth` & `notification` | 3 | `notify_webhook`, `notify_email`, `auth_rbac_audit` (`plugins/adapters/auth_notify.py`) |

## 5. Plugin Manifest Specification

- Validated `plugin.json` / `plugin.yaml` packages under `plugins/packages/<plugin_id>/plugin.json` (`27` manifests on disk + `10` OWASP builtin manifests).
- Enforces strict slug matching (`^[a-z][a-z0-9_.-]{1,63}$`), semantic versioning (`MAJOR.MINOR.PATCH`), `minimum_snmk_version <= core.version.__version__`, permission allowlist, entry point path containment (`Path.resolve().is_relative_to(...)`), SHA-256 checksum validation when supplied, and duplicate registration rejection (`HTTP 409`).

## 6. Lifecycle & Event System Implementation

- **States Supported:** `discovered`, `validating`, `installed`, `registered`, `disabled`, `enabled`, `running`, `failed`, `updating`, `uninstalled`.
- **Event Bus (`plugins/events.py`):** Dispatches `plugin.discovered`, `plugin.validated`, `plugin.installed`, `plugin.enabled`, `plugin.disabled`, `plugin.configured`, `plugin.started`, `plugin.completed`, `plugin.failed`, `plugin.updated`, `plugin.uninstalled`, and `vulnerability.detected` with depth/cycle prevention and bounded `idempotency_key` deduplication.

## 7. Security Controls & Isolation

- **Least-Privilege Permissions (`plugins/security.py`):** Explicit permission allowlist (`ALLOWED_PERMISSIONS`), hard block on `FORBIDDEN_PERMISSIONS` (`*`, `env.read`, `secrets.raw`, `shell.unrestricted`), and DB-persisted permission grants enforced via `PluginPermissionManager.assert_permissions`.
- **Subprocess Sandbox (`plugins/sandbox_runner.py`):** Third-party / untrusted plugins require explicit `approved=true`, are forced into `isolation_mode="subprocess"`, and run under isolated `python -I` with stripped environment variables (no `.env`, `SWA_API_KEY`, or encryption keys leaked), isolated `TemporaryDirectory` cwd, POSIX resource caps when available, and strict asyncio timeouts (`proc.kill()` on timeout).
- **Encrypted Configuration Vault:** Secret configuration fields are encrypted at rest via `core.credentials.encrypt_secret_value` (`PBKDF2HMAC` + `Fernet`) and strictly masked (`CONFIGURED (***masked***)`) in API responses, logs (`redact_plugin_log`), and UI.
- **RBAC & Scope Protection:** Mutation/execution endpoints enforce `Depends(require_role(...))` via `core/app_security.py`, and network/tool adapters validate targets through `core/scope_policy.py` and `core/notifier.py`.

## 8. Database Integration (`core/plugin_schema.py`, `core/database.py`, `plugins/store.py`)

- Added schema migration `v2` (`snmk_plugin_architecture_schema_v2_5`) defining 8 persistent SQLite tables: `plugins`, `plugin_versions`, `plugin_configurations`, `plugin_dependencies`, `plugin_permissions`, `plugin_executions`, `plugin_execution_logs`, and `plugin_installation_history`.

## 9. API Integration (`web/api/plugins.py`, `web/api/__init__.py`, `web/server.py`)

- Consolidated all plugin routes into modular `web/api/plugins.py` (removing inline shadows from `web/server.py` and fixing route dependency forwarding) with **0 OpenAPI Duplicate Operation ID warnings** (`446` paths):
  - `GET /api/plugins` (`?include_all=true`, `?category=...`, `?state=...`, `?search=...`; default preserves 10-item OWASP list compatibility)
  - `GET /api/plugins/overview`, `GET /api/plugins/owasp-matrix`, `POST /api/plugins/discover`, `POST /api/plugins/validate`, `POST /api/plugins/packages`
  - `GET /api/plugins/{plugin_id}`, `POST /api/plugins/{plugin_id}/install`, `/enable`, `/disable`, `/toggle`, `DELETE /api/plugins/{plugin_id}`, `POST /api/plugins/{plugin_id}/configure`, `/test`, `/execute`, `/run`, `/update`, `GET /health`, `/logs`, `/history`.

## 10. Frontend Integration (`web/static/index.html`, `web/static/plugins.js`, `web/static/app.js`, `web/static/snmk-enhance.css`)

- Preserved original SNMK Shield logo and `#pluginsModal` unmodified.
- Added sidebar `Plugins & Extensions` (`#/plugins`, `#viewPlugins`) with live KPI cards (`Total`, `Installed`, `Enabled`, `Disabled`, `Failed`, `Running`), category filters, search, schema-driven configuration modal (masked secrets), confirmation prompts for sensitive actions, custom sandboxed package registration modal, and details viewer (dependencies, permissions, execution history, logs, health).

## 11. Plugins & Categories Tested

- Verified end-to-end execution across `owasp_a09_logging_monitoring`, `owasp_a10_ssrf`, `db_sqlite`, `db_migrations`, `report_exporter` (all 7 formats parsed), `ai_langchain`, `ai_crewai`, `automation_workflows`, `notify_webhook`, `auth_rbac_audit`, `security_nmap` (honest health probe), plus synthetic third-party subprocess isolation & timeout fixtures (`tests/test_plugin_system.py`).

## 12. Dependencies Reviewed

- Checked via `DependencyResolver` (`plugins/security.py`): `httpx`, `pydantic`, `dnspython`, `reportlab`, `pyyaml`, and `cryptography` are present in host Python; external binaries (`nmap`, `nikto`, `subfinder`, `theHarvester`, `zap.bat`, `testssl.sh`) are missing on host `PATH` and reported honestly as `UNAVAILABLE` / fallback active (only `nuclei.exe` present in `tools/bin/`).

## 13. Test Results & Static Analysis

- `tools/bin/bandit.exe -q -r plugins web/api/plugins.py core/plugin_schema.py --severity-level medium`: **0 Medium/High issues (`rc=0`)**.
- `flake8 plugins web/api/plugins.py core/plugin_schema.py core/database.py tests/test_plugin_system.py --count --select=E9,F63,F7,F82`: **0 errors (`rc=0`)**.
- `node --check web/static/plugins.js` & `web/static/app.js`: **`rc=0`**.
- `pytest tests/test_plugin_system.py tests/test_owasp_plugins.py tests/test_owasp_plugins_execution.py -v`: **18 passed, 1 warning (`StarletteDeprecationWarning`) in 37.34s**, including Playwright Chromium DOM rendering & HTML/XSS escape verification (`test_10_chromium_renders_plugin_dashboard_and_escapes_html`).

## 14. Remaining Issues & Production Notes

- **Missing Host Binaries:** `nmap`, `nikto`, `subfinder`, `theHarvester`, `owasp_zap`, and `testssl.sh` are not installed on this Windows host; live binary execution for those tools must run inside a provisioned Linux/container image containing the tools.
- **Process Sandboxing Scope:** Third-party plugins run under `python -I` subprocess isolation with stripped environment variables and POSIX `resource` caps where supported; multi-tenant untrusted plugins in production should additionally run inside per-plugin OS containers (`cgroups` / rootless Docker / Firecracker).
- **Default Auth Setting:** While `SWA_AUTH_ENABLED=false` locally, all endpoints operate in loopback admin mode; production deployments must enable `SWA_AUTH_ENABLED=true`.
