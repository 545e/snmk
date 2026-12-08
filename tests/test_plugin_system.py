"""
Comprehensive Automated Test Suite for the SNMK Plugin Architecture (Phase AA).
Tests discovery, manifest validation, malicious/tampered fixtures, approval gates,
subprocess isolation, timeouts, encrypted config masking, DB persistence,
permissions/RBAC, dependencies & cycles, event loop guards, real category plugins,
and frontend view integration.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from plugins.events import PluginEventBus
from plugins.sdk import PluginCategory, PluginManifest
from plugins.security import (
    DependencyResolver,
    PluginSecurityError,
    PluginValidationError,
    compute_sha256,
    detect_dependency_cycles,
    validate_manifest_and_package,
)
from plugins.store import plugin_store
from web.server import app


class TestPluginSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_01_discovery_and_overview_cover_all_categories(self):
        overview = self.client.get("/api/plugins/overview")
        self.assertEqual(overview.status_code, 200)
        ov = overview.json()
        self.assertGreaterEqual(ov["total"], 37)
        self.assertEqual(ov["installed"], ov["total"])
        for cat in ("owasp", "security", "network", "ai", "database", "reporting", "api", "automation", "auth", "notification"):
            self.assertIn(cat, ov["categories"])

        # Legacy GET /api/plugins contract stays intact (10 OWASP plugins)
        legacy_res = self.client.get("/api/plugins")
        self.assertEqual(legacy_res.status_code, 200)
        self.assertEqual(len(legacy_res.json()), 10)

        # Full catalog via ?include_all=true
        full_res = self.client.get("/api/plugins?include_all=true")
        self.assertEqual(full_res.status_code, 200)
        self.assertGreaterEqual(len(full_res.json()), 37)

    def test_02_manifest_validation_blocks_invalid_traversal_permissions_and_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = Path(tmp)
            script = pkg_dir / "main.py"
            script.write_text("def run(req, ctx):\n    return {'success': True}\n", encoding="utf-8")
            real_sha = compute_sha256(script)

            # Invalid version
            with self.assertRaises(PluginValidationError):
                validate_manifest_and_package({
                    "name": "bad_ver_plug",
                    "version": "not-a-semver",
                    "description": "Invalid",
                    "category": "security",
                    "entry_point": "main.py",
                }, package_dir=pkg_dir, source="third_party")

            # Incompatible SNMK version
            with self.assertRaises(PluginValidationError):
                validate_manifest_and_package({
                    "name": "future_plug",
                    "version": "1.0.0",
                    "description": "Too new",
                    "category": "security",
                    "entry_point": "main.py",
                    "minimum_snmk_version": "99.0.0",
                }, package_dir=pkg_dir, source="third_party")

            # Path traversal entry point
            with self.assertRaises(PluginSecurityError):
                validate_manifest_and_package({
                    "name": "escape_plug",
                    "version": "1.0.0",
                    "description": "Traversal",
                    "category": "security",
                    "entry_point": "../../core/credentials.py",
                }, package_dir=pkg_dir, source="third_party")

            # Forbidden permission
            with self.assertRaises(PluginSecurityError):
                validate_manifest_and_package({
                    "name": "priv_plug",
                    "version": "1.0.0",
                    "description": "Forbidden permission",
                    "category": "security",
                    "entry_point": "main.py",
                    "permissions": ["env.read"],
                }, package_dir=pkg_dir, source="third_party")

            # Checksum tampering
            with self.assertRaises(PluginSecurityError):
                validate_manifest_and_package({
                    "name": "tampered_plug",
                    "version": "1.0.0",
                    "description": "Checksum mismatch",
                    "category": "security",
                    "entry_point": "main.py",
                    "checksum_sha256": "0" * 64,
                }, package_dir=pkg_dir, source="third_party")

            # Valid checksum passes and enforces third-party isolation
            manifest, digest = validate_manifest_and_package({
                "name": "valid_plug",
                "version": "1.0.0",
                "description": "Valid package",
                "category": "security",
                "entry_point": "main.py",
                "permissions": ["results.read"],
                "checksum_sha256": real_sha,
            }, package_dir=pkg_dir, source="third_party")
            self.assertEqual(digest, real_sha)
            self.assertEqual(manifest.isolation_mode, "subprocess")
            self.assertTrue(manifest.requires_approval)

    def test_03_third_party_lifecycle_sandbox_isolation_timeout_update_and_uninstall(self):
        pid = "test_sandbox_fixture_plug"
        self.client.delete(f"/api/plugins/{pid}?remove_files=true")

        manifest = {
            "name": pid,
            "display_name": "Test Sandbox Fixture",
            "version": "1.0.0",
            "description": "Safe synthetic fixture testing subprocess isolation",
            "category": "security",
            "entry_point": "main.py",
            "minimum_snmk_version": "2.0.0",
            "permissions": ["results.read"],
            "enabled_by_default": True,
            "timeout_seconds": 1.5,
        }
        code = (
            "import os\n"
            "def run(request, context):\n"
            "    if request.get('sleep'):\n"
            "        import time; time.sleep(4)\n"
            "    return {\n"
            "        'status': 'COMPLETED', 'success': True,\n"
            "        'summary': 'isolated check ok',\n"
            "        'data': {'sandbox_var': os.environ.get('SNMK_PLUGIN_SANDBOX'), 'leaked_secret': os.environ.get('SNMK_TEST_SECRET')}\n"
            "    }\n"
        )

        try:
            # 1. Refused without explicit approval
            denied = self.client.post("/api/plugins/packages", json={"manifest": manifest, "script_code": code, "approved": False})
            self.assertEqual(denied.status_code, 403)

            # 2. Approved install succeeds in subprocess isolation
            created = self.client.post("/api/plugins/packages", json={"manifest": manifest, "script_code": code, "approved": True, "install": True})
            self.assertEqual(created.status_code, 200, created.text)
            self.assertEqual(created.json()["isolation_mode"], "subprocess")

            # 3. Duplicate registration rejected with 409
            dup = self.client.post("/api/plugins/packages", json={"manifest": manifest, "script_code": code, "approved": True})
            self.assertEqual(dup.status_code, 409)

            # 4. Isolated execution does NOT receive parent environment secrets
            os.environ["SNMK_TEST_SECRET"] = "do_not_leak_this_secret"
            try:
                exec_res = self.client.post(f"/api/plugins/{pid}/execute", json={"request": {"target": "example.invalid"}})
            finally:
                os.environ.pop("SNMK_TEST_SECRET", None)
            self.assertEqual(exec_res.status_code, 200, exec_res.text)
            payload = exec_res.json()
            self.assertEqual(payload["status"], "COMPLETED")
            self.assertEqual(payload["data"]["sandbox_var"], "1")
            self.assertIsNone(payload["data"]["leaked_secret"])

            # 5. Timeout handling terminates runaway plugin safely
            to_res = self.client.post(f"/api/plugins/{pid}/execute", json={"request": {"sleep": True}})
            self.assertEqual(to_res.status_code, 200)
            self.assertEqual(to_res.json()["status"], "FAILED")
            self.assertIn("timed out", (to_res.json()["error"] or "").lower())

            # 6. Update prevents downgrade, allows upgrade
            bad_upd = self.client.post(f"/api/plugins/{pid}/update", json={"manifest": {"version": "0.5.0"}})
            self.assertEqual(bad_upd.status_code, 400)
            good_upd = self.client.post(f"/api/plugins/{pid}/update", json={"manifest": {"version": "1.1.0"}})
            self.assertEqual(good_upd.status_code, 200)
            self.assertEqual(good_upd.json()["version"], "1.1.0")

            # 7. Disable -> execution refused; Enable -> restored
            self.assertEqual(self.client.post(f"/api/plugins/{pid}/disable").status_code, 200)
            dis_exec = self.client.post(f"/api/plugins/{pid}/execute", json={"request": {}})
            self.assertEqual(dis_exec.status_code, 400)
            self.assertEqual(self.client.post(f"/api/plugins/{pid}/enable").status_code, 200)

            # 8. History & Logs persisted in SQLite
            hist = self.client.get(f"/api/plugins/{pid}/history").json()
            self.assertGreaterEqual(len(hist["executions"]), 2)
            self.assertGreaterEqual(len(hist["installation_history"]), 4)
            logs = self.client.get(f"/api/plugins/{pid}/logs").json()
            self.assertGreaterEqual(len(logs["logs"]), 2)
        finally:
            uninst = self.client.delete(f"/api/plugins/{pid}?remove_files=true")
            self.assertEqual(uninst.status_code, 200)

    def test_04_configuration_validation_and_encrypted_secret_masking(self):
        # Invalid enum rejected
        bad_cfg = self.client.post("/api/plugins/report_exporter/configure", json={"config": {"default_format": "exe"}})
        self.assertEqual(bad_cfg.status_code, 400)

        # Valid secret configuration encrypted & strictly masked in all API responses
        secret_token = "whsec_unit_test_secret_token_98765"
        res = self.client.post(
            "/api/plugins/notify_webhook/configure",
            json={"config": {"webhook_url": "https://example.invalid/webhook", "webhook_secret": secret_token}},
        )
        self.assertEqual(res.status_code, 200, res.text)
        cfg_resp = res.json()["configuration"]
        self.assertTrue(cfg_resp.get("has_webhook_secret"))
        self.assertNotIn(secret_token, res.text)

        detail = self.client.get("/api/plugins/notify_webhook")
        self.assertEqual(detail.status_code, 200)
        self.assertNotIn(secret_token, detail.text)

        # Runtime store decrypts accurately when invoked internally
        runtime_cfg = plugin_store.get_runtime_config("notify_webhook")
        self.assertEqual(runtime_cfg.get("webhook_secret"), secret_token)

    def test_05_permission_and_rbac_enforcement(self):
        try:
            plugin_store.set_permissions("db_sqlite", ["database.read"], granted=False, actor="test")
            denied = self.client.post("/api/plugins/db_sqlite/execute", json={"request": {}})
            self.assertEqual(denied.status_code, 403)
        finally:
            plugin_store.set_permissions("db_sqlite", ["database.read"], granted=True, actor="test")

        ok = self.client.post("/api/plugins/db_sqlite/execute", json={"request": {}})
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(ok.json()["success"])

        # RBAC check when SWA_AUTH_ENABLED is turned on
        import core.app_security as app_sec
        prev_auth = app_sec.SWA_AUTH_ENABLED
        app_sec.SWA_AUTH_ENABLED = True
        try:
            unauth = self.client.post("/api/plugins/db_sqlite/execute", json={"request": {}})
            self.assertEqual(unauth.status_code, 401)
        finally:
            app_sec.SWA_AUTH_ENABLED = prev_auth

    def test_06_dependency_resolution_and_cycle_detection(self):
        m_a = PluginManifest(
            name="dep_cycle_a", version="1.0.0", description="A", category=PluginCategory.API,
            entry_point="main.py", plugin_dependencies=["dep_cycle_b>=1.0.0"], dependencies=["nonexistent_pkg_xyz>=9.9.9"],
        )
        m_b = PluginManifest(
            name="dep_cycle_b", version="1.0.0", description="B", category=PluginCategory.API,
            entry_point="main.py", plugin_dependencies=["dep_cycle_a>=1.0.0"],
        )
        known = {"dep_cycle_a": m_a, "dep_cycle_b": m_b}
        cycles = detect_dependency_cycles(known)
        self.assertEqual(cycles, {"dep_cycle_a", "dep_cycle_b"})

        deps = DependencyResolver.check_dependencies(m_a, known, installed_ids={"dep_cycle_b"})
        by_name = {d["dependency_name"]: d for d in deps}
        self.assertFalse(by_name["nonexistent_pkg_xyz"]["satisfied"])
        self.assertFalse(by_name["dep_cycle_b"]["satisfied"])
        self.assertIn("cycle", by_name["dep_cycle_b"]["detail"].lower())

    def test_07_real_category_plugins_and_all_seven_report_formats(self):
        # Reporting across ALL 7 formats verified via actual parsers
        for fmt in ("json", "csv", "xml", "html", "pdf", "markdown", "sarif"):
            res = self.client.post("/api/plugins/report_exporter/execute", json={"request": {"format": fmt}})
            self.assertEqual(res.status_code, 200, f"{fmt}: {res.text}")
            body = res.json()
            self.assertTrue(body["success"], f"{fmt}: {body}")
            self.assertTrue(body["data"]["verified"])

        # Database migration + auth + AI + webhook dry-run + automation approval guard
        self.assertTrue(self.client.post("/api/plugins/db_migrations/execute", json={"request": {}}).json()["success"])
        self.assertTrue(self.client.post("/api/plugins/auth_rbac_audit/execute", json={"request": {}}).json()["success"])
        self.assertTrue(self.client.post("/api/plugins/ai_crewai/execute", json={"request": {"target": "localhost"}}).json()["success"])
        self.assertTrue(self.client.post("/api/plugins/ai_langchain/execute", json={"request": {"target": "https://example.invalid"}}).json()["success"])

        ssrf_hook = self.client.post("/api/plugins/notify_webhook/execute", json={"request": {"webhook_url": "http://169.254.169.254/latest/meta-data"}})
        self.assertEqual(ssrf_hook.status_code, 403)
        safe_hook = self.client.post("/api/plugins/notify_webhook/execute", json={"request": {"webhook_url": "https://example.invalid/hook", "dry_run": True}})
        self.assertEqual(safe_hook.status_code, 200)
        self.assertTrue(safe_hook.json()["success"])

        auto_refused = self.client.post("/api/plugins/automation_workflows/execute", json={"request": {"action": "run", "workflow_id": "wf_1", "target": "127.0.0.1"}})
        self.assertEqual(auto_refused.status_code, 403)

        # Nmap health check must not fabricate missing host binary
        nmap_test = self.client.post("/api/plugins/security_nmap/test")
        self.assertEqual(nmap_test.status_code, 200)
        self.assertIn(nmap_test.json()["health"]["status"], ("HEALTHY", "UNAVAILABLE"))

    def test_08_event_bus_idempotency_and_loop_prevention(self):
        import asyncio
        bus = PluginEventBus()
        seen = []

        async def _handler_a(evt, payload):
            seen.append(evt)
            await bus.emit("plugin.completed", payload, actor="test")

        async def _handler_b(evt, payload):
            seen.append(evt)
            return await bus.emit("plugin.started", payload, actor="test")

        bus.subscribe("plugin.started", "h_a", _handler_a)
        bus.subscribe("plugin.completed", "h_b", _handler_b)

        async def _run():
            first = await bus.emit("plugin.started", {"plugin_id": "p1"}, idempotency_key="idem-1")
            dup = await bus.emit("plugin.started", {"plugin_id": "p1"}, idempotency_key="idem-1")
            return first, dup

        first, dup = asyncio.run(_run())
        self.assertTrue(first["emitted"])
        self.assertFalse(dup["emitted"])
        self.assertEqual(dup["reason"], "duplicate_idempotency_key")
        self.assertEqual(len(seen), 2)

    def test_09_frontend_plugin_view_and_branding_preserved(self):
        html = self.client.get("/").text
        for expected in (
            'id="viewPlugins"',
            "navToView('plugins')",
            'id="plugKpiTotal"',
            'id="pluginsInventoryTableBody"',
            'src="plugins.js?v=',
            "#3478F6",
            "#00D2FF",
        ):
            self.assertIn(expected, html)

        js_res = self.client.get("/static/plugins.js")
        self.assertEqual(js_res.status_code, 200)
        self.assertIn("loadPlatformPluginsView", js_res.text)

    def test_10_chromium_renders_plugin_dashboard_and_escapes_html(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright not installed")

        plugins_js = (Path(__file__).resolve().parent.parent / "web" / "static" / "plugins.js").read_text(encoding="utf-8")
        overview = self.client.get("/api/plugins/overview").json()
        catalog = self.client.get("/api/plugins?include_all=true").json()
        # Inject one XSS string in a synthetic copy to prove _esc sanitizes cleanly in DOM
        catalog_copy = list(catalog) + [{
            "plugin_id": "xss_probe",
            "display_name": "<img src=x onerror='window.__xss=1'>Probe",
            "description": "<b>XSS test</b>",
            "version": "1.0.0",
            "category": "security",
            "state": "installed",
            "installed": True,
            "enabled": False,
            "compatible": True,
            "trust_level": "third_party",
            "health_status": "HEALTHY",
        }]

        def _measure_in_browser() -> dict:
            """Runs the real plugins.js in Chromium and returns its measurements."""
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    page = browser.new_page()
                    page_errors: list[str] = []
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.set_content("""
                        <html><body>
                            <span id="sidebarPluginsCountBadge">0</span>
                            <div id="plugKpiTotal">0</div><div id="plugKpiInstalled">0</div>
                            <div id="plugKpiEnabled">0</div><div id="plugKpiDisabled">0</div>
                            <div id="plugKpiFailed">0</div><div id="plugKpiRunning">0</div>
                            <div id="pluginsCategoryPills"></div>
                            <table><tbody id="pluginsInventoryTableBody"></tbody></table>
                        </body></html>
                    """)
                    page.evaluate(
                        """({ov, cat}) => {
                            window.apiFetch = async (url) => {
                                if (url.includes('/overview')) return { ok: true, json: async () => ov };
                                return { ok: true, json: async () => cat };
                            };
                        }""",
                        {"ov": overview, "cat": catalog_copy},
                    )
                    page.add_script_tag(content=plugins_js)
                    page.evaluate("() => loadPlatformPluginsView()")
                    page.wait_for_selector("#pluginsInventoryTableBody tr")
                    return {
                        "page_errors": page_errors,
                        "kpi_total": page.inner_text("#plugKpiTotal"),
                        "row_count": page.locator("#pluginsInventoryTableBody tr").count(),
                        "xss_flag": page.evaluate("() => Boolean(window.__xss)"),
                    }
                finally:
                    browser.close()

        measured = _measure_in_browser()
        self.assertEqual(measured["page_errors"], [])
        self.assertEqual(int(measured["kpi_total"]), overview["total"])
        self.assertEqual(measured["row_count"], len(catalog_copy))
        self.assertFalse(measured["xss_flag"])


if __name__ == "__main__":
    unittest.main()
