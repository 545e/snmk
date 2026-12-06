"""
Regression tests for the findings closed in the post-audit hardening pass.

Covers:

* SEC-20  Path traversal in the kill-chain report download.
* SEC-23  The orchestrator sending an encrypted credential envelope to the
          LLM provider instead of the decrypted key.
* B101    Internal invariants implemented with ``assert``, which vanishes
          under ``python -O``.
"""

import re
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from web.server import app


class TestReportDownloadTraversal(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_01_traversal_in_report_id_is_refused(self):
        """A report id must be an identifier, never a path."""
        for malicious in (
            "..\\..\\..\\secrets",
            "../../../etc/passwd",
            "C:\\Windows\\win",
            "..%5C..%5Cwindows",
            "abc/def",
        ):
            with self.subTest(report_id=malicious):
                response = self.client.get(
                    f"/api/kill-chain/reports/{malicious}/download?format=html"
                )
                # 400 on validation, 404 if the route did not match -- never 200.
                self.assertIn(response.status_code, (400, 404))
                self.assertNotEqual(response.status_code, 200)

    def test_02_valid_report_id_reaches_the_file_lookup(self):
        """A legitimate identifier must pass validation and reach FileResponse."""
        from web.kill_chain_router import download_kill_chain_report

        with patch("web.kill_chain_router.FileResponse") as _, patch(
            "web.kill_chain_router.Path"
        ) as path_cls:
            path_cls.return_value.resolve.return_value.__truediv__ = MagicMock()
            # The route builds a Path and resolves it; patching away the
            # filesystem means the only assertion we need is that HTTPException
            # with 400 was not raised at the identifier step.
            try:
                download_kill_chain_report(report_id="kc_report_abc123", format="html")
            except Exception as exc:
                self.assertNotEqual(
                    getattr(exc, "status_code", None),
                    400,
                    "A valid identifier must not be rejected as invalid",
                )

    def test_03_pattern_rejects_path_characters(self):
        """The identifier pattern itself is the first line of defence."""
        pattern = re.compile(r"[A-Za-z0-9_-]{1,128}")
        for bad in ("a/b", "a\\b", "a.b", "a:b", "..", ""):
            with self.subTest(value=bad):
                self.assertIsNone(pattern.fullmatch(bad))
        for good in ("report_1", "kc-ev-2026", "A" * 128):
            with self.subTest(value=good[:20]):
                self.assertIsNotNone(pattern.fullmatch(good))


class TestReconPersistenceOrdering(unittest.TestCase):
    def test_recon_is_saved_before_the_nmap_phase(self):
        """The dashboard reads subdomains from the persisted recon record.

        Saving it only after Nmap made a completed subdomain discovery look
        like "No Subdomains Discovered" for the whole Nmap phase.
        """
        import asyncio
        from unittest.mock import AsyncMock, MagicMock, patch

        from agents import orchestrator as orch_mod
        from core.models import ReconResult, ScanConfig, ScanJob, ScanProfile, ScanStatus

        calls: list[str] = []

        class FakeReconAgent:
            def __init__(self, *args, **kwargs):
                self.domain = "example.test"
                self.base_url = "http://example.test"
                self.takeover_findings = []
                self.recon_findings = []

            async def run(self):
                return ReconResult(target="http://127.0.0.1:9")

        async def fake_nmap(self, recon_data):
            calls.append("nmap")
            raise RuntimeError("stop after ordering check")

        fake_db = MagicMock()
        fake_db.update_scan_recon.side_effect = lambda *a, **k: calls.append("save_recon")

        job = ScanJob(
            id="scan_unit_recon_order",
            target_url="http://127.0.0.1:9",
            status=ScanStatus.INITIALIZED,
            profile=ScanProfile.LAB_ASSESSMENT,
            config=ScanConfig(target_url="http://127.0.0.1:9", profile=ScanProfile.LAB_ASSESSMENT),
        )
        with patch.object(orch_mod, "db", fake_db), \
             patch.object(orch_mod, "ReconAgent", FakeReconAgent), \
             patch.object(orch_mod.SWAOrchestrator, "_run_authoritative_port_discovery", fake_nmap), \
             patch.object(orch_mod.queue_manager, "broadcast_event", new=AsyncMock()), \
             patch.object(orch_mod.queue_manager, "emit_progress", new=AsyncMock()), \
             patch.object(orch_mod.queue_manager, "emit_finding", new=AsyncMock()):
            asyncio.run(orch_mod.SWAOrchestrator(job).execute())

        self.assertIn("save_recon", calls)
        self.assertIn("nmap", calls)
        self.assertLess(calls.index("save_recon"), calls.index("nmap"))


class TestRateLimiterOrdering(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app, client=("198.51.100.23", 51000))

    def test_10_rate_limiter_runs_before_auth_gate(self):
        """The limiter must see requests before the auth gate.

        Starlette inserts middleware at index 0. CORS is intentionally the
        outermost layer so 401/429 responses carry CORS headers, but the rate
        limiter must still precede auth so failed logins are throttled.
        """
        from web.server import app as current_app

        names = [
            getattr(getattr(item, "kwargs", {}).get("dispatch"), "__name__", None)
            for item in current_app.user_middleware
        ]
        self.assertIn("_rate_limit_middleware_impl", names)
        self.assertIn("auth_enforcement_middleware", names)
        self.assertLess(
            names.index("_rate_limit_middleware_impl"),
            names.index("auth_enforcement_middleware"),
        )

    def test_11_failed_login_is_throttled(self):
        """A rejected credential still consumes the rate-limit budget."""
        from core.app_security import rate_limiter

        with patch.object(rate_limiter, "is_allowed", return_value=False) as allowed, \
             patch.object(rate_limiter, "retry_after", return_value=7):
            response = self.client.post(
                "/api/auth/login",
                json={"username": "attacker", "api_key": "wrong"},
            )

        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers.get("Retry-After"), "7")
        allowed.assert_called_once()
        self.assertEqual(allowed.call_args.args[0], "198.51.100.23")


class TestOrchestratorKeyDecryption(unittest.TestCase):
    def test_04_encrypted_envelope_is_decrypted(self):
        """The provider must receive the key, never the enc:v1 envelope."""
        from core import credentials
        from agents.orchestrator import SWAOrchestrator

        plaintext = "sk-a-real-looking-test-key-abcdefghijklmnop"
        encrypted = credentials.encrypt_secret_value(plaintext)

        with patch(
            "core.database.db.get_setting", return_value=encrypted
        ):
            resolved = SWAOrchestrator._load_ai_key_from_vault()

        self.assertEqual(resolved, plaintext)
        self.assertNotIn("enc:", resolved)

    def test_05_plaintext_legacy_value_still_works(self):
        """An old unencrypted setting must remain readable."""
        from agents.orchestrator import SWAOrchestrator

        with patch(
            "core.database.db.get_setting",
            return_value="plain-legacy-key",
        ):
            self.assertEqual(
                SWAOrchestrator._load_ai_key_from_vault(), "plain-legacy-key"
            )

    def test_06_unreadable_envelope_fails_closed(self):
        """A corrupt envelope must not be sent to the provider."""
        from agents.orchestrator import SWAOrchestrator

        with patch(
            "core.database.db.get_setting", return_value="enc:v1:corrupt:salt"
        ):
            self.assertEqual(SWAOrchestrator._load_ai_key_from_vault(), "")

    def test_07_explicit_config_key_wins_over_vault(self):
        """A key supplied in the scan config is already plaintext."""

        from core.models import ScanConfig
        from agents.orchestrator import SWAOrchestrator

        config = MagicMock(spec=ScanConfig)
        config.ai_api_key = "config-supplied-key"
        config.ai_provider = "openai"
        config.ai_model = "gpt-4o-mini"
        config.ai_base_url = None

        job = MagicMock()
        job.id = "test"
        job.config = config

        with patch(
            "core.database.db.get_setting", return_value="enc:v1:corrupt:salt"
        ), patch("agents.orchestrator.SWALLMClient") as llm_client:
            SWAOrchestrator(job)

        self.assertEqual(llm_client.call_args.kwargs["api_key"], "config-supplied-key")


class TestInvariantsSurviveOptimisation(unittest.TestCase):
    def test_08_group_parser_rejects_bad_position_without_assert(self):
        """The check must still fire when Python is run with -O."""
        from core.pattern_gating import _Parser

        parser = _Parser("abc")
        parser.i = 0
        with self.assertRaises(ValueError):
            parser._parse_group()

    def test_09_char_class_parser_rejects_bad_position_without_assert(self):
        from core.pattern_gating import _Parser

        parser = _Parser("abc")
        parser.i = 0
        with self.assertRaises(ValueError):
            parser._skip_char_class()


if __name__ == "__main__":
    unittest.main()
