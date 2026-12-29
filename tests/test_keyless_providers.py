"""Keyless-provider classification and auto-enable tests.

A provider is keyless only if its live test endpoint succeeds with zero
credentials (verified manually against the public endpoints). Providers
whose fields are merely optional (Slack, URLhaus) still need a key.
"""

import unittest

from fastapi.testclient import TestClient

from core.integrations.registry import KEYLESS_PROVIDER_IDS, integration_registry
from web.server import app

client = TestClient(app)


class TestKeylessProviders(unittest.TestCase):
    def test_keyless_flags(self):
        res = client.get("/api/integrations/providers")
        self.assertEqual(res.status_code, 200)
        providers = {p["provider_id"]: p for p in res.json()["providers"]}

        for pid in KEYLESS_PROVIDER_IDS:
            self.assertIn(pid, providers)
            self.assertTrue(providers[pid]["keyless"], pid)
            self.assertFalse(providers[pid]["requires_credentials"], pid)

        # Optional fields != keyless: both need a user-supplied secret.
        for pid in ("slack", "urlhaus", "virustotal", "shodan", "openai"):
            self.assertFalse(providers[pid]["keyless"], pid)
            self.assertTrue(providers[pid]["requires_credentials"], pid)

    def test_urlhaus_auth_key_is_required(self):
        providers = {p["provider_id"]: p for p in integration_registry.list_supported_providers()}
        fields = {f["key"]: f for f in providers["urlhaus"]["credential_fields"]}
        self.assertTrue(fields["auth_key"]["required"])

    def test_keyless_providers_auto_enabled_once(self):
        # Import/init and explicit calls must be idempotent.
        integration_registry.ensure_keyless_integrations()
        created = integration_registry.ensure_keyless_integrations()
        self.assertEqual(created, [])

        configured_ids = {
            str(i["provider_id"]).lower()
            for i in integration_registry.list_configured_integrations()
        }
        for pid in KEYLESS_PROVIDER_IDS:
            self.assertIn(pid, configured_ids)

        summary = integration_registry.get_integrations_summary()
        self.assertEqual(summary["keyless_supported"], len(KEYLESS_PROVIDER_IDS))
        self.assertEqual(summary["keyless_unconfigured"], 0)
        self.assertGreaterEqual(summary["keyed_unconfigured"], 1)


if __name__ == "__main__":
    unittest.main()
