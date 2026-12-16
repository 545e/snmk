import json
import unittest

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from web.location_help_api import create_location_help_router, get_location_client


class StubClient:
    def __init__(self, configured=False, result='{"advice_id":"respect_denial"}'):
        self.configured = configured
        self.result = result
        self.calls = []
    def get_status(self):
        return {"mode": "llm_assisted" if self.configured else "heuristic_fallback",
                "has_api_key": self.configured, "base_url": "PRIVATE", "api_key": "SECRET"}
    async def reason(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class LocationHelpTests(unittest.TestCase):
    def setUp(self):
        self.authenticated = True
        def auth():
            if not self.authenticated:
                raise HTTPException(403)
        self.stub = StubClient()
        app = FastAPI()
        app.include_router(create_location_help_router(auth), prefix="/api/network")
        app.dependency_overrides[get_location_client] = lambda: self.stub
        self.client = TestClient(app)
        self.base = "/api/network/local-location/help"

    def advise(self, **kwargs):
        return self.client.post(self.base + "/advise", json=kwargs)

    def test_capabilities_omit_sensitive_status_fields(self):
        response = self.client.get(self.base + "/capabilities")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("SECRET", response.text)
        self.assertNotIn("PRIVATE", response.text)
        self.assertFalse(response.json()["phone_lookup"])

    def test_authentication_required(self):
        self.authenticated = False
        self.assertEqual(self.client.get(self.base + "/capabilities").status_code, 403)
        self.assertEqual(self.advise(topic="privacy").status_code, 403)

    def test_local_guidance_without_provider(self):
        result = self.advise(topic="privacy").json()
        self.assertEqual(result["mode"], "local_guidance")
        self.assertEqual(self.stub.calls, [])

    def test_user_data_not_accepted(self):
        for key in ("latitude", "longitude", "phone", "prompt"):
            response = self.advise(topic="privacy", use_ai=True, **{key: "sample"})
            self.assertEqual(response.status_code, 422)
        self.assertEqual(self.advise(topic="unsupported").status_code, 422)
        self.assertEqual(self.stub.calls, [])

    def test_missing_ai_key_is_explicit(self):
        self.assertEqual(self.advise(topic="privacy", use_ai=True).json()["ai_status"], "not_configured")
        self.assertEqual(self.stub.calls, [])

    def test_ai_can_select_only_an_approved_guide(self):
        self.stub.configured = True
        result = self.advise(topic="permission_denied", use_ai=True).json()
        self.assertEqual(result["mode"], "ai_selected_guidance")
        self.assertEqual(result["advice_id"], "respect_denial")
        call = self.stub.calls[0]
        self.assertFalse(call["use_rag"])
        self.assertIsNone(call["session_id"])
        self.assertEqual(set(json.loads(call["prompt"])), {"topic","permitted_advice"})

    def test_unapproved_output_is_not_displayed(self):
        self.stub.configured = True
        self.stub.result = '{"advice_id":"outside_allowed_set","extra":"PRIVATE_TEXT"}'
        result = self.advise(topic="privacy", use_ai=True)
        self.assertNotIn("PRIVATE_TEXT", result.text)
        self.assertEqual(result.json()["mode"], "local_guidance")

    def test_provider_failure_returns_local_guidance(self):
        self.stub.configured = True
        self.stub.result = RuntimeError("PRIVATE_ERROR")
        response = self.advise(topic="privacy", use_ai=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["ai_status"], "unavailable")
        self.assertNotIn("PRIVATE_ERROR", response.text)

if __name__ == "__main__":
    unittest.main()
