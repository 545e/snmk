"""REST API tests for the Mobile Intelligence Center and location sharing."""
import pytest
from fastapi.testclient import TestClient

from core.database import Database
from core.phone.service import phone_service
from core.phone.store import PhoneStore
from web import phone_api
from web.server import app

client = TestClient(app)
E164_IN = "+919876543210"


@pytest.fixture()
def store(tmp_path, monkeypatch):
    isolated = PhoneStore(database=Database(str(tmp_path / "phone_api.db")))
    monkeypatch.setattr(phone_api, "phone_store", isolated)
    monkeypatch.setattr(phone_service, "store", isolated)
    monkeypatch.setenv("PHONE_LOOKUP_RATE_LIMIT", "1000")
    monkeypatch.setenv("PHONE_LOOKUP_REQUIRE_AUTHORIZATION", "true")
    yield isolated
    monkeypatch.undo()


def _lookup(auth="AUTH-API-1"):
    return client.post("/api/phone/lookup", json={"number": E164_IN, "authorization_ref": auth})


def test_validate_endpoint_never_contacts_provider(store):
    resp = client.post("/api/phone/validate", json={"number": "+91 98765 43210"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["valid"] is True
    assert data["masked_number"] == "+*********210"
    assert data["source"].startswith("libphonenumber")


def test_lookup_requires_authorization_reference(store):
    resp = client.post("/api/phone/lookup", json={"number": E164_IN})
    assert resp.status_code == 403


def test_lookup_lifecycle(store):
    resp = _lookup()
    assert resp.status_code == 200
    data = resp.json()
    lookup_id = data["lookup_id"]
    assert E164_IN not in resp.text

    assert client.get(f"/api/phone/results/{lookup_id}").status_code == 200
    assert client.get("/api/phone/results/ph_missing").status_code == 404
    history = client.get("/api/phone/history").json()
    assert history["total"] >= 1
    assert all("masked_number" in item for item in history["items"])

    job = client.get(f"/api/phone/jobs/{data['job_id']}")
    assert job.status_code == 200
    assert job.json()["status"] == "COMPLETED"

    deleted = client.delete(f"/api/phone/results/{lookup_id}")
    assert deleted.status_code == 200
    assert client.get(f"/api/phone/results/{lookup_id}").status_code == 404
    missing = client.delete(f"/api/phone/results/{lookup_id}")
    assert missing.status_code == 404


def test_providers_never_expose_credentials(store, monkeypatch):
    monkeypatch.setenv("NUMVERIFY_API_KEY", "secret-key-value")
    resp = client.get("/api/phone/providers")
    assert resp.status_code == 200
    assert "secret-key-value" not in resp.text
    ids = [p["id"] for p in resp.json()["providers"]]
    for expected in ("local", "numverify", "ipqualityscore", "twilio", "vonage", "telnyx", "telesign", "abstract"):
        assert expected in ids


def test_provider_health_and_test(store):
    health = client.get("/api/phone/providers/health").json()
    assert "local" in health["configured"]
    tested = client.post("/api/phone/providers/test", json={"provider": "local"}).json()
    assert tested["status"] == "Connected"
    assert client.post("/api/phone/providers/test", json={"provider": "nope"}).status_code == 404


def test_agents_endpoint_lists_the_workforce(store):
    data = client.get("/api/phone/agents").json()
    assert data["count"] == 22
    ids = {a["id"] for a in data["agents"]}
    assert {"authorization", "privacy_protection", "verification"} <= ids
    status = client.get("/api/phone/agents/status").json()
    assert "tasks" in status and "counts" in status


@pytest.mark.parametrize("fmt,media", [
    ("json", "application/json"), ("csv", "text/csv"),
    ("markdown", "text/markdown"), ("html", "text/html"),
])
def test_report_formats(store, fmt, media):
    lookup_id = _lookup().json()["lookup_id"]
    resp = client.get(f"/api/phone/reports/{lookup_id}?fmt={fmt}")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith(media)
    assert "attachment" in resp.headers["content-disposition"]


def test_report_rejects_unknown_format_and_missing_id(store):
    lookup_id = _lookup().json()["lookup_id"]
    assert client.get(f"/api/phone/reports/{lookup_id}?fmt=exe").status_code == 422
    assert client.get("/api/phone/reports/ph_missing").status_code == 404


def test_location_sharing_is_disabled_by_default(store, monkeypatch):
    monkeypatch.setenv("LOCATION_SHARING_ENABLED", "false")
    resp = client.post("/api/location/consent", json={"subject": "tester"})
    assert resp.status_code == 503


def test_location_consent_share_revoke_flow(store, monkeypatch):
    monkeypatch.setenv("LOCATION_SHARING_ENABLED", "true")
    monkeypatch.setenv("LOCATION_CONSENT_REQUIRED", "true")
    consent = client.post("/api/location/consent", json={"subject": "tester"}).json()
    consent_id = consent["consent_id"]

    share = client.post("/api/location/share", json={
        "consent_id": consent_id, "latitude": 12.9716, "longitude": 77.5946, "accuracy": 25})
    assert share.status_code == 200
    session_id = share.json()["session_id"]
    assert client.get(f"/api/location/session/{session_id}").status_code == 200

    revoked = client.post("/api/location/revoke", json={"consent_id": consent_id, "session_id": session_id}).json()
    assert revoked["session_revoked"] is True
    assert revoked["consent_revoked"] is True
    assert client.get(f"/api/location/session/{session_id}").status_code == 410
    # A revoked consent cannot be reused.
    again = client.post("/api/location/share", json={
        "consent_id": consent_id, "latitude": 1.0, "longitude": 1.0})
    assert again.status_code == 403


def test_location_rejects_invalid_coordinates(store, monkeypatch):
    monkeypatch.setenv("LOCATION_SHARING_ENABLED", "true")
    consent_id = client.post("/api/location/consent", json={"subject": "tester"}).json()["consent_id"]
    resp = client.post("/api/location/share", json={"consent_id": consent_id, "latitude": 100, "longitude": 0})
    assert resp.status_code == 422


def _seed_result(store, lookup_id="ph_seed", carrier="Airtel"):
    store.save_result({
        "lookup_id": lookup_id, "masked_number": "+*********210", "country_name": "India",
        "iso_country": "IN", "number_type": "mobile", "carrier_current": carrier,
        "confidence_level": "Medium", "confidence_score": 0.5, "risk_level": "LOW",
        "provider_summary": {}, "geolocation": {}, "verification": {"status": "VERIFIED"},
    })
    return lookup_id


def test_result_endpoint_hides_encrypted_raw_number(store):
    lookup_id = _seed_result(store)
    data = client.get(f"/api/phone/results/{lookup_id}").json()
    assert data["lookup_id"] == lookup_id
    assert "raw_number_encrypted" not in data


def test_csv_report_neutralizes_formula_injection(store):
    lookup_id = _seed_result(store, carrier="=cmd|' /C calc'!A0")
    body = client.get(f"/api/phone/reports/{lookup_id}?fmt=csv").text
    assert "=cmd|" not in body.replace("'=cmd|", "")  # the raw formula must not start a cell
    assert "'=cmd|" in body
