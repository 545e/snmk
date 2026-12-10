"""
Tests for the edge-agent worker registry: enrolment gating, secret handling,
bearer authentication, revocation, signed job envelopes and signed results.
"""

import pytest
from fastapi.testclient import TestClient

from core.edge_agents import EdgeAgentError, _canonical, _sign, edge_registry
from web.server import app

client = TestClient(app)


@pytest.fixture()
def enrollment(monkeypatch):
    monkeypatch.setenv("SNMK_EDGE_ENROLLMENT_TOKEN", "test-enroll-token")
    return "test-enroll-token"


def _enroll(capabilities=("snort_pcap", "photorec")):
    return edge_registry.enroll(
        name="lab-sensor-1",
        capabilities=list(capabilities),
        enrollment_token="test-enroll-token",
        platform="linux",
        version="1.0.0",
    )


def test_enrollment_disabled_without_token(monkeypatch):
    monkeypatch.delenv("SNMK_EDGE_ENROLLMENT_TOKEN", raising=False)
    assert edge_registry.enrollment_configured() is False
    with pytest.raises(EdgeAgentError, match="disabled"):
        edge_registry.enroll(name="w", capabilities=["snort_pcap"], enrollment_token="x")


def test_enrollment_rejects_bad_token(enrollment):
    with pytest.raises(EdgeAgentError, match="Invalid enrolment token"):
        edge_registry.enroll(name="w", capabilities=["snort_pcap"], enrollment_token="wrong")


def test_enroll_returns_secret_once_and_authenticates(enrollment):
    enrolled = _enroll()
    assert enrolled["worker_id"].startswith("edge_")
    assert len(enrolled["worker_secret"]) > 20
    worker = edge_registry.authenticate(enrolled["worker_id"], enrolled["worker_secret"])
    assert worker["_secret"] == enrolled["worker_secret"]
    with pytest.raises(EdgeAgentError):
        edge_registry.authenticate(enrolled["worker_id"], "wrong-secret")


def test_revoked_worker_is_rejected(enrollment):
    enrolled = _enroll()
    assert edge_registry.revoke_worker(enrolled["worker_id"]) is True
    with pytest.raises(EdgeAgentError, match="REVOKED"):
        edge_registry.authenticate(enrolled["worker_id"], enrolled["worker_secret"])
    assert edge_registry.revoke_worker(enrolled["worker_id"]) is False


def test_heartbeat_marks_worker_online(enrollment):
    enrolled = _enroll()
    edge_registry.heartbeat(enrolled["worker_id"], enrolled["worker_secret"], health={"cpu": 5})
    workers = {w["worker_id"]: w for w in edge_registry.list_workers()}
    assert workers[enrolled["worker_id"]]["status"] == "ONLINE"
    assert workers[enrolled["worker_id"]]["health"] == {"cpu": 5}


def test_signed_job_lifecycle(enrollment):
    enrolled = _enroll(capabilities=("snort_pcap",))
    worker_id, secret = enrolled["worker_id"], enrolled["worker_secret"]

    with pytest.raises(EdgeAgentError, match="not registered"):
        edge_registry.create_job(worker_id=worker_id, tool_id="hashcat_audit", parameters={})

    created = edge_registry.create_job(
        worker_id=worker_id, tool_id="snort_pcap", parameters={"pcap": "sample.pcap"},
    )
    assert created["status"] == "QUEUED"

    envelope = edge_registry.claim_next(worker_id, secret)
    assert envelope["job_id"] == created["job_id"]
    assert envelope["parameters"] == {"pcap": "sample.pcap"}
    unsigned = {k: v for k, v in envelope.items() if k != "signature"}
    assert envelope["signature"] == _sign(secret, _canonical(unsigned))
    assert edge_registry.claim_next(worker_id, secret) is None  # only one job

    result = {"status": "COMPLETED", "alerts": 3}
    with pytest.raises(EdgeAgentError, match="signature"):
        edge_registry.submit_result(
            worker_id=worker_id, secret=secret, job_id=created["job_id"],
            result=result, signature="0" * 64,
        )
    stored = edge_registry.submit_result(
        worker_id=worker_id, secret=secret, job_id=created["job_id"],
        result=result, signature=_sign(secret, _canonical(result)),
    )
    assert stored["status"] == "COMPLETED"
    jobs = edge_registry.list_jobs(worker_id=worker_id)
    assert jobs[0]["status"] == "COMPLETED"


def test_api_enrollment_and_worker_auth_flow(enrollment):
    response = client.post("/api/edge/enroll", json={
        "name": "api-worker", "capabilities": ["snort_pcap"],
        "enrollment_token": enrollment, "platform": "linux", "version": "1.0",
    })
    assert response.status_code == 200
    data = response.json()
    headers = {"Authorization": f"Bearer {data['worker_secret']}", "X-Worker-Id": data["worker_id"]}

    heartbeat = client.post("/api/edge/heartbeat", json={"health": {"disk": "ok"}}, headers=headers)
    assert heartbeat.status_code == 200
    assert heartbeat.json()["status"] == "ONLINE"

    no_job = client.get("/api/edge/jobs/next", headers=headers)
    assert no_job.status_code == 200
    assert no_job.json()["job"] is None

    bad = client.post("/api/edge/heartbeat", json={}, headers={"Authorization": "Bearer nope", "X-Worker-Id": data["worker_id"]})
    assert bad.status_code == 401

    status = client.get("/api/edge/status")
    assert status.status_code == 200
    assert status.json()["enrollment_configured"] is True
