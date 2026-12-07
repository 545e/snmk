"""Honesty tests for the remediation engine: retest evidence and transitions."""

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from core.intelligence_models import FindingLifecycleStatus, RemediationTicket
from core.remediation_engine import RemediationEngine


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/missing"):
            self.send_response(404)
            self.end_headers()
            return
        if self.path.startswith("/protected"):
            self.send_response(401)
            self.end_headers()
            return
        body = self.path.encode()  # reflects the query string
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def target_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def _probe(url, parameter=None):
    finding = SimpleNamespace(parameter=parameter)
    return asyncio.run(RemediationEngine._probe_retest("GET", url, finding))


def test_unreachable_endpoint_is_inconclusive_not_verified():
    status, evidence = _probe("http://127.0.0.1:1/never")
    assert status == "INCONCLUSIVE"
    assert "NOT verified" in evidence


def test_200_without_reflection_is_inconclusive(target_server):
    status, evidence = _probe(target_server + "/ok")
    assert status == "INCONCLUSIVE"
    assert "manual verification" in evidence


def test_reflection_still_present_fails_retest(target_server):
    status, _ = _probe(target_server + "/reflect?q=SNMK_CANARY", parameter="SNMK_CANARY")
    assert status == "FAILED_PERSISTS"


def test_removed_endpoint_is_verified_resolved(target_server):
    status, _ = _probe(target_server + "/missing")
    assert status == "VERIFIED_RESOLVED"


def test_auth_enforced_is_verified_resolved(target_server):
    status, _ = _probe(target_server + "/protected")
    assert status == "VERIFIED_RESOLVED"


class _FakeCursor:
    def execute(self, *args, **kwargs):
        return self


class _FakeConnection:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def cursor(self):
        return _FakeCursor()

    def commit(self):
        pass


class _FakeDB:
    def __init__(self, ticket: RemediationTicket):
        self.ticket = ticket.model_dump()
        self.saved: list[dict] = []

    def get_remediation_ticket(self, ticket_id):
        return dict(self.ticket) if ticket_id == self.ticket["id"] else None

    def save_remediation_ticket(self, payload):
        self.ticket = dict(payload)
        self.saved.append(payload)

    def record_audit_log(self, **kwargs):
        pass

    def get_connection(self):
        return _FakeConnection()


def _ticket(**overrides):
    base = dict(
        finding_id="FIND-R1",
        scan_id="scan_r",
        target="http://127.0.0.1:8000",
        title="Reflected XSS",
        severity="HIGH",
        lifecycle_status=FindingLifecycleStatus.FIXED_PENDING_RETEST,
        owner="Alice",
    )
    base.update(overrides)
    return RemediationTicket(**base)


def _transition(fake_db, status, **kwargs):
    with patch("core.remediation_engine.db", fake_db), \
         patch("core.remediation_engine.queue_manager.broadcast_event", new=AsyncMock()):
        return asyncio.run(RemediationEngine.transition_ticket(fake_db.ticket["id"], status, **kwargs))


def test_resolved_requires_retest_evidence():
    fake = _FakeDB(_ticket())
    with pytest.raises(ValueError, match="without a successful retest"):
        _transition(fake, FindingLifecycleStatus.VERIFIED)


def test_resolved_allowed_after_successful_retest():
    fake = _FakeDB(_ticket(retest_status="VERIFIED_RESOLVED"))
    ticket = _transition(fake, FindingLifecycleStatus.VERIFIED)
    assert ticket.lifecycle_status == FindingLifecycleStatus.VERIFIED


def test_close_requires_resolved_or_accepted_state():
    fake = _FakeDB(_ticket())
    with pytest.raises(ValueError, match="resolve or accept"):
        _transition(fake, FindingLifecycleStatus.CLOSED)


def test_risk_acceptance_requires_a_reason():
    fake = _FakeDB(_ticket())
    with pytest.raises(ValueError, match="documented reason"):
        _transition(fake, FindingLifecycleStatus.ACCEPTED_RISK)

    accepted = _transition(
        fake, FindingLifecycleStatus.ACCEPTED_RISK,
        suppression_reason="Compensating control in front of the asset",
    )
    assert accepted.lifecycle_status == FindingLifecycleStatus.ACCEPTED_RISK
    assert "Compensating control" in accepted.suppression_reason
