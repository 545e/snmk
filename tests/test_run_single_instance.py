"""Tests for the launcher's single-instance guard (run.py)."""

import json

import run as launcher


class _FakeResponse:
    def __init__(self, payload: dict, status: int = 200):
        self.status = status
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _patch(monkeypatch, payload=None, error=None):
    monkeypatch.setattr(launcher, "is_port_in_use", lambda port, host="127.0.0.1": True)

    def fake_urlopen(url, timeout=None):
        if error:
            raise error
        return _FakeResponse(payload)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)


def test_running_instance_is_reused(monkeypatch):
    monkeypatch.setattr(launcher, "dashboard_matches", lambda port: port == 8001)
    _patch(monkeypatch, payload={"app": "SNMK", "status": "HEALTHY"})
    assert launcher.find_running_instance(8001) == 8001


def test_non_snmk_service_is_not_reused(monkeypatch):
    _patch(monkeypatch, payload={"app": "Some Other App"})
    assert launcher.find_running_instance(8001) is None


def test_unreachable_port_is_not_reused(monkeypatch):
    _patch(monkeypatch, error=ConnectionError("refused"))
    assert launcher.find_running_instance(8001) is None


def test_free_port_is_not_reused(monkeypatch):
    monkeypatch.setattr(launcher, "is_port_in_use", lambda port, host="127.0.0.1": False)
    assert launcher.find_running_instance(8001) is None
