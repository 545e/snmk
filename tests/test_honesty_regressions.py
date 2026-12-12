"""Regression tests for honesty fixes: tool health, registry-driven counts, posture scope.

These tests are hermetic: they never depend on which binaries or findings
happen to exist on the host.
"""

import asyncio
from unittest.mock import patch

from core.agent_registry import agent_registry
from core.scanner_integrations import ScannerIntegrations


def test_version_probe_missing_binary_returns_none():
    assert ScannerIntegrations._get_version(
        "definitely-not-a-real-binary-xyz", ["--version"]
    ) is None


def test_healthy_implies_version_evidence():
    """A tool may only be HEALTHY when the version probe produced real output."""
    inventory = ScannerIntegrations.get_tool_inventory()
    for tool_id, meta in inventory.items():
        if meta.get("health_status") == "HEALTHY":
            assert meta.get("version"), f"{tool_id} is HEALTHY without version evidence"


def test_health_check_does_not_fabricate_version():
    fake_inventory = {
        "semgrep": {
            "name": "Semgrep",
            "installed": True,
            "binary_path": "semgrep",
            "version": None,
            "install_guide": "install it",
            "capability": "SAST",
            "supported_os": ["Windows"],
            "output_format": "sarif",
        }
    }

    class _FakeProc:
        returncode = 0

        async def communicate(self):
            return b"", b""

    async def _fake_exec(*args, **kwargs):
        return _FakeProc()

    with patch.object(ScannerIntegrations, "get_tool_inventory", return_value=fake_inventory), \
            patch("asyncio.create_subprocess_exec", _fake_exec):
        res = asyncio.run(ScannerIntegrations.run_tool_health_check("semgrep"))
    assert res["status"] == "UNVERIFIED"
    assert res["version"] is None


def test_agent_count_is_registry_driven():
    summary = agent_registry.get_summary()
    assert summary["total_registered"] == len(agent_registry.list_agents())
    assert summary["total_registered"] > 0
    # Canonical API plus a backward-compatible alias for the old hardcoded name.
    assert hasattr(agent_registry, "execute_all_agents")
    assert hasattr(agent_registry, "execute_all_85_agents")


def test_posture_defaults_to_all_persisted_findings():
    from web import enterprise_api

    calls = []

    def fake_list(scan_id=None):
        calls.append(scan_id)
        if scan_id is None:
            return [
                {"title": "t-critical", "endpoint": "http://localhost/x", "parameter": "",
                 "severity": "CRITICAL", "verified": 1},
                {"title": "t-unverified", "endpoint": "http://localhost/y", "parameter": "",
                 "severity": "CRITICAL", "verified": 0},
            ]
        return []

    with patch.object(enterprise_api.db, "list_findings_for_scoring", side_effect=fake_list):
        default_res = asyncio.run(enterprise_api.get_security_posture())
        scoped_res = asyncio.run(enterprise_api.get_security_posture("scan_x"))

    # Default must aggregate every persisted finding, not just the latest scan.
    assert calls[0] is None
    assert default_res["scope"] == "all_persisted_findings"
    assert default_res["scan_id"] == "ALL"
    # Unverified rows (SQLite 0) are excluded from the score, as before.
    assert default_res["counts"]["CRITICAL"] == 1
    assert default_res["score"] == 70
    assert default_res["grade"] == "C"

    # An explicit scan id stays scoped to that scan.
    assert calls[1] == "scan_x"
    assert scoped_res["scope"] == "single_scan"
    assert scoped_res["scan_id"] == "scan_x"


def test_version_probe_is_cached():
    calls = []

    def fake_probe(binary, args):
        calls.append((binary, tuple(args)))
        return "tool v1.2.3"

    with patch.object(ScannerIntegrations, "_probe_version", side_effect=fake_probe):
        ScannerIntegrations._VERSION_CACHE.clear()
        assert ScannerIntegrations._get_version("tool", ["--version"]) == "tool v1.2.3"
        assert ScannerIntegrations._get_version("tool", ["--version"]) == "tool v1.2.3"
    assert len(calls) == 1, "a repeated version probe must hit the cache"
    ScannerIntegrations._VERSION_CACHE.clear()


def test_about_endpoint_reports_build_identity():
    from fastapi.testclient import TestClient

    from core.version import __version__
    from web.server import app

    response = TestClient(app).get("/api/about")
    assert response.status_code == 200
    data = response.json()
    assert data["version"] == __version__
    assert data["git_commit"]
    assert data["database_path"]
    assert data["python"]


def test_application_version_is_consistent_across_sources():
    """core.version is the single source of truth; setup.py and README must match."""
    import pathlib
    import re

    from core.version import __version__

    root = pathlib.Path(__file__).resolve().parent.parent
    setup_text = (root / "setup.py").read_text(encoding="utf-8")
    match = re.search(r'version\s*=\s*"([0-9][^"]*)"', setup_text)
    assert match, "setup.py must declare a version"
    assert match.group(1) == __version__, "setup.py and core.version disagree"

    readme = (root / "README.md").read_text(encoding="utf-8")
    badge = re.search(r"Version-([0-9][0-9.]*)--", readme)
    assert badge, "README version badge not found"
    assert badge.group(1) == __version__, "README badge and core.version disagree"
