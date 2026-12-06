"""Tests for the AI Auto-Fix engine (isolated branches, test gates, rollback)."""

import subprocess
import sys
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from core.auto_fix_engine import AutoFixEngine, AutoFixError
from web.server import app

VULNERABLE_SOURCE = """import yaml


def load(raw):
    return yaml.load(raw)
"""


def _git(repo, *args):
    return subprocess.run(
        ["git", *args], cwd=str(repo), capture_output=True, text=True, check=True
    )


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "SNMK Test")
    (root / "sample.py").write_text(VULNERABLE_SOURCE, encoding="utf-8")
    tests_dir = root / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_sample.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "initial")
    return root


def _engine(repo, lifecycle="CONFIRMED"):
    return AutoFixEngine(
        repo_root=repo,
        finding_lookup=lambda fid: SimpleNamespace(id=fid, lifecycle_status=lifecycle),
        store=None,
    )


def _passing_tests():
    return f'"{sys.executable}" -m pytest tests -q'


def _failing_tests():
    return f'"{sys.executable}" -c "import sys; sys.exit(1)"'


def _branches(repo):
    return _git(repo, "branch", "--list").stdout


def test_proposal_applies_rule_and_awaits_review(repo):
    engine = _engine(repo)
    proposal = engine.propose("FIND-1", "sample.py", test_command=_passing_tests())

    assert proposal["status"] == "AWAITING_REVIEW", proposal["error"]
    assert proposal["rule_id"] == "yaml-unsafe-load"
    assert proposal["risk_level"] == 1
    assert "yaml.safe_load" in (repo / "sample.py").read_text(encoding="utf-8")
    assert "+    return yaml.safe_load(raw)" in proposal["diff"]
    assert "autofix/" in _branches(repo)
    assert proposal["test_result"]["passed"] is True
    assert proposal["verification"]["static_analysis_passed"] is True
    assert proposal["verification"]["independent_verification"] == "PENDING"


def test_failing_tests_roll_back_automatically(repo):
    engine = _engine(repo)
    proposal = engine.propose("FIND-1", "sample.py", test_command=_failing_tests())

    assert proposal["status"] == "ROLLED_BACK"
    assert proposal["test_result"]["passed"] is False
    assert "yaml.load(raw)" in (repo / "sample.py").read_text(encoding="utf-8")
    assert "autofix/" not in _branches(repo)


def test_path_escape_is_refused(repo):
    engine = _engine(repo)
    proposal = engine.propose("FIND-1", "../../outside.py")
    assert proposal["status"] == "REFUSED"
    assert "escapes" in proposal["error"].lower() or "not found" in proposal["error"].lower()


def test_false_positive_finding_is_refused(repo):
    engine = _engine(repo, lifecycle="FALSE_POSITIVE")
    proposal = engine.propose("FIND-1", "sample.py")
    assert proposal["status"] == "REFUSED"
    assert "FALSE_POSITIVE" in proposal["error"]


def test_unknown_finding_is_refused(repo):
    engine = AutoFixEngine(repo_root=repo, finding_lookup=lambda fid: None, store=None)
    proposal = engine.propose("FIND-MISSING", "sample.py")
    assert proposal["status"] == "REFUSED"


def test_dirty_working_tree_is_refused(repo):
    (repo / "sample.py").write_text(VULNERABLE_SOURCE + "\n# local edit\n", encoding="utf-8")
    engine = _engine(repo)
    proposal = engine.propose("FIND-1", "sample.py")
    assert proposal["status"] == "REFUSED"
    assert "not clean" in proposal["error"]


def test_no_supported_rule_reports_honestly(repo):
    (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "clean file")
    engine = _engine(repo)
    proposal = engine.propose("FIND-1", "clean.py")
    assert proposal["status"] == "NO_PATCH_AVAILABLE"


def test_approve_and_rollback_lifecycle(repo):
    engine = _engine(repo)
    proposal = engine.propose("FIND-1", "sample.py", test_command=_passing_tests())
    pid = proposal["id"]

    approved = engine.approve(pid, "Lead Reviewer")
    assert approved["status"] == "APPROVED"
    assert approved["approved_by"] == "Lead Reviewer"

    rolled = engine.rollback(pid)
    assert rolled["status"] == "ROLLED_BACK"
    assert "autofix/" not in _branches(repo)
    assert "yaml.load(raw)" in (repo / "sample.py").read_text(encoding="utf-8")

    with pytest.raises(AutoFixError):
        engine.approve(pid, "Lead Reviewer")


def test_api_reports_unknown_proposal():
    client = TestClient(app)
    assert client.get("/api/auto-fix/proposals/patch_missing").status_code == 404
    assert client.post("/api/auto-fix/proposals/patch_missing/rollback").status_code == 404
