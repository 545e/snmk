"""Contract tests for assigning tasks to registered agents."""

import asyncio
from unittest.mock import patch

from fastapi.testclient import TestClient

from core.agent_registry import agent_registry
from web.server import app

client = TestClient(app)


def test_dispatch_task_enforces_its_timeout():
    """An overrunning agent must be reported TIMED_OUT, not COMPLETED."""
    agent_id = agent_registry.list_manifests()[0].id

    async def slow_dispatch(**kwargs):
        await asyncio.sleep(30)
        return {"status": "COMPLETED"}

    with patch.object(agent_registry, "dispatch_agent_by_id", slow_dispatch):
        result = asyncio.run(agent_registry.dispatch_task(agent_id, "slow task", timeout_sec=5))

    assert result["status"] == "TIMED_OUT"
    assert "budget" in result["error_message"]


def test_dispatch_api_preserves_refused_status():
    """A REFUSED result must not be relabelled COMPLETED by the API layer."""
    agent_id = agent_registry.list_manifests()[0].id

    async def refused(**kwargs):
        return {"status": "REFUSED", "error_message": "Scope refusal", "outputs": {}}

    with patch.object(agent_registry, "dispatch_agent_by_id", refused):
        response = client.post(f"/api/agents/{agent_id}/task", json={"title": "probe"})

    assert response.status_code == 200
    assert response.json()["status"] == "REFUSED"


def test_only_one_agent_router_is_registered():
    """The duplicate modular agent router was consolidated away."""
    from pathlib import Path

    assert not (Path(__file__).resolve().parent.parent / "web" / "api" / "agents.py").exists()


def test_enterprise_dispatch_reports_timeout_as_504():
    agent_id = agent_registry.list_manifests()[0].id

    async def slow(**kwargs):
        await asyncio.sleep(30)
        return {"status": "COMPLETED"}

    with patch.object(agent_registry, "dispatch_agent_by_id", slow):
        response = client.post(
            f"/api/agents/{agent_id}/task",
            json={"title": "slow", "timeout_sec": 5},
        )

    assert response.status_code == 504


def test_ui_does_not_always_claim_success():
    from pathlib import Path

    app_js = (Path(__file__).resolve().parent.parent / "web" / "static" / "app.js").read_text(encoding="utf-8")
    segment = app_js[app_js.index("async function submitAgentTaskExecution"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "const succeeded = status === 'COMPLETED'" in segment
    assert "Task ${escapeHtml(status)}" in segment
