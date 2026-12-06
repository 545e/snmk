import asyncio

from core.agent_registry import agent_registry


def _expected_agent_count() -> int:
    """The number of registered agents, derived from the registry.

    The agent catalogue is a living thing: the MAP / network-intelligence
    tier added 9 agents without updating the previously hard-coded "85"
    literal, which made this test fail for the wrong reason (a stale
    constant) rather than for the reason it exists (agents do not execute).
    """
    return agent_registry.get_summary()["total_discovered"]


def test_all_registered_agents_execute_and_complete():
    """Verify that every registered cybersecurity agent across every
    operational tier is dispatched and completes."""
    expected = _expected_agent_count()
    res = asyncio.run(agent_registry.execute_all_85_agents(
        scan_id="test_ci_all_agents",
        target="http://127.0.0.1:8000"
    ))

    assert res["total_agents"] == expected
    assert (
        res["successful_agents"]
        + res["failed_agents"]
        + res["not_implemented_agents"]
        + res["refused_agents"]
        + res["timed_out_agents"]
        == expected
    )
    assert res["not_executable_agents"] == 0
    # Engines that require external tooling/credentials may legitimately be
    # unavailable on a given host. They must be reported as FAILED, never as
    # COMPLETED with a swallowed *_note.
    known_unavailable = {"amass_engine", "swa_orchestrator"}
    failed = [
        (a.get("id"), a.get("status"), a.get("detail"))
        for tier in res.get("tiers", {}).values()
        for a in tier.get("agents", [])
        if a.get("status") == "FAILED"
    ]
    unexpected = [item for item in failed if item[0] not in known_unavailable]
    assert not unexpected, f"unexpected agent failures: {unexpected}"
    assert res["status"] in ("COMPLETED", "DEGRADED")

    tiers = res["tiers"]
    assert len(tiers) >= 5
    for tier_name, tier_info in tiers.items():
        assert tier_info["status"] in ("COMPLETED", "DEGRADED", "PARTIAL", "REGISTERED_ONLY"), f"Tier {tier_name} did not complete: {tier_info}"
        assert tier_info["count"] > 0


def test_agent_dispatch_reports_refused_scope_instead_of_success():
    """Agent dispatch must never stamp a scope refusal as COMPLETED."""
    result = asyncio.run(agent_registry.dispatch_agent_by_id(
        agent_id_or_role="scope_enforcement_policy",
        inputs={"target": "http://169.254.169.254/latest/meta-data/"},
    ))
    assert result is not None
    assert result["status"] == "REFUSED"
    assert result["outputs"]["scope_verdict"] == "REFUSED"


def test_tier_breakdown_matches_registry():
    """The tier buckets reported by a dispatch must cover every agent."""
    expected = _expected_agent_count()
    res = asyncio.run(agent_registry.execute_all_85_agents(
        scan_id="test_ci_tier_breakdown",
        target="http://127.0.0.1:8000"
    ))
    assert sum(t["count"] for t in res["tiers"].values()) == expected
