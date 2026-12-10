"""
Tests for end-to-end pipeline verification: real DB round-trip, persistence
tables, handler resolution and honest UNAVAILABLE verdicts.
"""

from fastapi.testclient import TestClient

from core.pipeline_verification import PipelineVerifier
from web.server import app

client = TestClient(app)


def test_database_roundtrip_is_real():
    result = PipelineVerifier.verify_database_roundtrip()
    assert result["ok"] is True
    assert result["write"] and result["read"] and result["cleanup"]


def test_persistence_tables_exist():
    result = PipelineVerifier.verify_persistence_tables()
    assert result["ok"] is True
    assert result["missing"] == []


def test_tools_have_resolved_handlers():
    tools = PipelineVerifier.verify_tools()
    assert len(tools) >= 15
    assert all(t["handler_resolved"] for t in tools), [t for t in tools if not t["handler_resolved"]]
    for tool in tools:
        assert tool["verdict"] in ("PASS", "UNAVAILABLE")


def test_api_route_matching_is_derived_from_real_routes():
    routes = [{"method": "GET", "path": "/api/tools/registry/{tool_id}"}]
    tools = PipelineVerifier.verify_tools(routes)
    # No fabricated match: only a route that really contains a tool id matches.
    assert all(t["api_route"] is None or t["tool_id"].lower() in t["api_route"].lower() for t in tools)


def test_verification_endpoint():
    response = client.get("/api/verification/pipeline")
    assert response.status_code == 200
    data = response.json()
    assert data["overall"] in ("PASS", "FAIL")
    assert data["database"]["ok"] is True
    assert data["summary"]["total_tools"] >= 15

    database = client.get("/api/verification/database")
    assert database.status_code == 200
    assert database.json()["roundtrip"]["ok"] is True
