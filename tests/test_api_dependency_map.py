"""Tests for the frontend -> backend API dependency map analyzer."""

from core.api_dependency_map import (
    build_dependency_map,
    normalize_call,
    path_matches,
    render_markdown,
)


def test_normalize_call_turns_templates_into_placeholders():
    assert normalize_call("/api/scans/${id}/ports?limit=5") == "/api/scans/{}/ports"
    assert normalize_call("api/agents/") == "/api/agents"
    assert normalize_call("/") == "/"
    # A glued template expression is a query suffix, not a path segment.
    assert normalize_call("/api/evidence${query}") == "/api/evidence"
    assert normalize_call("/api/scans/${id}") == "/api/scans/{}"


def test_path_matches_route_templates():
    assert path_matches("/api/scans/{scan_id}", "/api/scans/abc")
    assert path_matches("/api/scans/{scan_id}/ports", "/api/scans/{}/ports")
    assert not path_matches("/api/scans/{scan_id}", "/api/scans")
    assert not path_matches("/api/scans/{scan_id}", "/api/scans/abc/ports")
    assert not path_matches("/api/agents/summary", "/api/agents/detail")


def test_dependency_map_reports_broken_and_uncalled():
    calls = [
        {"file": "app.js", "line": 1, "raw": "/api/scans", "path": "/api/scans"},
        {"file": "app.js", "line": 2, "raw": "/api/missing", "path": "/api/missing"},
    ]
    routes = [
        {"method": "GET", "path": "/api/scans", "handler": "web.server.list_scans"},
        {"method": "POST", "path": "/api/scans", "handler": "web.server.create_scan"},
        {"method": "GET", "path": "/api/unused", "handler": "web.server.unused"},
    ]
    result = build_dependency_map(calls, routes)
    assert result["summary"]["broken_calls"] == 1
    assert result["broken_calls"][0]["raw"] == "/api/missing"
    assert result["summary"]["matched_calls"] == 1
    assert "GET /api/unused" in result["routes_without_frontend_caller"]
    assert "POST /api/scans" in result["routes_without_frontend_caller"]


def test_markdown_renders_summary():
    result = build_dependency_map(
        [{"file": "app.js", "line": 1, "raw": "/api/scans", "path": "/api/scans"}],
        [{"method": "GET", "path": "/api/scans", "handler": "web.server.list_scans"}],
    )
    markdown = render_markdown(result)
    assert "# SNMK API Dependency Map" in markdown
    assert "Broken calls" in markdown
    assert "app.js:1" in markdown
