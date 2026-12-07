"""Tests for the static OWASP API Top 10 analyzer."""

import pytest
from fastapi.testclient import TestClient

from core.api_security_analyzer import (
    OWASP_API_TOP10,
    analyze_openapi_spec,
    correlate_with_crawl,
)
from web.server import app

WEAK_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Weak API", "version": "1.0.0"},
    "servers": [{"url": "http://api.example.test"}],
    "paths": {
        "/users/{user_id}": {
            "get": {
                "parameters": [{"in": "path", "name": "user_id"}],
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {"application/json": {"schema": {"properties": {"password": {"type": "string"}}}}},
                    }
                },
            },
            "delete": {"responses": {"204": {"description": "deleted"}}},
        },
        "/admin/config": {
            "post": {"responses": {"200": {"description": "ok"}}},
        },
    },
}

STRONG_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Strong API", "version": "1.0.0"},
    "servers": [{"url": "https://api.example.test"}],
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/items/{item_id}": {
            "get": {
                "parameters": [{"in": "path", "name": "item_id", "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}},
            }
        }
    },
}


def _owasp_set(result):
    return {f["owasp"] for f in result["findings"]}


def test_weak_spec_reports_core_risks():
    result = analyze_openapi_spec(WEAK_SPEC)
    owasp = _owasp_set(result)
    assert "API2:2023" in owasp          # no auth scheme / unauthenticated ops
    assert "API1:2023" in owasp          # object-level endpoint without auth
    assert "API5:2023" in owasp          # admin function without authorization
    assert "API8:2023" in owasp          # http server URL
    assert result["summary"]["unauthenticated_operations"] == 3


def test_parameter_without_schema_and_sensitive_response():
    result = analyze_openapi_spec(WEAK_SPEC)
    titles = [f["title"] for f in result["findings"]]
    assert "Parameter without a schema" in titles
    assert "Response schema may expose sensitive properties" in titles


def test_strong_spec_has_fewer_findings_than_weak():
    weak = analyze_openapi_spec(WEAK_SPEC)
    strong = analyze_openapi_spec(STRONG_SPEC)
    assert strong["summary"]["findings"] < weak["summary"]["findings"]
    assert "API2:2023" not in _owasp_set(strong)
    assert strong["summary"]["security_schemes"] == ["bearerAuth"]


def test_deprecated_operation_is_flagged():
    spec = {
        "openapi": "3.0.0",
        "components": {"securitySchemes": {"k": {"type": "apiKey"}}},
        "security": [{"k": []}],
        "paths": {"/old": {"get": {"deprecated": True, "responses": {}}}},
    }
    result = analyze_openapi_spec(spec)
    assert any(f["owasp"] == "API9:2023" for f in result["findings"])


def test_non_openapi_document_is_rejected():
    with pytest.raises(ValueError):
        analyze_openapi_spec({"hello": "world"})


def test_crawl_correlation_lists_undocumented_endpoints():
    spec = {"openapi": "3.0.0", "paths": {"/api/known": {"get": {}}}}
    crawl = {
        "pages": [
            {"url": "http://127.0.0.1:8000/api/known", "status_code": 200},
            {"url": "http://127.0.0.1:8000/api/shadow/1", "status_code": 200},
        ]
    }
    result = correlate_with_crawl(spec, crawl)
    assert result["undocumented_count"] == 1
    assert "shadow" in result["undocumented_endpoints"][0]["url"]


def test_api_endpoints():
    client = TestClient(app)
    checklist = client.get("/api/api-security/owasp-top10")
    assert checklist.status_code == 200
    assert len(checklist.json()) == len(OWASP_API_TOP10)

    analysis = client.post("/api/api-security/openapi/analyze", json={"spec": WEAK_SPEC})
    assert analysis.status_code == 200
    assert analysis.json()["success"] is True

    invalid = client.post("/api/api-security/openapi/analyze", json={"spec": {"nope": 1}})
    assert invalid.status_code == 422
