"""
Tests for the authorized OSINT (Google dork) query builder.

The builder must only produce reviewable queries: no network access, no
operator injection and no third-party targeting.
"""

import pytest
from fastapi.testclient import TestClient

from core.osint_dork_builder import (
    DORK_TEMPLATES,
    DorkError,
    GoogleDorkBuilder,
)
from web.server import app

client = TestClient(app)


@pytest.fixture()
def builder():
    return GoogleDorkBuilder()


def test_domain_normalization(builder):
    assert builder.normalize_domain("Example.COM.") == "example.com"
    assert builder.normalize_domain("https://sub.example.com/path") == "sub.example.com"
    for bad in ("", "not a domain", "example", "http://", "-bad.example.com"):
        with pytest.raises(DorkError):
            builder.normalize_domain(bad)


def test_template_query_targets_only_the_authorized_domain(builder):
    result = builder.build("example.com", template_id="login_panels")
    assert result["query"].startswith("site:example.com")
    assert "inurl:login" in result["query"]
    assert result["search_url"].startswith("https://www.google.com/search?q=")
    assert result["template_id"] == "login_panels"
    assert set(DORK_TEMPLATES) >= {"login_panels", "public_documents", "directory_listing"}


def test_custom_query_and_filetype(builder):
    result = builder.build(
        "example.com", exact_phrase="confidential plan", filetype="PDF", inurl="uploads"
    )
    assert result["query"] == 'site:example.com "confidential plan" filetype:pdf inurl:uploads'


def test_unsupported_filetype_rejected(builder):
    with pytest.raises(DorkError):
        builder.build("example.com", filetype="exe")


def test_operator_values_cannot_inject_operators(builder):
    with pytest.raises(DorkError):
        builder.build("example.com", intitle='admin"\nOR site:evil.example')
    # A harmless colon stays allowed.
    result = builder.build("example.com", exact_phrase="ratio 10:30")
    assert '"ratio 10:30"' in result["query"]


def test_extra_operator_is_allowlisted(builder):
    result = builder.build("example.com", extra_operator="filename:backup")
    assert "filename:backup" in result["query"]
    with pytest.raises(DorkError):
        builder.build("example.com", extra_operator="site:evil.example")


def test_history_is_recorded(builder):
    domain = "dork-history-test.example.com"
    builder.build(domain, template_id="directory_listing")
    builder.build(domain, filetype="pdf")
    queries = [entry["query"] for entry in builder.history(limit=50)]
    assert f"site:{domain} intitle:\"index of\"" in queries
    assert f"site:{domain} filetype:pdf" in queries


def test_api_endpoints():
    templates = client.get("/api/osint/dork/templates")
    assert templates.status_code == 200
    assert any(t["id"] == "login_panels" for t in templates.json()["templates"])

    built = client.post(
        "/api/osint/dork/build",
        json={"domain": "example.com", "template_id": "public_documents"},
    )
    assert built.status_code == 200
    assert built.json()["query"].startswith("site:example.com")

    invalid = client.post("/api/osint/dork/build", json={"domain": "not a domain"})
    assert invalid.status_code == 400

    history = client.get("/api/osint/dork/history?limit=5")
    assert history.status_code == 200
    assert history.json()["total"] >= 1
