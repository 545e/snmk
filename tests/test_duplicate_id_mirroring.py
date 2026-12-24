"""Mirrored templates must not emit duplicate element IDs.

renderSubdomains() and loadDefenses() inject the same HTML into two
containers. Without per-container ID suffixes the page carried duplicate
IDs (Chrome DevTools: "Duplicate form field id"), and copy buttons could
read from the wrong container.
"""

from pathlib import Path

APP_JS = Path(__file__).resolve().parent.parent / "web" / "static" / "app.js"


def test_subdomain_template_ids_are_suffixed_per_container():
    src = APP_JS.read_text(encoding="utf-8")
    assert 'id="subdomainFilterInput${i}"' in src
    assert 'id="subdomainsListWrapper${i}"' in src


def test_defense_rule_ids_are_suffixed_per_container():
    src = APP_JS.read_text(encoding="utf-8")
    assert "'waf_rule_', 'ids_rule_', 'siem_rule_', 'srv_rule_'" in src
    # End-suffix form: a prefix-side container index would collide
    # (container1/rule0 == container0/rule1, both "waf_rule_1_0").
    assert '_c${i}' in src


def test_meta_capable_tags_present():
    html = (
        Path(__file__).resolve().parent.parent / "web" / "static" / "index.html"
    ).read_text(encoding="utf-8")
    assert '<meta name="mobile-web-app-capable" content="yes">' in html
