"""
Real-browser verification of the SNMK dashboard port inventory.

Executes the actual JavaScript functions shipped in web/static/app.js inside
headless Chromium (Playwright) against the same fixture data used by the
five-stage pipeline tests. No live scan or network target is involved.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.nmap_scan_engine import parse_nmap_xml
from tests.test_nmap_pipeline import DISCOVERY_XML

pytest.importorskip("playwright.sync_api")

APP_JS = Path(__file__).resolve().parent.parent / "web" / "static" / "app.js"


def _extract_function(source: str, name: str) -> str:
    start = source.index(f"function {name}(")
    end = source.index("\n}\n", start) + 3
    return source[start:end]


def _browser_script() -> str:
    source = APP_JS.read_text(encoding="utf-8")
    names = [
        "escH", "atSetBody", "atSetBadge", "atNormalizePortRows",
        "atMountPortInventory", "atRenderRecon",
    ]
    return "\n\n".join(_extract_function(source, name) for name in names)


@pytest.fixture(scope="module")
def chromium_page():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        page.set_content("<html><body><div id='atBody_recon'></div></body></html>")
        page.add_script_tag(content=_browser_script())
        yield page
        browser.close()


def test_browser_renders_every_port(chromium_page):
    parsed = parse_nmap_xml(DISCOVERY_XML)
    recon = {
        "target": "http://192.168.56.10",
        "ip_addresses": ["192.168.56.10"],
        "subdomains": [],
        "open_ports": parsed.ports,
        "technologies": [],
        "ssl_info": None,
    }
    chromium_page.evaluate("recon => atRenderRecon(recon)", recon)

    rows = chromium_page.locator("table.at-port-table tbody tr")
    assert rows.count() == 6  # seven XML observations minus one duplicate
    body = chromium_page.locator("#atBody_recon").inner_text()
    assert "[object Object]" not in body
    for needle in ("21", "22", "80", "443", "8080", "53"):
        assert needle in body
    assert body.count("open") >= 4  # three confirmed-open TCP + one open|filtered token
    assert "closed" in body and "filtered" in body
    assert chromium_page.locator("button.at-port-export").count() == 1
    assert chromium_page.locator("input.at-port-search").count() == 1
    assert chromium_page.locator("select").count() == 4


def test_browser_filters_and_pagination(chromium_page):
    parsed = parse_nmap_xml(DISCOVERY_XML)
    recon = {"target": "http://192.168.56.10", "ip_addresses": [], "subdomains": [],
             "open_ports": parsed.ports, "technologies": [], "ssl_info": None}
    chromium_page.evaluate("recon => atRenderRecon(recon)", recon)

    chromium_page.locator("input.at-port-search").fill("22")
    assert chromium_page.locator("table.at-port-table tbody tr").count() == 1
    assert "22" in chromium_page.locator("table.at-port-table tbody").inner_text()

    chromium_page.locator("input.at-port-search").fill("")
    selects = chromium_page.locator("select")
    selects.nth(0).select_option("udp")  # Protocol
    assert chromium_page.locator("table.at-port-table tbody tr").count() == 1
    assert "open|filtered" in chromium_page.locator("table.at-port-table tbody").inner_text()

    selects.nth(0).select_option("tcp")
    selects.nth(1).select_option("closed")  # State
    assert chromium_page.locator("table.at-port-table tbody tr").count() == 1
    assert "443" in chromium_page.locator("table.at-port-table tbody").inner_text()

    selects.nth(1).select_option("")  # clear state
    selects.nth(0).select_option("")  # clear protocol
    selects.nth(3).select_option("10")  # Rows per page -> explicit pagination
    assert chromium_page.locator("table.at-port-table tbody tr").count() == 6
    assert "of 6 ports" in chromium_page.locator(".at-port-summary").inner_text()
