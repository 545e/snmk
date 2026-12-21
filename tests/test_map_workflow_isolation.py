"""Regression guards for MAP workflow isolation.

Mobile Number and Email must stay first, key-free and independent from the
network, location, directory, Telegram and breach workflows.
"""
import re
from pathlib import Path

from bs4 import BeautifulSoup
from starlette.testclient import TestClient

from web.server import app

client = TestClient(app)
STATIC = Path(__file__).resolve().parent.parent / "web" / "static"


def test_mobile_tab_is_first_active_and_email_is_second():
    soup = BeautifulSoup((STATIC / "index.html").read_text(encoding="utf-8"), "html.parser")
    buttons = soup.select(".map-tabs-nav .map-tab-btn")
    assert buttons[0].get("id") == "tabBtn_mobile"
    assert "active" in buttons[0].get("class", [])
    assert buttons[0].get("aria-selected") == "true"
    assert buttons[1].get("id") == "tabBtn_email"
    assert "active" in soup.select_one("#tabPane_mobile").get("class", [])
    assert "active" not in soup.select_one("#tabPane_overview").get("class", [])


def test_mobile_pane_has_no_map_no_location_controls_and_no_all_permitted_mode():
    soup = BeautifulSoup((STATIC / "index.html").read_text(encoding="utf-8"), "html.parser")
    pane = soup.select_one("#tabPane_mobile")
    text = pane.get_text(" ", strip=True)
    assert "All Permitted Information" not in text
    assert pane.select_one("#mmMap") is None
    assert pane.select_one("#mmGeoInfo") is None
    assert pane.select_one("#mmInfoMode") is None
    assert "Analyze Number" in text
    assert "Clear" in text


def test_mm_analyze_calls_only_local_validation():
    source = (STATIC / "mobile_intel_map.js").read_text(encoding="utf-8")
    start = source.index("window.mmAnalyze")
    end = source.index("function mmInvalidateResults", start)
    body = source[start:end]
    assert "/api/map/mobile/validate" in body
    for forbidden in ("mmInitMap", "mmShowCountry", "navigator.geolocation",
                      "/api/map/location", "/api/map/contacts",
                      "authorized-record", "/api/network/", "breach", "telegram", "osint"):
        assert forbidden not in body, forbidden


def test_mobile_validate_is_local_no_store_and_exposes_no_provider_data():
    response = client.post("/api/map/mobile/validate", json={"number": "+91 98765 43210", "region": "IN"})
    assert response.status_code == 200
    assert response.headers.get("cache-control", "").startswith("no-store")
    body = response.json()
    assert body["valid"] is True
    assert body["iso_country"] == "IN"
    assert "providers" not in body
    assert "latitude" not in body and "longitude" not in body
