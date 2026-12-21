"""Render the shipped MAP assets without contacting any external service."""
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


STATIC = Path(__file__).resolve().parents[1] / "web" / "static"


def test_offline_map_consent_and_recovery():
    external = []
    errors = []

    def serve(route):
        url = urlsplit(route.request.url)
        if url.hostname != "localhost":
            external.append(url.hostname)
            route.abort()
        elif url.path == "/":
            route.fulfill(content_type="text/html", body="""
                <link rel="stylesheet" href="/static/vendor/leaflet/leaflet.css">
                <span id="currentBreadcrumb">Projects</span>
                <main class="active"><div id="legacy"></div></main>
                <script src="/static/vendor/leaflet/leaflet.js"></script>
                <script src="/static/map-basemap.js"></script>
                <script type="module">
                  import {mount} from '/static/map-workspace.js';
                  mount(document.querySelector('main'), document.querySelector('#legacy'), async () => {});
                </script>""")
        else:
            asset = (STATIC / url.path.removeprefix("/static/")).resolve()
            if asset.is_relative_to(STATIC) and asset.is_file():
                route.fulfill(path=asset)
            else:
                route.fulfill(status=404)

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 850})
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.route("**/*", serve)
        page.goto("http://localhost/?mapMode=coordinates#/map")
        expect(page.locator("#currentBreadcrumb")).to_have_text("MAP / Coordinates")
        page.wait_for_function("document.querySelector('img.snmk-world')?.naturalWidth > 0")
        page.wait_for_function("document.querySelector('img.snmk-world').getBoundingClientRect().width > 400")
        assert page.locator("img.snmk-world").bounding_box()["width"] > 400
        page.get_by_label("Latitude").fill("0")
        page.get_by_label("Longitude").fill("0")
        page.get_by_role("button", name="Preview", exact=True).click()
        expect(page.locator("#smMap .leaflet-interactive")).to_be_visible()
        assert not external
        page.locator("#smTiles").click()
        expect(page.locator("#smTiles")).to_have_text("Retry street tiles")
        assert set(external) == {"tile.openstreetmap.org"}
        expect(page.locator("img.snmk-world")).to_be_visible()
        page.get_by_role("button", name="Clear", exact=True).click()
        expect(page.locator("#smCopy")).to_be_hidden()
        expect(page.locator("#smMap .leaflet-interactive")).to_have_count(0)
        page.set_viewport_size({"width": 375, "height": 760})
        page.locator('nav button[data-mode="2"]').click()
        expect(page.locator("#smMap img.snmk-world")).to_be_visible()
        expect(page.locator("#currentBreadcrumb")).to_have_text("MAP / GPS Location")
        page.context.set_geolocation({"latitude": 12.25, "longitude": 73.75})
        page.context.grant_permissions(["geolocation"], origin="http://localhost")
        page.evaluate("window.switchMapTab = () => {}")
        page.locator("nav summary").click()
        page.locator('nav button[data-mode="9"]').click()
        group = page.get_by_role("group", name="MAP shortcuts")
        group.get_by_role("button", name="My location").click()
        expect(page.locator("#smCopy")).to_be_hidden()
        page.get_by_role("button", name="Use My Location").click()
        expect(page.locator("#smPanel output")).to_contain_text("12.25")
        expect(page.locator("#smMap .leaflet-interactive").first).to_be_visible()
        page.locator("nav summary").click()
        page.locator('nav button[data-mode="9"]').click()
        group.get_by_role("button", name="Shared coordinates").click()
        expect(page.get_by_label("Latitude")).to_be_visible()
        expect(page.locator("#smCopy")).to_be_hidden()
        assert not errors
        browser.close()
