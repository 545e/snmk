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


def test_network_strip_returns_to_phone_and_email_after_module_retry():
    index = (STATIC / "index.html").read_text(encoding="utf-8")
    strip = index.split('<div class="map-tabs-nav">', 1)[1].split("</div>", 1)[0]
    requests = []

    def serve(route):
        url = urlsplit(route.request.url)
        if url.hostname != "localhost":
            route.abort()
        elif url.path == "/":
            route.fulfill(content_type="text/html", body=f"""
                <link rel="stylesheet" href="/static/map.css">
                <main id="viewMap" class="active">
                  <div class="map-workspace"><div class="map-tabs-nav">{strip}</div></div>
                </main>
                <script src="/static/map.js"></script>
                <script>
                  window.apiFetch = async (path) => fetch(path);
                  initMapView();
                </script>""")
        elif url.path == "/static/map-workspace.js" and "retry=" not in url.query:
            route.abort()
        elif url.path.startswith("/api/phone/workspace/"):
            requests.append(url.path.rsplit("/", 1)[-1])
            route.fulfill(json={"IN": "91"} if requests[-1] == "regions" else
                          {"masked": "redacted", "checked": 0, "status": "valid"})
        else:
            asset = (STATIC / url.path.removeprefix("/static/")).resolve()
            if asset.is_relative_to(STATIC) and asset.is_file():
                route.fulfill(path=asset)
            else:
                route.fulfill(status=404)

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.set_default_timeout(7000)
        page.route("**/*", serve)
        page.goto("http://localhost/#/map")
        expect(page.get_by_role("alert")).to_contain_text("Retry MAP")
        buttons = page.locator(".map-tabs-nav button")
        expect(buttons.nth(0)).to_have_text("Mobile Number")
        expect(buttons.nth(1)).to_have_text("Email")
        buttons.nth(1).click()
        expect(page.get_by_role("alert")).to_have_count(0)
        email = page.get_by_label("Email", exact=True)
        expect(email).to_be_focused()
        email.fill("test@example.invalid")
        page.get_by_role("button", name="Analyze Email").click()
        expect(page.locator("#smPanel output")).to_contain_text("redacted")
        page.locator("#snmkMap summary").click()
        page.locator('nav button[data-mode="9"]').click()
        buttons.nth(0).click()
        number = page.get_by_label("Mobile number", exact=True)
        expect(number).to_be_focused()
        expect(number).to_have_value("")
        number.fill("+12025550123")
        page.get_by_role("button", name="Analyze Number").click()
        expect(page.locator("#smState")).to_have_text("redacted")
        assert "mobile" in requests and "email" in requests
        browser.close()


def test_network_streets_and_visible_location_actions():
    requests = []
    errors = []

    def serve(route):
        url = urlsplit(route.request.url)
        if url.hostname == "tile.openstreetmap.org":
            requests.append(url.path)
            if len(requests) == 1:
                route.abort()
            else:
                route.fulfill(content_type="image/svg+xml", body=(
                    '<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256">'
                    '<rect width="256" height="256" fill="green"/></svg>'))
        elif url.hostname != "localhost":
            route.abort()
        elif url.path == "/":
            route.fulfill(content_type="text/html", body="""
                <link rel="stylesheet" href="/static/vendor/leaflet/leaflet.css">
                <main class="active"><div id="legacy">
                <div id="mapLeafletContainer" style="height:360px"></div>
                <div><button id="streets"></button><span id="note"></span></div>
                </div></main>
                <script src="/static/vendor/leaflet/leaflet.js"></script>
                <script src="/static/map-basemap.js"></script>
                <script type="module">
                  import {mount} from '/static/map-workspace.js';
                  window.switchMapTab = () => {};
                  let map;
                  mount(document.querySelector("main"), document.querySelector("#legacy"), async () => {
                    map ??= window.snmkBaseMap(document.querySelector("#mapLeafletContainer"),
                      document.querySelector("#streets"), document.querySelector("#note"));
                    map.setView([12, 74], 6, {animate:false});
                  });
                </script>""")
        else:
            asset = (STATIC / url.path.removeprefix("/static/")).resolve()
            if asset.is_relative_to(STATIC) and asset.is_file():
                route.fulfill(path=asset)
            else:
                route.fulfill(status=404)

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 390, "height": 844})
        page.set_default_timeout(8000)
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.route("**/*", serve)
        page.goto("http://localhost/?mapMode=network-overview#/map")
        group = page.get_by_role("group", name="MAP shortcuts")
        for title in ("My Location", "Shared Coordinates"):
            expect(group.get_by_role("button", name=title)).to_be_in_viewport()
        expect(page.locator("#streets")).to_have_text("Show street map")
        assert not requests
        page.locator("#streets").click()
        expect(page.locator("#note")).to_contain_text("Some street tiles")
        assert len(requests) > 1
        page.reload()
        expect(page.locator("#note")).to_contain_text("Street map active")
        expect(page.locator(".leaflet-tile-loaded").first).to_be_visible()
        page.locator("#streets").click()
        page.reload()
        expect(page.locator("#streets")).to_have_text("Show street map")
        group.get_by_role("button", name="Shared Coordinates").click()
        page.get_by_label("Latitude").fill("12.5")
        page.get_by_label("Longitude").fill("74.5")
        page.get_by_role("button", name="Preview", exact=True).click()
        expect(page.locator("#smPanel output")).to_contain_text("12.5, 74.5")
        assert not errors
        browser.close()
