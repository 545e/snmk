"""Exercise MAP contact navigation in Chromium with a simulated SNMK API."""
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


STATIC = Path(__file__).resolve().parents[1] / "web" / "static"


def test_contact_shortcuts():
    posts = []
    errors = []

    def serve(route):
        url = urlsplit(route.request.url)
        if url.hostname != "localhost":
            route.abort()
        elif url.path == "/":
            route.fulfill(content_type="text/html", body="""
                <meta charset="utf-8">
                <link rel="stylesheet" href="/static/map.css">
                <main id="viewMap" class="active">
                  <div class="map-workspace"><div>
                    <button class="map-tab-btn">Network Overview</button>
                  </div>
                    <div class="map-tab-pane" id="overview"><div id="mapLeafletContainer"></div></div>
                    <div class="map-tab-pane" id="geolocation"></div>
                  </div>
                </main>
                <script type="module">
                  import {mount} from '/static/map-workspace.js';
                  window.apiFetch = (url, options) => fetch(url, options);
                  window.switchMapTab = name => {
                    document.querySelectorAll('.map-tab-pane').forEach(pane =>
                      pane.classList.toggle('active', pane.id === name));
                  };
                  const view = document.querySelector('main');
                  mount(view, view.firstElementChild, async () => {});
                </script>""")
        elif url.path in ("/static/map.css", "/static/map-workspace.css",
                          "/static/map-workspace.js"):
            route.fulfill(path=STATIC / Path(url.path).name)
        elif url.path == "/api/phone/workspace/regions":
            route.fulfill(json={"IN": "91"})
        elif route.request.method == "POST":
            posts.append((url.path, route.request.post_data_json))
            route.fulfill(json={"masked": "MASKED", "domain": "example.com",
                                "ascii": "example.com"})
        else:
            route.fulfill(status=404)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", serve)
        for width in (390, 1440):
            page.set_viewport_size({"width": width, "height": 800})
            for label, endpoint, field, value, result in (
                ("Phone", "mobile", "number", "+12025550123", "#smState"),
                ("Email", "email", "address", "test@example.com", "output"),
            ):
                page.goto("http://localhost/?mapMode=network-overview#/map")
                group = page.get_by_role("group", name="MAP shortcuts")
                expect(group).to_be_visible()
                page.locator("#snmkMap summary").click()
                page.get_by_role("button", name="Network Geolocation", exact=True).click()
                expect(page.locator("#overview")).to_be_hidden()
                expect(group.get_by_role("button", name="My Location")).to_be_visible()
                expect(group.get_by_role("button", name="Shared Coordinates")).to_be_visible()
                group.get_by_role("button", name=label).click()
                expect(group).to_be_hidden()
                entry = page.locator("#smPanel form input").first
                entry.fill(value)
                page.locator("#smPanel form button.primary").first.click()
                expect(page.locator("#smPanel " + result).first).to_contain_text("MASKED")
                expect(entry).to_have_value("")
                path, body = posts.pop()
                assert path == "/api/phone/workspace/" + endpoint
                assert body[field] == value
                assert not posts
        browser.close()
    assert not errors
