"""Isolated dashboard regression checks using a synthetic local origin."""
import os
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "web" / "static"


def test_integration_dashboard(tmp_path):
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as playwright:
        binary = os.getenv("SNMK_TEST_CHROMIUM") or playwright.chromium.executable_path
        if not Path(binary).exists():
            pytest.skip("Chromium missing")
        browser = playwright.chromium.launch(executable_path=binary)
        page = browser.new_page(viewport={"width": 360, "height": 860})
        page.set_default_timeout(3500)
        calls = []
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))

        def serve(route):
            name = route.request.url.split("/")[-1]
            if not name:
                return route.fulfill(content_type="text/html", body=(
                    '<main id="viewDashboard"><div class="swa-soc-kpi-grid"></div></main>'
                    '<link rel="stylesheet" href="map-v4.css">'
                    '<script>window.apiFetch=window.fetch.bind(window)</script>'
                    '<script src="map-v4.js"></script><script src="map-v4-panels.js"></script>'
                ))
            if name in ("map-v4.js", "map-v4-panels.js", "map-v4.css", "integration-dashboard.js"):
                return route.fulfill(path=STATIC / name)
            calls.append(name)
            if name == "providers":
                return route.fulfill(json={"providers": [
                    {"name": "=Test", "state": "CONFIGURED", "category": "map", "reason": "secret"},
                    {"name": "Terrain", "state": "DISABLED", "category": "map"},
                ]})
            if name == "health":
                return route.fulfill(json={"database_ok": True, "observations_count": 2})
            return route.fulfill(status=503, json={})

        page.route("**/*", serve)
        page.goto("https://local.test/")
        assert not calls
        page.click("#snmk46 > summary")
        page.wait_for_selector("tbody td")
        assert page.locator("#snmk46 svg[aria-hidden=true]").count() == 4
        assert page.locator("[data-refresh]").evaluate(
            "btn => getComputedStyle(btn.parentElement).display"
        ) == "flex"
        assert "Email" in page.inner_text("[data-error]")
        assert "Available" in page.inner_text("[data-health]")
        page.click('[data-group="Configured"]')
        assert page.locator("tbody tr").count() == 1
        with page.expect_download() as event:
            page.click("[data-export]")
        target = tmp_path / "providers.csv"
        event.value.save_as(target)
        csv = target.read_text()
        assert "'=Test" in csv and "secret" not in csv and "Terrain" not in csv
        page.click('[data-group=""]')
        page.fill("[data-search]", "terrain")
        assert page.locator("tbody tr").count() == 1
        page.fill("[data-search]", "")
        page.click('[data-sort="name"]')
        assert page.locator("tbody td").first.inner_text() == "Terrain"
        page.click("#snmk46 details summary")
        page.fill("[data-from]", "0,0")
        page.fill("[data-to]", "0,1")
        page.get_by_role("button", name="Measure").click()
        assert "90°" in page.inner_text("[data-distance]")
        assert sorted(calls) == ["health", "providers", "status"]
        page.fill("[data-from]", "0,0")
        page.fill("[data-to]", "1,0")
        page.get_by_role("button", name="Measure").click()
        assert "bearing 0°" in page.inner_text("[data-distance]")
        axe = STATIC.parents[1] / "frontend/node_modules/axe-core/axe.min.js"
        if axe.exists():
            page.add_script_tag(path=axe)
        for width, theme in [(320, "dark"), (1280, "light")]:
            page.set_viewport_size({"width": width, "height": 900})
            page.evaluate("t => document.documentElement.dataset.theme=t", theme)
            assert page.evaluate("document.body.scrollWidth <= innerWidth")
            if axe.exists():
                violations = page.evaluate("""async () => {
                    const report = await axe.run(document.querySelector("#snmk46"));
                    return report.violations.map(v => [v.id, v.nodes.map(n => n.target)]);
                }""")
                assert not violations
        assert not errors
        browser.close()


def test_offline_distance_rings():
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as playwright:
        binary = os.getenv("SNMK_TEST_CHROMIUM") or playwright.chromium.executable_path
        if not Path(binary).exists():
            pytest.skip("Chromium missing")
        browser = playwright.chromium.launch(executable_path=binary)
        page = browser.new_page()
        page.set_default_timeout(3000)
        page.set_content('<div id="map" style="height:300px"></div><main></main>')
        for script in ["vendor/leaflet/leaflet.js", "map-v4.js", "map-v4-panels.js"]:
            page.add_script_tag(path=STATIC / script)
        page.evaluate("""() => {
            const {panels, state} = window.SNMKV4;
            const root = document.querySelector("main");
            root.innerHTML = panels.shared.render();
            panels.shared.bind(root);
            state.map = L.map("map").setView([0, 0], 8);
            state.layerGroups.ranges = L.layerGroup().addTo(state.map);
        }""")
        page.fill("#v4ShCombined", "0, 0")
        page.click("main details summary")
        page.click("#v46Draw")
        radii = "SNMKV4.state.layerGroups.ranges.getLayers().map(layer => layer.getRadius())"
        assert page.evaluate(radii) == [1000, 2000, 3000]
        page.select_option("#v46Spacing", "100")
        page.click("#v46Draw")
        assert page.evaluate(radii) == [100, 200, 300]
        page.click("#v46Erase")
        assert page.evaluate(radii) == []
        browser.close()
