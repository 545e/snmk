"""MAP key-free workflows - End-to-End Real Browser Test (Playwright).

Verifies that a fresh MAP visit opens the Mobile Number workflow first without
loading network cards, that number analysis performs exactly one local request
and never touches network, map tile, location, Telegram, breach or directory
APIs, that the separate GPS workspace still works, and that the Email tab is
second and validates locally.

Matches pytest's ``*_test.py`` pattern, so all setup lives in ``main()``.

    python tests/e2e_map_mobile_browser_test.py
"""
import os
import socket
import sys
import tempfile
import threading
import time

PORT = 8781
BASE = f"http://127.0.0.1:{PORT}"


def wait_for_server(timeout=30.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def is_external(url: str) -> bool:
    return not url.startswith(BASE) and not url.startswith("data:") and not url.startswith("blob:")


def main() -> int:
    repo_root = os.getcwd()
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    tmp = tempfile.mkdtemp(prefix="snmk_mapmobile_e2e_")
    os.environ["SNMK_DB_PATH"] = os.path.join(tmp, "mm.db")
    os.environ["HEADLESS"] = "1"
    os.environ["MOBILE_DIRECTORY_ENABLED"] = "true"
    os.environ["CONTACT_LOOKUP_HMAC_KEY"] = "e2e-hmac-key"
    os.environ["LOCATION_SHARING_ENABLED"] = "true"

    import uvicorn
    from playwright.sync_api import sync_playwright
    from web.server import app

    class ServerThread(threading.Thread):
        def __init__(self):
            super().__init__(daemon=True)
            self.server = None

        def run(self):
            self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT, log_level="error"))
            self.server.run()

        def stop(self):
            if self.server:
                self.server.should_exit = True

    server = ServerThread()
    server.start()
    if not wait_for_server():
        print("server failed to start")
        return 1
    failures = 0

    def run(device, label):
        checks = []
        errors = []
        requests = []
        is_mobile = device is not None
        capture = os.environ.get("SNMK_E2E_SCREENSHOTS") == "1"
        if capture:
            os.makedirs(os.path.join("reports", "screenshots"), exist_ok=True)

        def screenshot(name):
            if capture:
                page.screenshot(path=os.path.join("reports", "screenshots", f"{name}-{label}.png"))

        page = None
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx = browser.new_context(
                **(device or {"viewport": {"width": 1440, "height": 900}}),
                geolocation={"latitude": 12.9716, "longitude": 77.5946, "accuracy": 25},
                permissions=["geolocation"],
            )
            page = ctx.new_page()
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("dialog", lambda d: d.accept())
            page.on("request", lambda r: requests.append(r.url))

            # Keep this isolation test focused on MAP. Unrelated dashboard
            # loaders can otherwise occupy the browser's connection pool for a
            # long time and delay the request under test.
            def _route(route):
                url = route.request.url
                if "/api/" in url and "/api/map/" not in url and "/api/client-config.js" not in url:
                    route.abort()
                else:
                    route.continue_()

            page.route("**/api/**", _route)
            page.goto(BASE, wait_until="domcontentloaded")
            page.wait_for_selector("#appSidebar")
            page.wait_for_timeout(800)
            if is_mobile:
                page.locator(".swa-mobile-menu-btn").first.click()
                page.wait_for_timeout(500)
            page.click("#navItemMap")
            page.wait_for_timeout(1500)
            page.wait_for_selector("#mmNumberInput", timeout=20000)

            # 1. Mobile Number is first, active, and no network results flash.
            first_tab = page.evaluate("() => document.querySelector('.map-tabs-nav .map-tab-btn').id")
            checks.append(("mobile tab is first", first_tab == "tabBtn_mobile"))
            checks.append(("mobile tab active by default",
                           page.evaluate("() => document.getElementById('tabBtn_mobile').classList.contains('active')")))
            checks.append(("mobile pane visible",
                           page.evaluate("() => document.getElementById('tabPane_mobile').classList.contains('active')")))
            checks.append(("network cards hidden",
                           page.evaluate("() => getComputedStyle(document.getElementById('mapCardsGrid')).display === 'none'")))
            checks.append(("no tile request on entry", not any("tile.openstreetmap" in u for u in requests)))
            checks.append(("no network API on entry", not any("/api/network/" in u for u in requests)))
            checks.append(("no horizontal overflow",
                           page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1")))

            # 2. Analyze an Indian number: exactly one local validation request.
            requests.clear()
            page.fill("#mmNumberInput", "9876543210")
            page.click("#mmAnalyzeBtn")
            try:
                page.wait_for_function("() => document.getElementById('mmKpiStatus').textContent.includes('Valid')", timeout=30000)
            except Exception:
                print("DEBUG status:", repr(page.inner_text("#mmStatus")))
                print("DEBUG kpi:", repr(page.inner_text("#mmKpiStatus")))
                print("DEBUG requests:", requests[-12:])
                raise
            page.wait_for_timeout(400)
            api_requests = [u for u in requests if "/api/" in u]
            map_requests = [u for u in api_requests if "/api/map/" in u]
            forbidden = ("/api/network/", "/api/map/location", "/api/map/contacts", "/api/map/mobile/authorized-record",
                         "/api/map/mobile/providers", "/api/map/email", "/api/phone/lookup", "breach", "telegram")
            checks.append(("only one phone API call", map_requests == [BASE + "/api/map/mobile/validate"]))
            checks.append(("no cross-workflow call", not any(any(k in u for k in forbidden) for u in api_requests)))
            checks.append(("no external request", not any(is_external(u) for u in requests)))
            checks.append(("country KPI", "India" in page.inner_text("#mmKpiCountry")))
            checks.append(("type KPI", page.inner_text("#mmKpiType") == "mobile"))
            checks.append(("carrier KPI", page.inner_text("#mmKpiCarrier") not in ("", "\u2014")))
            checks.append(("summary rows", page.evaluate("() => document.querySelectorAll('#mmSummary div').length") >= 8))
            checks.append(("limitations shown", "portability" in page.inner_text("#mmQuality").lower() or "does not" in page.inner_text("#mmQuality").lower()))
            checks.append(("no map beside number", page.evaluate("() => document.querySelectorAll('#tabPane_mobile #mmMap').length === 0")))
            checks.append(("no marker beside number", page.evaluate("() => document.querySelectorAll('#tabPane_mobile .leaflet-marker-pane path').length === 0")))
            screenshot("map-mobile")

            # 3. GPS is a separate workspace and does not inherit number state.
            page.click("text=Open GPS Location")
            page.wait_for_timeout(500)
            checks.append(("gps tab active", page.evaluate("() => document.getElementById('tabBtn_geolocation').classList.contains('active')")))
            checks.append(("no number marker in gps", page.evaluate("() => document.querySelectorAll('#mmMap .leaflet-overlay-pane path').length === 0")))
            page.locator("#tabPane_geolocation").get_by_role("button", name="Use My Location").click()
            page.wait_for_function("() => /acquired/i.test(document.getElementById('mmStatus').textContent)", timeout=20000)
            checks.append(("gps accuracy shown", "25" in page.inner_text("#mmGeoInfo")))
            checks.append(("gps marker drawn", page.evaluate("() => document.querySelectorAll('#mmMap .leaflet-overlay-pane path').length > 0")))
            checks.append(("gps coordinates in panel",
                           "12.9716" in page.inner_text("#geoDecimalCoords")
                           and "77.5946" in page.inner_text("#geoDecimalCoords")))
            page.wait_for_timeout(400)
            checks.append(("gps marker labeled",
                           page.evaluate("() => ((document.querySelector('#mmMap .leaflet-popup-content')||{}).textContent||'').includes('12.971600')")))

            # 3b. The "Request Device GPS" button must drive the same preview
            # map as "Use My Location" (they used to update two different maps).
            page.locator("#tabPane_geolocation").get_by_role("button", name="Clear Location").click()
            page.wait_for_timeout(300)
            checks.append(("gps cleared", page.evaluate("() => document.querySelectorAll('#mmMap .leaflet-overlay-pane path').length === 0")))
            page.locator("#tabPane_geolocation").get_by_role("button", name="Request Device GPS").click()
            page.wait_for_function("() => document.querySelectorAll('#mmMap .leaflet-overlay-pane path').length > 0", timeout=20000)
            checks.append(("request-gps draws on preview map", True))

            # 3c. Offline context (graticule) and live tracking (watchPosition).
            checks.append(("graticule drawn offline",
                           page.evaluate("() => document.querySelectorAll('#mmMap .leaflet-mmGrid-pane path').length > 0")))
            page.evaluate("""() => {
                const orig = navigator.geolocation.watchPosition.bind(navigator.geolocation);
                navigator.geolocation.watchPosition = (ok, err, opts) => {
                    window.__mmWatchOk = ok;
                    return orig(ok, err, opts);
                };
            }""")
            page.locator("#tabPane_geolocation").get_by_role("button", name="Track Live Location").click()
            page.wait_for_function("() => /Live browser location updated/i.test(document.getElementById('mmStatus').textContent)", timeout=20000)
            checks.append(("tracking button toggles",
                           page.evaluate("() => document.getElementById('mmTrackBtn').textContent === 'Stop Tracking'")))
            # A moved device delivers a second position to the same watcher.
            page.evaluate("""() => window.__mmWatchOk({coords: {latitude: 12.9816, longitude: 77.6046, accuracy: 25, altitude: null, heading: null, speed: null}, timestamp: Date.now()})""")
            page.wait_for_function("() => document.getElementById('mmGeoInfo').textContent.includes('Track:')", timeout=20000)
            checks.append(("tracking trail drawn",
                           page.evaluate("() => document.querySelectorAll('#mmMap .leaflet-mmTrail-pane path').length > 0")))
            checks.append(("tracking distance reported",
                           page.evaluate("() => /Track: 2 points, [1-9]/.test(document.getElementById('mmGeoInfo').textContent)")))
            page.click("#mmTrackBtn")
            page.wait_for_timeout(300)
            checks.append(("tracking stopped",
                           page.evaluate("() => document.getElementById('mmTrackBtn').textContent === 'Track Live Location'")))

            # 3d. Manual coordinate entry is local: no provider request.
            requests.clear()
            page.fill("#mmCoordInput", "12.9716, 77.5946")
            page.get_by_role("button", name="Show Coordinates").click()
            page.wait_for_function("() => /No network request/i.test(document.getElementById('mmStatus').textContent)", timeout=20000)
            checks.append(("manual coords drawn",
                           page.evaluate("() => document.querySelectorAll('#mmMap .leaflet-overlay-pane path').length > 0")))
            checks.append(("manual coords no request", not any(is_external(u) for u in requests)))

            # 4. Consent preview then explicit confirmation.
            page.locator("#tabPane_geolocation").get_by_role("button", name="Preview My Location").click()
            page.wait_for_function("() => /Preview only - not shared yet/i.test(document.getElementById('mmConsentStatus').textContent)", timeout=20000)
            checks.append(("preview waits for confirmation",
                           page.evaluate("() => document.getElementById('mmConfirmShareBtn').style.display !== 'none'")))
            page.click("#mmConfirmShareBtn")
            page.wait_for_function("() => /Shared once|failed|declined/i.test(document.getElementById('mmConsentStatus').textContent)", timeout=20000)
            checks.append(("consent share created", "Shared once" in page.inner_text("#mmConsentStatus")))
            page.locator("#tabPane_geolocation").get_by_role("button", name="Stop Sharing").click()
            page.wait_for_function("() => /stopped|No active/i.test(document.getElementById('mmConsentStatus').textContent)", timeout=20000)
            checks.append(("sharing stopped", "stopped" in page.inner_text("#mmConsentStatus").lower()))

            # 5. Authorized Contacts is a separate tab.
            page.click("#tabBtn_contacts")
            page.wait_for_timeout(500)
            page.fill("#mmContactName", "E2E Contact")
            page.fill("#mmContactOrg", "Acme")
            page.fill("#mmContactExpiry", "2030-01-01")
            page.locator("#tabPane_contacts").get_by_role("button", name="Save Authorized Record").click()
            page.wait_for_function("() => /saved/i.test(document.getElementById('mmStatus').textContent)", timeout=20000)
            page.wait_for_timeout(500)
            checks.append(("directory row", page.evaluate("() => document.querySelectorAll('#mmContactsBody tr').length") >= 1))

            # 6. Email is second and validates locally.
            requests.clear()
            page.click("#tabBtn_email")
            page.wait_for_timeout(400)
            page.fill("#emailInput", "User.Name+tag@B\u00fccher.example")
            page.click("#emailAnalyzeBtn")
            page.wait_for_function("() => /valid/i.test(document.getElementById('emailResult').textContent)", timeout=20000)
            email_requests = [u for u in requests if "/api/" in u]
            checks.append(("email only local API", all(u.startswith(BASE) for u in email_requests)))
            checks.append(("email no external request", not any(is_external(u) for u in requests)))
            checks.append(("email ascii domain", "xn--bcher-kva.example" in page.inner_text("#emailResult")))
            checks.append(("email masked", "User.Name+tag@" not in page.inner_text("#emailResult")))
            screenshot("map-email")
            checks.append(("email second in DOM",
                           page.evaluate("() => document.querySelectorAll('.map-tabs-nav .map-tab-btn')[1].id === 'tabBtn_email'")))

            # 7. Breach Exposure opens without any provider request.
            requests.clear()
            page.click("#tabBtn_breach")
            page.wait_for_timeout(800)
            checks.append(("breach tab active", page.evaluate("() => document.getElementById('tabBtn_breach').classList.contains('active')")))
            checks.append(("breach no external request", not any(is_external(u) for u in requests)))
            checks.append(("breach no automatic catalogue", not any("/api/map/breaches/catalogue/refresh" in u for u in requests)))
            checks.append(("breach public notice empty",
                           "Nothing was requested" in page.inner_text("#breachMeta") or "Catalogue not loaded" in page.inner_text("#breachMeta")))
            screenshot("map-breach")

            # 8. Repeated tab switches must not duplicate the Leaflet instance.
            page.click("#tabBtn_overview")
            page.wait_for_timeout(800)
            page.click("#tabBtn_geolocation")
            page.wait_for_timeout(500)
            checks.append(("single leaflet map", page.evaluate("() => document.querySelectorAll('#mmMap .leaflet-control-zoom').length === 1")))

            # 9. Explicit Email deep link must not reset to Mobile Number.
            page.goto(BASE + "/#/map/email", wait_until="domcontentloaded")
            page.wait_for_selector("#tabBtn_email", timeout=20000)
            page.wait_for_timeout(800)
            checks.append(("email deep link active",
                           page.evaluate("() => document.getElementById('tabBtn_email').classList.contains('active')")))
            checks.append(("email deep link not mobile",
                           page.evaluate("() => !document.getElementById('tabBtn_mobile').classList.contains('active')")))

            browser.close()
        return checks, errors

    try:
        for label, cfg in (("desktop", None), ("pixel-7", "phone")):
            device = None
            if cfg == "phone":
                with sync_playwright() as p:
                    device = dict(p.devices["Pixel 7"])
            checks, errors = run(device, label)
            print(f"--- {label} ---")
            for name, ok in checks:
                print(f"  {name:32s}: {'PASSED' if ok else 'FAILED'}")
                failures += 0 if ok else 1
            print(f"  {'no uncaught JS errors':32s}: {'PASSED' if not errors else 'FAILED ' + str(errors[:2])}")
            if errors:
                failures += 1
    finally:
        server.stop()
        time.sleep(1)
    print("ALL PASSED" if failures == 0 else f"{failures} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
