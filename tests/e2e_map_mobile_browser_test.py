"""MAP Mobile Number - End-to-End Real Browser Test (Playwright).

Verifies: Mobile Number is the first tab and the default on a fresh MAP visit;
number analysis fills the KPI/result panels and draws a country reference (not
a device marker); browser geolocation (granted) places the device marker;
consent sharing creates and revokes a session; the authorized directory can
save a record; switching tabs and back does not duplicate the Leaflet map; no
uncaught JS errors; no horizontal overflow on desktop or Pixel 7.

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


def wait_for_server(timeout=20.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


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

    def run(device):
        checks = []
        errors = []
        is_mobile = device is not None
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
            page.goto(f"http://127.0.0.1:{PORT}", wait_until="domcontentloaded")
            page.wait_for_selector("#appSidebar")
            page.wait_for_timeout(800)
            if is_mobile:
                page.locator(".swa-mobile-menu-btn").first.click()
                page.wait_for_timeout(500)
            page.click("#navItemMap")
            page.wait_for_timeout(2500)
            page.wait_for_selector("#mmNumberInput", timeout=20000)

            # Mobile Number is first and selected by default.
            first_tab = page.evaluate("() => document.querySelector('.map-tabs-nav .map-tab-btn').id")
            checks.append(("mobile tab is first", first_tab == "tabBtn_mobile"))
            checks.append(("mobile tab active by default",
                           page.evaluate("() => document.getElementById('tabBtn_mobile').classList.contains('active')")))
            checks.append(("mobile pane visible",
                           page.evaluate("() => document.getElementById('tabPane_mobile').classList.contains('active')")))
            checks.append(("no horizontal overflow",
                           page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1")))

            # Analyze an Indian number, instrumenting every outgoing request.
            requests = []
            page.on("request", lambda r: requests.append(r.url))
            page.fill("#mmNumberInput", "9876543210")
            marker = len(requests)
            page.click("#mmAnalyzeBtn")
            page.wait_for_function("() => document.getElementById('mmKpiStatus').textContent.includes('Valid')", timeout=30000)
            checks.append(("country KPI", "India" in page.inner_text("#mmKpiCountry")))
            checks.append(("type KPI", page.inner_text("#mmKpiType") == "mobile"))
            checks.append(("carrier KPI", page.inner_text("#mmKpiCarrier") not in ("", "\u2014")))
            checks.append(("summary rows", page.evaluate("() => document.querySelectorAll('#mmSummary div').length") >= 8))
            checks.append(("limitations shown", "portability" in page.inner_text("#mmQuality").lower() or "does not" in page.inner_text("#mmQuality").lower()))
            new_requests = requests[marker:]
            base = f"http://127.0.0.1:{PORT}"
            denied = ("tile.openstreetmap.org", "/api/telegram", "/api/breaches", "/api/network/",
                      "/api/location", "/api/map/location", "/api/map/contacts", "ip-intelligence")
            offending = [u for u in new_requests if any(pattern in u for pattern in denied)]
            number_leaked = [u for u in new_requests if "9876543210" in u]
            checks.append(("validation call made", any(u.startswith(base + "/api/map/mobile/") for u in new_requests)))
            checks.append(("analysis isolation (no other calls)", not offending))
            checks.append(("number never in a request URL", not number_leaked))
            if offending:
                print("    unexpected requests:", offending[:5])
            checks.append(("no map beside number", page.evaluate(
                "() => getComputedStyle(document.getElementById('mmMapCard')).display === 'none'"
                " && document.querySelectorAll('#mmMap .leaflet-control-zoom').length === 0")))

            # Device location (permission granted): the map appears only now.
            page.click("text=Use My Location")
            page.wait_for_function("() => /acquired/i.test(document.getElementById('mmStatus').textContent)", timeout=20000)
            checks.append(("gps accuracy KPI", "25" in page.inner_text("#mmKpiAccuracy")))
            checks.append(("map appears for GPS", page.evaluate(
                "() => getComputedStyle(document.getElementById('mmMapCard')).display !== 'none'"
                " && document.querySelectorAll('#mmMap .leaflet-control-zoom').length === 1")))
            checks.append(("gps marker drawn", page.evaluate("() => document.querySelectorAll('#mmMap path').length") > 1))

            # Consent sharing then stop.
            page.click("text=Share My Location")
            page.wait_for_function("() => /Shared once|failed|declined/i.test(document.getElementById('mmConsentStatus').textContent)", timeout=20000)
            shared = "Shared once" in page.inner_text("#mmConsentStatus")
            checks.append(("consent share created", shared))
            page.click("text=Stop Sharing")
            page.wait_for_function("() => /stopped|No active/i.test(document.getElementById('mmConsentStatus').textContent)", timeout=20000)
            checks.append(("sharing stopped", "stopped" in page.inner_text("#mmConsentStatus").lower()))

            # Authorized directory: save a record for the analyzed number.
            page.fill("#mmContactName", "E2E Contact")
            page.fill("#mmContactOrg", "Acme")
            page.fill("#mmContactExpiry", "2030-01-01")
            page.click("text=Save Authorized Record")
            page.wait_for_function("() => /saved/i.test(document.getElementById('mmStatus').textContent)", timeout=20000)
            page.wait_for_timeout(500)
            checks.append(("directory row", page.evaluate("() => document.querySelectorAll('#mmContactsBody tr').length") >= 1))
            page.click("text=Authorized Record")
            page.wait_for_function("() => /loaded|No authorized/i.test(document.getElementById('mmStatus').textContent)", timeout=20000)
            checks.append(("authorized record masked", "E2E Contact" not in page.inner_text("#mmProfile")))

            # Telegram controls explain their real state (no token/enable in this env).
            page.click("text=Test Connection")
            page.wait_for_function("() => /Test:/.test(document.getElementById('mmTelegramDetail').textContent)", timeout=20000)
            checks.append(("telegram test honest", "Not configured" in page.inner_text("#mmTelegramDetail")))
            page.click("text=Connect Telegram")
            page.wait_for_function("() => /Connect failed|In a private chat/.test(document.getElementById('mmTelegramDetail').textContent)", timeout=20000)
            checks.append(("telegram connect explains", "not enabled" in page.inner_text("#mmTelegramDetail").lower()
                            or "In a private chat" in page.inner_text("#mmTelegramDetail")))

            # Tab switching must not duplicate the map instance.
            page.click("#tabBtn_overview")
            page.wait_for_timeout(400)
            page.click("#tabBtn_mobile")
            page.wait_for_timeout(600)
            checks.append(("single leaflet map", page.evaluate("() => document.querySelectorAll('#mmMap .leaflet-control-zoom').length") == 1))

            browser.close()
        return checks, errors

    try:
        for label, cfg in (("desktop", None), ("pixel-7", "phone")):
            device = None
            if cfg == "phone":
                with sync_playwright() as p:
                    device = dict(p.devices["Pixel 7"])
            checks, errors = run(device)
            print(f"--- {label} ---")
            for name, ok in checks:
                print(f"  {name:30s}: {'PASSED' if ok else 'FAILED'}")
                failures += 0 if ok else 1
            print(f"  {'no uncaught JS errors':30s}: {'PASSED' if not errors else 'FAILED ' + str(errors[:2])}")
            if errors:
                failures += 1
    finally:
        server.stop()
        time.sleep(1)
    print("ALL PASSED" if failures == 0 else f"{failures} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
