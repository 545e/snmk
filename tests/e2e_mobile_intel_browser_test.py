"""AI Mobile Intelligence - End-to-End Real Browser Test (Playwright).

Verifies the AI Mobile Intelligence view on a desktop viewport and on an
emulated Pixel 7: providers panel, offline validation, an authorized lookup,
result cards, AI summary, agent task pills, country-reference rectangle on the
map, history persistence and masking, and the absence of uncaught JS errors.

Not collected by pytest (name starts with ``e2e_``) - run it directly:

    python tests/e2e_mobile_intel_browser_test.py

It starts its own server against an isolated temporary database.
"""
import os
import socket
import sys
import tempfile
import threading
import time

_REPO_ROOT = os.getcwd()
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

# The isolated database is configured only by main(), so importing this file\n# during the normal pytest suite cannot replace the suite database.\n_TMP = None\n
import uvicorn
from playwright.sync_api import sync_playwright

app = None

PORT = 8774


class ServerThread(threading.Thread):
    def __init__(self, port=PORT):
        super().__init__(daemon=True)
        self.port = port
        self.server = None

    def run(self):
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error")
        self.server = uvicorn.Server(config)
        self.server.run()

    def stop(self):
        if self.server:
            self.server.should_exit = True


def wait_for_server(port=PORT, timeout=20.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def run(device=None):
    results = []
    errors = []
    is_mobile = device is not None
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        ctx = browser.new_context(**(device or {"viewport": {"width": 1440, "height": 900}}))
        page = ctx.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("dialog", lambda d: d.accept())
        page.goto(f"http://127.0.0.1:{PORT}", wait_until="domcontentloaded")
        page.wait_for_selector("#appSidebar", timeout=15000)
        page.wait_for_timeout(1000)

        if is_mobile:
            page.locator(".swa-mobile-menu-btn").first.click()
            page.wait_for_timeout(500)
        page.click("#navItemMobileIntel")
        page.wait_for_timeout(1200)
        results.append(("view active", page.evaluate("() => document.getElementById('viewMobileIntel').classList.contains('active')")))
        results.append(("no horizontal overflow", page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1")))
        page.wait_for_function("() => !/Loading providers/.test(document.getElementById('miProvidersBody').textContent)", timeout=60000)
        results.append(("provider rows rendered", page.evaluate("() => document.querySelectorAll('#miProvidersBody tr').length") >= 8))
        results.append(("map container sized", page.evaluate("() => { const r = document.getElementById('miMap').getBoundingClientRect(); return r.height > 100 && r.width > 100; }")))

        page.fill("#miNumberInput", "+91 98765 43210")
        page.fill("#miAuthRef", "AUTH-E2E-1")
        page.check("#miAuthConfirm")
        page.click("#miValidateBtn")
        page.wait_for_function("() => document.getElementById('miValid').textContent.trim() !== '\u2014'", timeout=60000)
        results.append(("validate shows valid", page.inner_text("#miValid") == "Yes"))
        results.append(("validate notice", page.inner_text("#miStatus").startswith("Valid")))

        page.click("#miAnalyzeBtn")
        page.wait_for_function("() => /completed|failed|Rejected/i.test(document.getElementById('miStatus').textContent)", timeout=90000)
        status_text = page.inner_text("#miStatus")
        results.append(("lookup completed", "completed" in status_text.lower()))
        results.append(("verification card", page.inner_text("#miVerification") in ("VERIFIED", "NEEDS REVIEW")))
        results.append(("confidence card", page.inner_text("#miConfidence") not in ("\u2014", "")))
        results.append(("risk card", page.inner_text("#miRisk") not in ("\u2014", "")))
        results.append(("country rectangle drawn", page.evaluate("() => document.querySelectorAll('#miMap path').length") > 0))
        results.append(("ai summary rendered", len(page.inner_text("#miAiSummary")) > 20))
        results.append(("agent pills rendered", ":" in page.inner_text("#miAgentTasks")))
        page.wait_for_timeout(600)
        results.append(("history row created", page.evaluate("() => document.querySelectorAll('#miHistoryBody tr').length") >= 1))
        results.append(("history masks number", "9876543210" not in page.inner_text("#miHistoryBody")))
        ctx.close()
        browser.close()
    results.append(("no uncaught JS errors", not errors))
    return results, errors


def main():
    global app, _TMP
    # Configure the isolated E2E database before importing the application.\n    _TMP = tempfile.mkdtemp(prefix="snmk_mi_e2e_")\n    os.environ["SNMK_DB_PATH"] = os.path.join(_TMP, "mi.db")\n    os.environ["HEADLESS"] = "1"\n    from web.server import app as server_app\n    app = server_app\n    server = ServerThread()
    server.start()
    if not wait_for_server():
        print("server failed to start")
        return 1
    failures = 0
    try:
        for label, device in (("desktop", None), ("pixel-7", "phone")):
            device_cfg = None
            if device == "phone":
                with sync_playwright() as p:
                    device_cfg = dict(p.devices["Pixel 7"])
            results, errors = run(device_cfg)
            print(f"--- {label} ---")
            for name, ok in results:
                print(f"  {name:32s}: {'PASSED' if ok else 'FAILED'}")
                failures += 0 if ok else 1
            for err in errors[:3]:
                print("  JS ERROR:", err[:200])
    finally:
        server.stop()
        time.sleep(1)
    print(f"\n{'ALL PASSED' if failures == 0 else str(failures) + ' FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
