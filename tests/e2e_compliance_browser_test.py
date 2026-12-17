"""Compliance view - End-to-End Real Browser Test (Playwright).

Verifies the Compliance Mapping view against an isolated database: framework
cards render, controls load per framework, a custom control can be created
(making the CUSTOM framework appear) and deleted, the layout does not overflow,
and no uncaught JS error occurs.

This file matches pytest's ``*_test.py`` collection pattern, so all work
(including the environment setup) happens inside ``main()``: importing it
during collection must have no side effects.

Run it directly:

    python tests/e2e_compliance_browser_test.py
"""
import os
import socket
import sys
import tempfile
import threading
import time

PORT = 8778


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
    tmp = tempfile.mkdtemp(prefix="snmk_comp_e2e_")
    os.environ["SNMK_DB_PATH"] = os.path.join(tmp, "comp.db")
    os.environ["HEADLESS"] = "1"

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
    errors = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("dialog", lambda d: d.accept())
            page.goto(f"http://127.0.0.1:{PORT}", wait_until="domcontentloaded")
            page.wait_for_selector("#appSidebar")
            page.wait_for_timeout(800)
            page.click("#navItemCompliance")
            page.wait_for_timeout(500)
            page.wait_for_function("() => document.querySelectorAll('#complianceFrameworkCards .mi-stat').length >= 5", timeout=30000)
            checks = [
                ("view active", page.evaluate("() => document.getElementById('viewCompliance').classList.contains('active')")),
                ("framework cards", page.evaluate("() => document.querySelectorAll('#complianceFrameworkCards .mi-stat').length") >= 5),
                ("controls table", page.evaluate("() => document.querySelectorAll('#complianceControlsBody tr').length") >= 10),
                ("select options", page.evaluate("() => document.querySelectorAll('#complianceFrameworkSelect option').length") >= 5),
                ("no overflow", page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1")),
            ]
            # Add a custom control through the UI.
            page.fill("#complianceControlId", "CUST-E2E")
            page.fill("#complianceControlTitle", "E2E custom control")
            page.fill("#complianceControlCwe", "CWE-89")
            page.click("text=Add control")
            page.wait_for_function("() => /saved/.test(document.getElementById('complianceCustomStatus').textContent)", timeout=30000)
            checks.append(("custom control created", page.evaluate("() => document.querySelectorAll('#complianceCustomBody tr').length") >= 1))
            page.wait_for_timeout(500)
            checks.append(("custom framework appears", page.evaluate("() => [...document.querySelectorAll('#complianceFrameworkSelect option')].some(o => o.value === 'CUSTOM')")))
            # Delete it again.
            page.click("#complianceCustomBody button")
            page.wait_for_timeout(1200)
            first_row_text = page.evaluate("() => (document.querySelectorAll('#complianceCustomBody tr')[0] || {}).textContent || ''")
            checks.append(("custom control deleted", "No custom controls" in first_row_text))
            for name, ok in checks:
                print(f"  {name:28s}: {'PASSED' if ok else 'FAILED'}")
                failures += 0 if ok else 1
            print(f"  {'no uncaught JS errors':28s}: {'PASSED' if not errors else 'FAILED ' + str(errors[:2])}")
            if errors:
                failures += 1
            browser.close()
    finally:
        server.stop()
        time.sleep(1)
    print("ALL PASSED" if failures == 0 else f"{failures} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
