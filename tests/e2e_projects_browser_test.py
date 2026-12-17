"""VAPT Projects view - End-to-End Real Browser Test (Playwright).

Creates a project through the UI, checks it appears in the table, opens its
detail tabs, edits it, archives it and asserts there are no uncaught JS errors.
Runs against an isolated temporary database.

Matches pytest's ``*_test.py`` pattern, so all setup lives in ``main()``.

    python tests/e2e_projects_browser_test.py
"""
import os
import socket
import sys
import tempfile
import threading
import time

PORT = 8779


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
    tmp = tempfile.mkdtemp(prefix="snmk_pj_e2e_")
    os.environ["SNMK_DB_PATH"] = os.path.join(tmp, "pj.db")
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
            page.click("#navItemProjects")
            page.wait_for_timeout(600)
            page.wait_for_function("() => !/Loading projects/.test(document.getElementById('pjTableBody').textContent)", timeout=60000)

            checks = [
                ("view active", page.evaluate("() => document.getElementById('viewProjects').classList.contains('active')")),
                ("no horizontal overflow", page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1")),
            ]

            page.click("text=+ New Project")
            page.fill("#pjName", "E2E Acme VAPT")
            page.fill("#pjClient", "Acme Corp")
            page.fill("#pjScope", "app.acme.test, api.acme.test")
            page.fill("#pjTeam", "priya, arun")
            page.fill("#pjProgress", "25")
            page.click("#pjSaveBtn")
            page.wait_for_function("() => /saved/.test(document.getElementById('pjFormStatus').textContent)", timeout=30000)
            page.wait_for_timeout(600)
            checks.append(("project in table", "E2E Acme VAPT" in page.inner_text("#pjTableBody")))
            checks.append(("KPI updated", page.inner_text("#pjTotal") != "\u2014"))

            page.click("#pjTableBody tr:has-text('E2E Acme VAPT') button:has-text('Open')")
            page.wait_for_timeout(600)
            checks.append(("detail opened", page.inner_text("#pjDetailTitle") == "E2E Acme VAPT"))
            page.click(".pj-tab[data-tab='scope']")
            page.wait_for_timeout(200)
            checks.append(("scope tab", "app.acme.test" in page.inner_text("#pjDetailBody")))
            page.click(".pj-tab[data-tab='team']")
            page.wait_for_timeout(200)
            checks.append(("team tab", "priya" in page.inner_text("#pjDetailBody")))
            page.click(".pj-tab[data-tab='linked']")
            page.wait_for_timeout(200)
            checks.append(("linked tab honest", "does not link assets or findings" in page.inner_text("#pjDetailBody")))

            page.click("#pjTableBody tr:has-text('E2E Acme VAPT') button:has-text('Edit')")
            page.wait_for_timeout(300)
            page.select_option("#pjStatus", "UNDER_REVIEW")
            page.fill("#pjProgress", "80")
            page.click("#pjSaveBtn")
            page.wait_for_function("() => /saved/.test(document.getElementById('pjFormStatus').textContent)", timeout=30000)
            page.wait_for_timeout(700)
            checks.append(("edit persisted", "Under Review" in page.inner_text("#pjTableBody")))

            page.click("#pjTableBody tr:has-text('E2E Acme VAPT') button:has-text('Archive')")
            page.wait_for_timeout(900)
            checks.append(("archived removed", "E2E Acme VAPT" not in page.inner_text("#pjTableBody")))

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
