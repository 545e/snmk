"""
SNMK Navigation - End-to-End Real Browser Test (Playwright + Chromium)

Walks every visible sidebar navigation item, clicks it, and verifies that:
  * exactly one ``.swa-view`` container becomes active;
  * the active container is the one declared in ``VIEW_CONTAINER_MAP``;
  * no uncaught JavaScript exception is raised during navigation.

This complements ``tests/test_gen3_navigation_acceptance.py`` (static checks)
with a real browser run. It is not collected by pytest (name starts with
``e2e_``) - run it directly:

    .\\venv\\Scripts\\python.exe tests\\e2e_navigation_browser_test.py
"""

import os
import re
import socket
import sys
import tempfile
import threading
import time

# Ensure the repository root is importable when the file is run directly.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - environment dependent
    sync_playwright = None

import uvicorn

from web.server import app

PORT = 8766
ARTIFACT_DIR = os.environ.get("NAV_ARTIFACT_DIR") or os.path.join(tempfile.gettempdir(), "nav_e2e_artifacts")
os.makedirs(ARTIFACT_DIR, exist_ok=True)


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


def wait_for_server(port=PORT, timeout=10.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _view_key(onclick: str) -> str | None:
    match = re.search(r"navToView\('([^']+)'\)", onclick or "")
    return match.group(1) if match else None


def run_navigation_test() -> int:
    if not sync_playwright:
        print("[NAV-E2E] Playwright is not available; skipping.")
        return 0

    server = ServerThread()
    server.start()
    if not wait_for_server():
        print("[NAV-E2E] Server failed to start.")
        return 1

    page_errors: list[str] = []
    results: dict[str, str] = {}
    failures: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
            page.on("dialog", lambda dialog: dialog.accept())
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(f"http://127.0.0.1:{PORT}", wait_until="domcontentloaded")
            page.wait_for_selector("#appSidebar", timeout=15000)
            page.wait_for_timeout(1200)

            nav_items = page.locator("button[id^='navItem']")
            total = nav_items.count()
            checked = 0

            for i in range(total):
                item = nav_items.nth(i)
                if not item.is_visible():
                    continue
                nav_id = item.get_attribute("id") or f"#{i}"
                key = _view_key(item.get_attribute("onclick"))
                if not key:
                    results[nav_id] = "SKIP (no navToView)"
                    continue

                expected = page.evaluate(
                    "k => (typeof VIEW_CONTAINER_MAP !== 'undefined' ? VIEW_CONTAINER_MAP[k] : null)", key
                )
                if not expected:
                    results[nav_id] = f"SKIP (unmapped key {key})"
                    continue

                item.click()
                page.wait_for_timeout(350)

                state = page.evaluate(
                    """() => {
                        const active = [...document.querySelectorAll('.swa-view.active')];
                        return {count: active.length, ids: active.map(e => e.id)};
                    }"""
                )
                checked += 1
                if state["count"] != 1:
                    failures.append(f"{nav_id}: expected exactly 1 active view, got {state['count']} {state['ids']}")
                    results[nav_id] = f"FAIL (active={state['count']})"
                elif state["ids"][0] != expected:
                    failures.append(f"{nav_id}: expected {expected}, got {state['ids'][0]}")
                    results[nav_id] = f"FAIL (expected {expected})"
                else:
                    results[nav_id] = f"PASS ({expected})"

            # Return to dashboard and verify hash routing updates.
            page.click("#navItemDashboard")
            page.wait_for_timeout(400)
            on_dashboard = page.evaluate(
                "() => document.querySelector('.swa-view.active')?.id === 'viewDashboard'"
            )
            page.screenshot(path=os.path.join(ARTIFACT_DIR, "navigation_final_dashboard.png"))
            browser.close()
    finally:
        server.stop()

    print("\n================ NAVIGATION E2E RESULTS ================")
    for nav_id, status in results.items():
        print(f"  {nav_id:32}: {status}")
    print("--------------------------------------------------------")
    print(f"  navigation items checked : {checked}")
    print(f"  failed navigations       : {len(failures)}")
    print(f"  uncaught JS errors       : {len(page_errors)}")
    for err in page_errors[:20]:
        print(f"    JS ERROR: {err}")
    for failure in failures:
        print(f"    FAILURE: {failure}")
    print(f"  back to dashboard        : {'PASSED' if on_dashboard else 'FAILED'}")
    print("========================================================\n")

    return 0 if (not failures and not page_errors and on_dashboard) else 1


if __name__ == "__main__":
    sys.exit(run_navigation_test())
