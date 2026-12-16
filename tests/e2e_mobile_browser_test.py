"""
SNMK Mobile Layout - End-to-End Real Browser Test (Playwright)

Opens the running SPA in emulated phone viewports (Pixel 7 / Chromium and
iPhone 13 / WebKit) and verifies:
  * the page does not overflow horizontally;
  * the mobile sidebar toggle opens the navigation drawer;
  * navigating to data views leaves exactly one active ``.swa-view``;
  * visible topbar/nav controls are at least 36px tall (touch targets);
  * no uncaught JavaScript exception is raised.

This complements ``tests/e2e_navigation_browser_test.py`` (desktop Chromium)
with phone viewports and a second engine. It is not collected by pytest
(name starts with ``e2e_``) - run it directly:

    python tests/e2e_mobile_browser_test.py

Install the browsers first with ``python -m playwright install chromium webkit``.
"""

import os
import socket
import sys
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

PORT = 8764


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


def wait_for_server(port=PORT, timeout=15.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _check_engine(engine, label, settings, results):
    errors = []
    with engine.launch() as browser:
        context = browser.new_context(**settings)
        page = context.new_page()
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.on("dialog", lambda dialog: dialog.accept())
        page.goto(f"http://127.0.0.1:{PORT}", wait_until="domcontentloaded")
        page.wait_for_selector("#appSidebar", timeout=15000)
        page.wait_for_timeout(1500)

        overflow = page.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
        results.append((f"{label}: horizontal overflow", "PASSED" if overflow <= 1 else f"FAILED ({overflow}px)"))

        toggle = page.locator("[onclick*='toggleMobileSidebar']").first
        if toggle.count() and toggle.is_visible():
            toggle.click()
            page.wait_for_timeout(500)
            opened = page.evaluate(
                "() => { const s = document.getElementById('appSidebar');"
                " return s ? (s.classList.contains('mobile-open') || s.classList.contains('open')) : false; }"
            )
            results.append((f"{label}: sidebar toggle opens drawer", "PASSED" if opened else "FAILED"))
        else:
            results.append((f"{label}: sidebar toggle visible", "FAILED (toggle not visible)"))

        for key in ("vulnerabilities", "assets", "reports"):
            page.evaluate(f"() => navToView('{key}')")
            page.wait_for_timeout(400)
            active = page.evaluate("() => [...document.querySelectorAll('.swa-view.active')].map(e => e.id)")
            results.append((f"{label}: nav {key}", "PASSED" if len(active) == 1 else f"FAILED ({active})"))

        small = page.evaluate(
            """() => {
                const vw = window.innerWidth, vh = window.innerHeight, out = [];
                const els = document.querySelectorAll(
                    '.swa-topbar button, .swa-topbar a, .swa-mobile-menu-btn, .tool-health-nav-btn');
                for (const el of els) {
                    const r = el.getBoundingClientRect(), s = getComputedStyle(el);
                    if (r.width === 0 || r.height === 0 || s.visibility === 'hidden' || s.display === 'none') continue;
                    if (r.bottom <= 0 || r.right <= 0 || r.top >= vh || r.left >= vw) continue;
                    if (r.height < 36) out.push({id: el.id || el.className, h: Math.round(r.height)});
                }
                return out;
            }"""
        )
        results.append((f"{label}: touch targets >= 36px",
                        "PASSED" if not small else f"FAILED {small[:5]}"))

        results.append((f"{label}: uncaught JS errors", "PASSED" if not errors else f"FAILED {errors[:3]}"))
        context.close()


def run_mobile_test() -> int:
    if not sync_playwright:
        print("[MOBILE-E2E] Playwright is not available; skipping.")
        return 0

    server = ServerThread()
    server.start()
    if not wait_for_server():
        print("[MOBILE-E2E] Server failed to start.")
        return 1

    results = []
    try:
        with sync_playwright() as p:
            _check_engine(p.chromium, "Pixel 7 (Chromium)", {**p.devices["Pixel 7"]}, results)
            _check_engine(p.webkit, "iPhone 13 (WebKit)", {**p.devices["iPhone 13"]}, results)
    finally:
        server.stop()
        time.sleep(1)

    print("=" * 58)
    for name, status in results:
        print(f"  {name:45s}: {status}")
    failures = [r for r in results if r[1].startswith("FAILED")]
    print("-" * 58)
    print(f"  checks: {len(results)}  failed: {len(failures)}")
    print("=" * 58)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(run_mobile_test())
