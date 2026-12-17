"""Web Security Headers view - End-to-End Real Browser Test (Playwright).

Starts the SNMK server with an isolated database and a controlled local target,
then drives the UI on desktop Chromium and an emulated Pixel 7: authorization
gate, scan start, background polling, score/findings/observations rendering,
clickjacking panel, AI explanation and history.

Not collected by pytest (name starts with ``e2e_``):

    python tests/e2e_web_security_headers_browser_test.py
"""
import os
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_REPO_ROOT = os.getcwd()
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)


class _Target(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Set-Cookie", "sid=SECRETCOOKIEVALUE; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(b"<html><body>e2e target</body></html>")

    def log_message(self, *args):
        pass


import uvicorn  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

PORT = 8777
TARGET_PORT = None


class ServerThread(threading.Thread):
    def __init__(self, application, port=PORT):
        super().__init__(daemon=True)
        self.application = application
        self.port = port
        self.server = None

    def run(self):
        self.server = uvicorn.Server(uvicorn.Config(self.application, host="127.0.0.1", port=self.port, log_level="error"))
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
        page.on("console", lambda m: errors.append("console." + m.type + ": " + m.text) if m.type == "error" else None)
        page.on("dialog", lambda d: d.accept())
        page.goto(f"http://127.0.0.1:{PORT}", wait_until="domcontentloaded")
        page.wait_for_selector("#appSidebar", timeout=15000)
        page.wait_for_timeout(1000)
        if is_mobile:
            page.locator(".swa-mobile-menu-btn").first.click()
            page.wait_for_timeout(500)
        page.click("#navItemWebSecurityHeaders")
        page.wait_for_timeout(800)
        results.append(("view active", page.evaluate("() => document.getElementById('viewWebSecurityHeaders').classList.contains('active')")))
        results.append(("no horizontal overflow", page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1")))

        page.fill("#wsTargetInput", f"http://127.0.0.1:{TARGET_PORT}/")
        page.check("#wsAuthConfirm")
        page.check("#wsLabMode")
        page.click("#wsStartBtn")
        page.wait_for_function(
            "() => /completed|failed|cancelled/i.test(document.getElementById('wsStatus').textContent)",
            timeout=120000)
        status = page.inner_text("#wsStatus")
        results.append(("scan completed", "completed" in status.lower()))
        results.append(("score rendered", page.inner_text("#wsScore") not in ("\u2014", "")))
        results.append(("evidence hash rendered", len(page.inner_text("#wsEvidenceHash")) >= 32))
        results.append(("final url rendered", page.inner_text("#wsFinalUrl").startswith("http")))
        results.append(("findings rows", page.evaluate("() => document.querySelectorAll('#wsFindingsBody tr').length") >= 1))
        results.append(("observations rows", page.evaluate("() => document.querySelectorAll('#wsObservationsBody tr').length") >= 8))
        results.append(("clickjacking verdict", "PROTECTED" in page.inner_text("#wsClickjackingPanel") or "FRAMEABLE" in page.inner_text("#wsClickjackingPanel")))
        results.append(("cookie value not shown", "SECRETCOOKIEVALUE" not in page.inner_text("#wsObservationsBody")))
        results.append(("exports enabled", page.evaluate("() => ['wsExportJson','wsExportCsv','wsExportHtml','wsExportPdf'].every(id => !document.getElementById(id).disabled)")))

        if page.is_enabled("#wsAiBtn"):
            page.click("#wsAiBtn")
            page.wait_for_function("() => !/Analyzing stored evidence/.test(document.getElementById('wsAiAnswer').textContent)", timeout=60000)
            results.append(("ai answer rendered", len(page.inner_text("#wsAiAnswer")) > 20))
        else:
            results.append(("ai answer rendered", False))
            print("[debug] status:", page.inner_text("#wsStatus"))

        # A second scan of the same target makes the comparison available.
        page.click("#wsStartBtn")
        page.wait_for_function(
            "() => /completed|failed|cancelled/i.test(document.getElementById('wsStatus').textContent)",
            timeout=120000)
        page.click("#wsCompareBtn")
        page.wait_for_function(
            "() => /Compared with|No previous/.test(document.getElementById('wsComparePanel').textContent)",
            timeout=30000)
        results.append(("comparison rendered", "Compared with" in page.inner_text("#wsComparePanel")))
        page.wait_for_timeout(500)
        results.append(("history row created", page.evaluate("() => document.querySelectorAll('#wsHistoryBody tr').length") >= 1))
        ctx.close()
        browser.close()
    results.append(("no uncaught JS errors", not errors))
    return results, errors


def main():
    global TARGET_PORT
    tmp = tempfile.mkdtemp(prefix="snmk_wsh_e2e_")
    target = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    TARGET_PORT = target.server_port
    os.environ["SNMK_DB_PATH"] = os.path.join(tmp, "wsh.db")
    os.environ["HEADLESS"] = "1"
    os.environ["WEBSEC_ALLOW_LAB_MODE"] = "true"
    os.environ["WEBSEC_ALLOWED_PORTS"] = str(TARGET_PORT)
    os.environ["WEBSEC_RATE_LIMIT"] = "1000"

    from web.server import app

    server = ServerThread(app)
    server.start()
    if not wait_for_server():
        print("server failed to start")
        return 1
    failures = 0
    try:
        for label, cfg in (("desktop", None), ("pixel-7", "phone")):
            device = None
            if cfg == "phone":
                with sync_playwright() as p:
                    device = dict(p.devices["Pixel 7"])
            results, errors = run(device)
            print(f"--- {label} ---")
            for name, ok in results:
                print(f"  {name:32s}: {'PASSED' if ok else 'FAILED'}")
                failures += 0 if ok else 1
            for err in errors[:3]:
                print("  JS ERROR:", err[:200])
    finally:
        server.stop()
        target.shutdown()
        time.sleep(1)
    print(f"\n{'ALL PASSED' if failures == 0 else str(failures) + ' FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
