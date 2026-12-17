"""Evidence Explorer - End-to-End Real Browser Test (Playwright).

Seeds an isolated database with one finding and its evidence records, then
verifies the Evidence view lists them, re-verifies integrity, opens the detail
panel with the stored hash and redacted content, and raises no JS errors.

Matches pytest's ``*_test.py`` pattern, so all setup lives in ``main()``.

    python tests/e2e_evidence_browser_test.py
"""
import os
import socket
import sys
import tempfile
import threading
import time

PORT = 8780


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
    tmp = tempfile.mkdtemp(prefix="snmk_ev_e2e_")
    os.environ["SNMK_DB_PATH"] = os.path.join(tmp, "ev.db")
    os.environ["HEADLESS"] = "1"

    import uvicorn
    from playwright.sync_api import sync_playwright
    from web.server import app

    # Seed one finding and its evidence records in the isolated database.
    from core.database import db
    from core.evidence_store import build_evidence_from_finding
    from core.models import Severity, VulnerabilityFinding

    finding = VulnerabilityFinding(
        id="f_ev_e2e",
        scan_id="scan_ev_e2e",
        title="Reflected XSS in search parameter",
        severity=Severity.HIGH,
        cvss_score=6.1,
        cwe_id="CWE-79",
        owasp_category="A03:2021-Injection",
        endpoint="http://127.0.0.1:8000/search",
        method="GET",
        parameter="q",
        description="The q parameter is reflected without encoding.",
        poc_curl="curl 'http://127.0.0.1:8000/search?q=<script>alert(1)</script>'",
        request_evidence="GET /search?q=<script>alert(1)</script> HTTP/1.1",
        response_evidence="<html>...<script>alert(1)</script>...</html>",
        remediation_advice="Encode output and validate input.",
    )
    db.save_finding(finding)
    seeded = 0
    for record in build_evidence_from_finding(finding):
        try:
            db.save_evidence(record.model_dump())
            seeded += 1
        except Exception:
            pass
    print("seeded evidence records:", seeded)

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
            page = browser.new_context(**(device or {"viewport": {"width": 1440, "height": 900}})).new_page()
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{PORT}", wait_until="domcontentloaded")
            page.wait_for_selector("#appSidebar")
            page.wait_for_timeout(800)
            if is_mobile:
                page.locator(".swa-mobile-menu-btn").first.click()
                page.wait_for_timeout(500)
            page.click("#navItemEvidence")
            page.wait_for_timeout(600)
            page.wait_for_function("() => !/Loading evidence/.test(document.getElementById('evTableBody').textContent)", timeout=60000)

            checks.extend([
                ("view active", page.evaluate("() => document.getElementById('viewEvidence').classList.contains('active')")),
                ("evidence rows", page.evaluate("() => document.querySelectorAll('#evTableBody tr').length") >= 1),
                ("integrity verified", page.inner_text("#evVerified") != "0" and page.inner_text("#evVerified") != "\u2014"),
                ("no horizontal overflow", page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1")),
            ])
            page.click("#evTableBody button:has-text('View')")
            page.wait_for_timeout(800)
            detail = page.inner_text("#evDetail")
            checks.append(("detail shows hash", "SHA-256" in detail or "sha256" in detail.lower()))
            checks.append(("detail shows content", "stored content" in detail.lower()))
            checks.append(("detail shows integrity", "VERIFIED" in detail))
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
                print(f"  {name:28s}: {'PASSED' if ok else 'FAILED'}")
                failures += 0 if ok else 1
            print(f"  {'no uncaught JS errors':28s}: {'PASSED' if not errors else 'FAILED ' + str(errors[:2])}")
            if errors:
                failures += 1
    finally:
        server.stop()
        time.sleep(1)
    print("ALL PASSED" if failures == 0 else f"{failures} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
