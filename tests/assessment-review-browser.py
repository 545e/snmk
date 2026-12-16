"""Browser smoke tests for the static manual review workspace only."""
import json
import tempfile
import unittest
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from shutil import copyfile
from threading import Thread

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
ASSETS = (
    "assessment-review.html",
    "assessment-review.js",
    "assessment-review.webmanifest",
    "favicon.svg",
)

class ReviewBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        root = Path(cls.temp.name)
        (root / "static").mkdir()
        for name in ASSETS:
            copyfile(ROOT / "web/static" / name, root / "static" / name)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0),
            partial(SimpleHTTPRequestHandler, directory=str(root)))
        cls.addClassCleanup(cls.server.server_close)
        Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.shutdown)
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/static/assessment-review.html"
        cls.pw = sync_playwright().start()
        cls.addClassCleanup(cls.pw.stop)

    def exercise(self, engine, settings):
        with engine.launch() as browser:
            ctx = browser.new_context(accept_downloads=True, **settings)
            page = ctx.new_page()
            page.set_default_timeout(10000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("dialog", lambda dialog: dialog.accept())
            # Allow the local static smoke-test server only.
            page.route("**/*", lambda route: route.continue_()
                if route.request.url.startswith(self.url.rsplit("/", 1)[0] + "/")
                else route.abort())
            response = page.goto(self.url)
            self.assertEqual(response.status, 200)
            self.assertTrue(page.get_by_role("heading", name="Evidence & remediation review").is_visible())
            manifest = page.request.get(self.url.rsplit("/", 1)[0] + "/assessment-review.webmanifest")
            self.assertEqual(manifest.status, 200)
            self.assertEqual(manifest.json()["start_url"], "/static/assessment-review.html")
            self.assertEqual(page.locator("#total").inner_text(), "0")
            page.locator("#title").fill("Sample configuration")
            page.locator("#asset").fill("Synthetic lab asset")
            page.locator("#severity").select_option("Low")
            page.get_by_role("button", name="Save record").click()
            self.assertEqual(page.locator("#pending").inner_text(), "1")
            page.get_by_role("button", name="Edit").click()
            page.locator("#review").select_option("Accepted")
            page.get_by_role("button", name="Save record").click()
            self.assertIn("require", page.locator("#notice").inner_text())
            page.locator("#evidence").fill("SAMPLE-1")
            page.locator("#reason").fill("Manual review test")
            page.locator("#dueDate").fill("2001-01-01")
            page.get_by_role("button", name="Save record").click()
            self.assertEqual(page.locator("#accepted").inner_text(), "1")
            self.assertEqual(page.locator("#overdue").inner_text(), "1")
            self.assertEqual(page.locator("#unassigned").inner_text(), "1")
            page.locator("#queue").select_option("overdue")
            self.assertEqual(page.locator("#records tr").count(), 1)
            page.locator("#search").fill("no match")
            self.assertEqual(page.locator("#records tr").count(), 0)
            page.locator("#search").fill("configuration")
            self.assertEqual(page.locator("#records tr").count(), 1)
            page.locator("#search").fill("")
            page.locator("#queue").select_option("all")
            page.locator("#sort").select_option("deadline")
            page.locator("#filter").select_option("Needs review")
            self.assertEqual(page.locator("#records tr").count(), 0)
            page.locator("#filter").select_option("All")
            with page.expect_download() as event:
                page.get_by_role("button", name="Export review JSON").click()
            file = Path(self.temp.name) / "export.json"
            event.value.save_as(str(file))
            data = json.loads(file.read_text(encoding="utf-8"))
            self.assertEqual(data["records"][0]["title"], "Sample configuration")
            page.get_by_role("button", name="Delete").click()
            self.assertEqual(page.locator("#total").inner_text(), "0")
            page.locator("#file").set_input_files(str(file))
            page.wait_for_function("document.getElementById('total').textContent === '1'")
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"))
            self.assertEqual(errors, [])
            ctx.close()

    def test_desktop_chromium(self):
        self.exercise(self.pw.chromium, {"viewport": {"width": 1440, "height": 900}, "color_scheme": "dark"})

    def test_android_chromium(self):
        self.exercise(self.pw.chromium, {**self.pw.devices["Pixel 7"], "color_scheme": "dark"})

    def test_ios_webkit(self):
        self.exercise(self.pw.webkit, {**self.pw.devices["iPhone 13"], "color_scheme": "light"})

if __name__ == "__main__":
    unittest.main(verbosity=2)
