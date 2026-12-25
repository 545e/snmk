"""Regression checks for the V4 drawer and deferred initialization."""

import builtins
import subprocess
import sys
from pathlib import Path

from bs4 import BeautifulSoup
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "web" / "static"


def test_plugin_manager_import_defers_discovery_and_shares_instance(tmp_path):
    import os

    subprocess.run(
        [sys.executable, "-c", """
import sys
import plugins.plugin_manager
from plugins import plugin_manager
from plugins.plugin_manager import SecurityPluginManager, plugin_manager as singleton
assert singleton is plugin_manager
assert "plugins.owasp_plugins" not in sys.modules
calls = []
def init(self):
    calls.append(self)
    self.plugins = {}
SecurityPluginManager.__init__ = init
assert singleton.plugins is plugin_manager.plugins
assert len(calls) == 1
"""],
        cwd=ROOT, env={**os.environ, "SNMK_DB_PATH": str(tmp_path / "plugins.db")},
        check=True, timeout=60,
    )


def test_optional_capture_dependency_is_loaded_only_on_use(monkeypatch, tmp_path):
    from services.pcap_service import engine as pcap_engine

    # Earlier PCAP tests may already have populated the lazy loader cache.
    # Restore its prior value automatically after this test.
    monkeypatch.setattr(pcap_engine, "SCAPY_AVAILABLE", None)
    original = builtins.__import__
    imports = []

    def unavailable(name, *args, **kwargs):
        if name == "scapy.all":
            imports.append(name)
            raise PermissionError("private diagnostic")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", unavailable)
    engine = pcap_engine.PcapAnalyzerEngine()
    assert not imports
    capture = tmp_path / "empty.pcap"
    capture.touch()
    result = engine.analyze_file(str(capture))
    assert imports == ["scapy.all"]
    assert result.status == "FAILED"
    assert result.findings[0].flag_name == "TOOL_UNAVAILABLE"
    assert "private diagnostic" not in result.findings[0].description


def test_copilot_drawer_keyboard_and_mobile_layout():
    html = BeautifulSoup((STATIC / "index.html").read_text(encoding="utf-8"), "html.parser")
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    handlers = js[js.index("let copilotReturnFocus"):js.index("// ===", js.index("let copilotReturnFocus"))]
    handlers += js[js.index("function toggleAiCopilotDrawer"):js.index("function handleCopilotKeydown")]
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.route("**/*", lambda route: route.abort())
        page.set_content(str(html.select_one("#aiCopilotToggle")) + str(html.select_one("#aiCopilotDrawer")))
        for css in ("styles.css", "snmk-enhance.css"):
            page.add_style_tag(path=STATIC / css)
        page.add_script_tag(content="function loadAiAgents() {}\n" + handlers)
        trigger = page.locator("#aiCopilotToggle")
        drawer = page.locator("#aiCopilotDrawer")
        for width in (360, 1280):
            page.set_viewport_size({"width": width, "height": 760})
            expect(drawer).to_be_hidden()
            trigger.focus()
            trigger.press("Enter")
            expect(trigger).to_have_attribute("aria-expanded", "true")
            expect(page.locator("#aiCopilotInput")).to_be_focused()
            expect(drawer).to_be_in_viewport()
            close = page.get_by_role("button", name="Close AI Copilot")
            expect(close).to_be_in_viewport()
            page.keyboard.press("Escape")
            expect(drawer).to_be_hidden()
            expect(trigger).to_be_focused()
            expect(trigger).to_have_attribute("aria-expanded", "false")
            page.evaluate("openAiCopilotDrawer()")
            close.click()
            expect(drawer).to_be_hidden()
        browser.close()
