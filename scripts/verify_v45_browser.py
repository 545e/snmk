"""SNMK V4.5 isolated review-instance browser verification & gallery generator."""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8015"
ROOT = Path(r"E:\SNMK-V4.5")
OUT = ROOT / "reports" / "screenshots" / "v45"
OUT.mkdir(parents=True, exist_ok=True)
GALLERY = ROOT / "reports" / "SNMK_V4.5-gallery.html"
PYTHON = r"E:\SNMK\venv\Scripts\python.exe"

results: dict = {"checks": {}, "overflow": {}, "console_errors": []}
shots: list[tuple[str, str, str]] = []


def wait_ready(timeout: int = 30) -> bool:
    import urllib.request

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{BASE}/api/map/health", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def snap(page, fn: str, title: str, cap: str) -> None:
    page.screenshot(path=str(OUT / fn), full_page=False)
    shots.append((fn, title, cap))
    print(f"SNAP {fn} -> {title}")


def main() -> None:
    proc = subprocess.Popen(
        [PYTHON, "-m", "uvicorn", "web.server:app", "--host", "127.0.0.1", "--port", "8015", "--log-level", "warning"],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_ready(35):
            print("ERROR: isolated server on 8015 did not become ready", file=sys.stderr)
            sys.exit(1)

        with sync_playwright() as p:
            browser = p.chromium.launch()
            ctx = browser.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True)
            page = ctx.new_page()
            page.on("pageerror", lambda err: results["console_errors"].append(str(err)))

            page.goto(BASE, wait_until="domcontentloaded", timeout=30000)
            page.wait_for_timeout(1600)
            snap(page, "01-dashboard.png", "Dashboard (1440×900)", "SNMK V4.5 isolated review instance.")

            page.evaluate("() => { if (typeof navToView === 'function') navToView('map'); }")
            page.wait_for_timeout(2000)

            nav = page.evaluate("""() => {
                const tabs = Array.from(document.querySelectorAll('#v4Tabs [data-tab]')).map(b => ({
                    key: b.dataset.tab,
                    label: b.textContent.trim(),
                    selected: b.getAttribute('aria-selected') === 'true'
                }));
                return {
                    count: tabs.length,
                    keys: tabs.map(t => t.key),
                    defaultKey: (tabs.find(t => t.selected) || {}).key || '',
                    hasTelegram: tabs.some(t => /telegram/i.test(t.label) || /telegram/i.test(t.key)),
                };
            }""")
            results["checks"]["default_tab_phone"] = "PASS" if nav["defaultKey"] == "phone" else f"FAIL ({nav['defaultKey']})"
            results["checks"]["telegram_removed"] = "PASS" if not nav["hasTelegram"] else "FAIL"
            results["checks"]["v45_primary_tabs_present"] = "PASS" if all(k in nav["keys"] for k in ("phone", "email", "mobile_geo", "location", "wifi", "shared", "network", "file", "threat_intel", "evidence", "more")) else f"FAIL ({nav['keys']})"

            snap(page, "02-map-mobile-number.png", "MAP Default: Mobile Number", "V4.5 primary navigation with Mobile Number first and Telegram removed.")

            # Mobile Geolocation tab
            page.evaluate("() => window.SNMKV4.selectTab('mobile_geo')")
            page.wait_for_timeout(700)
            snap(page, "03-map-mobile-geolocation.png", "Mobile Geolocation Module", "Browser GPS, authorized enrolled devices, and policy-gated voluntary sharing sessions.")

            # Wi-Fi & ISP + Discover Topology
            page.evaluate("() => window.SNMKV4.selectTab('wifi')")
            page.wait_for_timeout(400)
            page.evaluate("() => { const b = document.getElementById('v45TopoGo'); if (b) b.click(); }")
            page.wait_for_timeout(1500)
            snap(page, "04-map-wifi-topology.png", "Wi-Fi & ISP + Network Topology", "Authorized Router → Access Point → Connected Devices topology view.")

            # Threat Intelligence tab
            page.evaluate("() => window.SNMKV4.selectTab('threat_intel')")
            page.wait_for_timeout(400)
            snap(page, "05-threat-intelligence.png", "Threat Intelligence", "Promoted top-level V4.5 Threat Intelligence panel.")

            # Evidence tab
            page.evaluate("() => window.SNMKV4.selectTab('evidence')")
            page.wait_for_timeout(400)
            snap(page, "06-evidence.png", "Evidence", "Promoted top-level V4.5 Evidence registry & custody panel.")

            # Interactive markers + Dark street
            page.evaluate("""() => {
                const V = window.SNMKV4;
                V.clearMarkers();
                V.addMarker('my_location', [17.6868, 83.2185], 'Device GPS (synthetic)', 50, { replace_key: 'dev1', source_provider: 'Browser Geolocation API', inspector_tab: 'mobile_geo', layer_key: 'my_location' });
                V.addMarker('approximate', [17.7100, 83.2550], 'ISP Region (synthetic)', 4500, { replace_key: 'isp1', source_provider: 'Network Metadata', inspector_tab: 'wifi', layer_key: 'isp' });
                V.addMarker('evidence', [17.6680, 83.1950], 'Embedded EXIF GPS', null, { replace_key: 'ev1', source_provider: 'Local EXIF parser', inspector_tab: 'file', layer_key: 'evidence' });
                V.state.map.fitBounds([[17.655, 83.17], [17.73, 83.28]], { padding: [36, 36] });
                const sel = document.getElementById('v4LayerSelect');
                if (sel) { sel.value = 'dark'; sel.dispatchEvent(new Event('change')); }
                V.state.markerRecords['dev1'] && V.state.markerRecords['dev1'].marker.fire('click');
            }""")
            page.wait_for_timeout(1000)
            snap(page, "07-marker-inspector-dark.png", "Dark Street + Marker Inspector", "Dark street mode with source-specific markers and synced inspector.")

            # Tablet 768x1024
            page.set_viewport_size({"width": 768, "height": 1024})
            page.wait_for_timeout(500)
            results["overflow"]["tablet_768x1024"] = "FAIL" if page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 1") else "PASS"
            snap(page, "08-tablet-responsive.png", "Tablet Responsive (768×1024)", "MAP workspace at tablet width.")

            # Mobile 390x844
            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(500)
            results["overflow"]["mobile_390x844"] = "FAIL" if page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 1") else "PASS"
            snap(page, "09-mobile-responsive.png", "Mobile Responsive (390×844)", "MAP workspace at phone width.")

            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()

    (OUT / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    cards = "\n".join(
        f'<figure class="card"><img src="screenshots/v45/{fn}" alt="{t}" loading="lazy"><figcaption><h3>{t}</h3><p>{c}</p></figcaption></figure>'
        for fn, t, c in shots
    )
    rows = "\n".join(
        f"<tr><td>{k}</td><td class='{'ok' if str(v).startswith('PASS') else 'bad'}'>{v}</td></tr>"
        for k, v in list(results["checks"].items()) + list(results["overflow"].items())
    )
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>SNMK V4.5 Verification Gallery</title>
<style>body{{margin:0;font-family:Inter,system-ui,sans-serif;background:#06112B;color:#F4F8FF}}header{{padding:22px 30px;background:#07182F;border-bottom:1px solid #2A5682}}h1{{margin:0 0 6px;color:#00DAFF;font-size:21px}}p.sub{{margin:0;color:#9EB1CC;font-size:13px}}.summary{{padding:16px 30px}}table{{border-collapse:collapse;width:100%;max-width:720px;background:#0D2141;border:1px solid #2A5682}}td{{padding:7px 12px;border-bottom:1px solid rgba(42,86,130,.5);font-size:13px}}td.ok{{color:#25D6A2;font-weight:600}}td.bad{{color:#FF5364;font-weight:600}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:18px;padding:16px 30px 40px}}.card{{margin:0;background:#0D2141;border:1px solid #2A5682;border-radius:10px;overflow:hidden}}.card img{{width:100%;display:block}}figcaption{{padding:12px 14px}}figcaption h3{{margin:0 0 4px;font-size:14px}}figcaption p{{margin:0;font-size:12px;color:#9EB1CC}}</style>
</head><body><header><h1>SNMK V4.5 — Real Browser Verification Gallery</h1><p class="sub">Isolated review instance (127.0.0.1:8015) · Synthetic data · Zero mockups</p></header>
<section class="summary"><table>{rows}</table><p class="sub" style="margin-top:8px">Page errors: {len(results["console_errors"])}</p></section>
<main class="grid">{cards}</main></body></html>"""
    GALLERY.write_text(html, encoding="utf-8")
    print(json.dumps(results, indent=2))
    print(f"GALLERY -> {GALLERY}")


if __name__ == "__main__":
    main()
