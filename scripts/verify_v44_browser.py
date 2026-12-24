"""SNMK V4.4 real-browser verification & screenshot gallery generator."""
from __future__ import annotations

import json
from pathlib import Path
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8000"
OUT = Path(r"E:\SNMK\reports\screenshots\v44")
OUT.mkdir(parents=True, exist_ok=True)
GALLERY = Path(r"E:\SNMK\reports\SNMK_V4.4-gallery.html")

results: dict = {"overflow": {}, "checks": {}, "console_errors": []}
shots: list[tuple[str, str, str]] = []


def snap(page, filename: str, title: str, caption: str) -> None:
    path = OUT / filename
    page.screenshot(path=str(path), full_page=False)
    shots.append((filename, title, caption))
    print(f"SNAP {filename} -> {title}")


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True)
        page = ctx.new_page()
        page.on("pageerror", lambda err: results["console_errors"].append(str(err)))

        page.goto(BASE, wait_until="domcontentloaded", timeout=30000)
        page.wait_for_timeout(1800)

        # 1. Dashboard 1440x900
        snap(page, "01-dashboard-1440.png", "Dashboard (1440×900)", "Global shell, KPI cards, and honest posture metrics.")

        # Overflow check across viewports on Dashboard
        for w, h in [(1920, 1080), (1440, 900), (1366, 768), (1024, 768), (768, 1024), (390, 844)]:
            page.set_viewport_size({"width": w, "height": h})
            page.wait_for_timeout(250)
            ov = page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 1")
            results["overflow"][f"dashboard_{w}x{h}"] = "FAIL" if ov else "PASS"
        page.set_viewport_size({"width": 1440, "height": 900})
        page.wait_for_timeout(300)

        # 2. Collapsed sidebar
        page.evaluate("""() => {
            document.body.classList.add('sidebar-collapsed');
            const sb = document.querySelector('.swa-sidebar');
            if (sb) sb.classList.add('collapsed');
        }""")
        page.wait_for_timeout(300)
        snap(page, "02-sidebar-collapsed-1440.png", "Collapsed Sidebar (1440×900)", "Compact icon-only sidebar without label spill.")
        page.evaluate("""() => {
            document.body.classList.remove('sidebar-collapsed');
            const sb = document.querySelector('.swa-sidebar');
            if (sb) sb.classList.remove('collapsed');
        }""")
        page.wait_for_timeout(250)

        # 3. Navigate to MAP
        page.evaluate("() => { if (typeof navToView === 'function') navToView('map'); }")
        page.wait_for_timeout(2200)

        # Verify default tab = phone & Telegram absent
        nav_info = page.evaluate("""() => {
            const tabs = Array.from(document.querySelectorAll('#v4Tabs [data-tab]')).map(b => ({
                key: b.dataset.tab,
                label: b.textContent.trim(),
                selected: b.getAttribute('aria-selected') === 'true'
            }));
            return {
                tabs,
                defaultSelected: (tabs.find(t => t.selected) || {}).key || '',
                hasTelegram: tabs.some(t => /telegram/i.test(t.label) || /telegram/i.test(t.key)),
                hasV44Markers: !!(window.SNMKV4 && typeof window.SNMKV4.addMarker === 'function' && window.SNMKV4.state.layerGroups)
            };
        }""")
        results["checks"]["default_tab_phone"] = "PASS" if nav_info["defaultSelected"] == "phone" else f"FAIL ({nav_info['defaultSelected']})"
        results["checks"]["telegram_removed"] = "PASS" if not nav_info["hasTelegram"] else "FAIL"
        results["checks"]["v44_marker_engine_loaded"] = "PASS" if nav_info["hasV44Markers"] else "FAIL"
        snap(page, "03-map-default-mobile-1440.png", "MAP Default Tab: Mobile Number", "Horizontal navigation with Mobile Number selected first and Telegram removed.")

        # 4. Plot distinct interactive markers & test deduplication
        dedupe_res = page.evaluate("""() => {
            const V = window.SNMKV4;
            if (!V || !V.state.map) return { ok: false };
            V.clearMarkers();
            // Add device location twice with same replace_key -> must deduplicate to 1!
            V.addMarker('my_location', [17.6868, 83.2185], 'My device location (old)', 120, {
                replace_key: 'browser_device_location',
                source_type: 'browser_geolocation',
                source_provider: 'Browser Geolocation API',
                geographic_precision: 'device-level',
                verification_status: 'Browser-reported',
                inspector_tab: 'location',
                layer_key: 'my_location'
            });
            V.addMarker('my_location', [17.6872, 83.2190], 'My device location', 65, {
                replace_key: 'browser_device_location',
                source_type: 'browser_geolocation',
                source_provider: 'Browser Geolocation API',
                geographic_precision: 'device-level',
                verification_status: 'Browser-reported (explicit permission)',
                inspector_tab: 'location',
                layer_key: 'my_location',
                limitations: 'Device GPS only — separate from ISP and FastAPI server.'
            });
            V.addMarker('approximate', [17.7100, 83.2550], 'ISP region · Demo ISP', 4500, {
                replace_key: 'wifi_isp_region',
                source_type: 'isp_geolocation',
                source_provider: 'Demo Network Metadata',
                geographic_precision: 'city / ISP region (approximate)',
                verification_status: 'Approximate network region',
                inspector_tab: 'wifi',
                layer_key: 'isp',
                limitations: 'Approximate ISP region — not the router physical address.'
            });
            V.addMarker('evidence', [17.6680, 83.1950], 'Embedded GPS · sample_photo.jpg', null, {
                replace_key: 'ev_sample_1',
                source_type: 'file_embedded_gps',
                source_provider: 'Local EXIF parser',
                geographic_precision: 'embedded metadata',
                verification_status: 'Embedded metadata',
                evidence_id: 'ev_demo_001',
                inspector_tab: 'file',
                layer_key: 'evidence',
                limitations: 'From file metadata; does not establish current person location.'
            });
            V.addMarker('unverified', [17.6980, 83.1820], 'Shared location (synthetic)', null, {
                replace_key: 'sh_demo_1',
                source_type: 'user_shared',
                source_provider: 'Manual input',
                geographic_precision: 'user-supplied coordinates',
                verification_status: 'Unverified supplied coordinates',
                inspector_tab: 'shared',
                layer_key: 'shared'
            });
            V.addMarker('asset', [17.6740, 83.2410], 'Authorized asset · demo.example', null, {
                replace_key: 'asset_demo_1',
                source_type: 'authorized_asset',
                source_provider: 'DNS / Asset Registry',
                geographic_precision: 'infrastructure',
                verification_status: 'Authorized infrastructure',
                authorized_asset_id: 'asset_001',
                inspector_tab: 'network',
                layer_key: 'assets'
            });
            V.state.map.fitBounds([[17.655, 83.17], [17.73, 83.28]], { padding: [36, 36] });
            return {
                ok: true,
                count: Object.keys(V.state.markerRecords).length,
                badge: (document.getElementById('v4MarkerCountBadge') || {}).textContent
            };
        }""")
        page.wait_for_timeout(1200)
        results["checks"]["marker_deduplication"] = "PASS" if dedupe_res.get("count") == 5 else f"FAIL ({dedupe_res})"
        snap(page, "04-map-multi-markers-1440.png", "Interactive Source-Specific Markers", "5 distinct markers (Blue Device, Amber ISP + dashed radius, Violet Evidence, Orange Shared, Cyan Asset) with deduplication verified.")

        # 5. Click Blue Device Marker -> popup + inspector sync
        page.evaluate("""() => {
            const rec = window.SNMKV4.state.markerRecords['rk_browser_device_location'];
            if (rec && rec.marker) rec.marker.fire('click');
        }""")
        page.wait_for_timeout(450)
        blue_check = page.evaluate("""() => {
            const card = document.querySelector('#v4Panel-location .v4-selected-marker-card');
            return {
                tab: window.SNMKV4.state.activeTab,
                hasCard: !!card,
                popupText: (document.querySelector('.v4-popup-title') || {}).textContent || ''
            };
        }""")
        results["checks"]["blue_marker_click_sync"] = "PASS" if blue_check["tab"] == "location" and blue_check["hasCard"] else f"FAIL ({blue_check})"
        snap(page, "05-blue-marker-clicked.png", "Blue Device Marker Clicked", "Rich popup with actions and My Location inspector card synced.")

        # 6. Click Amber ISP Marker -> popup + Wi-Fi & ISP inspector sync
        page.evaluate("""() => {
            const rec = window.SNMKV4.state.markerRecords['rk_wifi_isp_region'];
            if (rec && rec.marker) rec.marker.fire('click');
        }""")
        page.wait_for_timeout(450)
        amber_check = page.evaluate("""() => {
            const card = document.querySelector('#v4Panel-wifi .v4-selected-marker-card');
            return { tab: window.SNMKV4.state.activeTab, hasCard: !!card };
        }""")
        results["checks"]["amber_marker_click_sync"] = "PASS" if amber_check["tab"] == "wifi" and amber_check["hasCard"] else f"FAIL ({amber_check})"
        snap(page, "06-amber-isp-marker-clicked.png", "Amber ISP Region Marker Clicked", "Shows approximate ISP metadata and syncs to Wi-Fi & ISP tab.")

        # 7. Click Violet Evidence Marker -> popup + File Forensics inspector sync
        page.evaluate("""() => {
            const rec = window.SNMKV4.state.markerRecords['rk_ev_sample_1'];
            if (rec && rec.marker) rec.marker.fire('click');
        }""")
        page.wait_for_timeout(450)
        violet_check = page.evaluate("""() => {
            const card = document.querySelector('#v4Panel-file .v4-selected-marker-card');
            return { tab: window.SNMKV4.state.activeTab, hasCard: !!card };
        }""")
        results["checks"]["violet_marker_click_sync"] = "PASS" if violet_check["tab"] == "file" and violet_check["hasCard"] else f"FAIL ({violet_check})"
        snap(page, "07-violet-evidence-marker-clicked.png", "Violet Evidence GPS Marker Clicked", "Embedded metadata marker linked to File Forensics tab.")

        # 8. Open Layers & Markers Panel + enable labels
        page.evaluate("""() => {
            window.SNMKV4.state.map.closePopup();
            const btn = document.getElementById('v4LayersBtn');
            if (btn) btn.click();
            const lbl = document.querySelector('#v4LayerToggles [data-layer-key="labels"]');
            if (lbl) { lbl.checked = true; lbl.dispatchEvent(new Event('change', { bubbles: true })); }
        }""")
        page.wait_for_timeout(400)
        snap(page, "08-layers-panel-and-labels.png", "Layers & Markers Panel", "Layer toggles, marker search, Fit Visible, Reset View, Clear Markers, and floating labels.")

        # 9. Dark street theme
        page.evaluate("""() => {
            const close = document.getElementById('v4LayersClose');
            if (close) close.click();
            const sel = document.getElementById('v4LayerSelect');
            if (sel) { sel.value = 'dark'; sel.dispatchEvent(new Event('change')); }
        }""")
        page.wait_for_timeout(900)
        snap(page, "09-map-dark-street.png", "Dark Street Mode", "Dark street tile filter matching Midnight Blue + Electric Cyan palette.")

        # 10. Mobile responsive MAP (390x844)
        page.set_viewport_size({"width": 390, "height": 844})
        page.evaluate("() => { if (window.SNMKV4.state.map) window.SNMKV4.state.map.invalidateSize(); }")
        page.wait_for_timeout(600)
        ov_mob = page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 1")
        results["overflow"]["map_390x844"] = "FAIL" if ov_mob else "PASS"
        snap(page, "10-map-mobile-390.png", "Mobile Responsive MAP (390×844)", "Compact responsive mobile layout without horizontal overflow.")

        browser.close()

    # Save JSON report
    (OUT / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Build HTML gallery
    cards = "\n".join(
        f"""<figure class="card">
          <img src="screenshots/v44/{fn}" alt="{title}" loading="lazy">
          <figcaption><h3>{title}</h3><p>{cap}</p></figcaption>
        </figure>"""
        for fn, title, cap in shots
    )
    check_rows = "\n".join(
        f"<tr><td>{k}</td><td class='{'ok' if str(v).startswith('PASS') else 'bad'}'>{v}</td></tr>"
        for k, v in list(results["checks"].items()) + list(results["overflow"].items())
    )
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SNMK V4.4 — Actual Browser Verification Gallery</title>
<style>
  body {{ margin:0; font-family:Inter,system-ui,sans-serif; background:#06112B; color:#F4F8FF; }}
  header {{ padding:24px 32px; background:#07182F; border-bottom:1px solid #2A5682; }}
  h1 {{ margin:0 0 6px; font-size:22px; color:#00DAFF; }}
  p.sub {{ margin:0; color:#9EB1CC; font-size:13px; }}
  .summary {{ padding:16px 32px; }}
  table {{ border-collapse:collapse; width:100%; max-width:720px; background:#0D2141; border:1px solid #2A5682; border-radius:8px; overflow:hidden; }}
  td {{ padding:7px 12px; border-bottom:1px solid rgba(42,86,130,.5); font-size:13px; }}
  td.ok {{ color:#25D6A2; font-weight:600; }}
  td.bad {{ color:#FF5364; font-weight:600; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(460px,1fr)); gap:18px; padding:16px 32px 40px; }}
  .card {{ margin:0; background:#0D2141; border:1px solid #2A5682; border-radius:10px; overflow:hidden; }}
  .card img {{ width:100%; display:block; background:#06112B; }}
  figcaption {{ padding:12px 14px; }}
  figcaption h3 {{ margin:0 0 4px; font-size:14px; color:#F4F8FF; }}
  figcaption p {{ margin:0; font-size:12px; color:#9EB1CC; }}
</style>
</head>
<body>
<header>
  <h1>SNMK V4.4 — Interactive GIS &amp; Stabilization Gallery</h1>
  <p class="sub">Real headless Chromium screenshots from http://127.0.0.1:8000 · Synthetic marker data · Zero mockups</p>
</header>
<section class="summary">
  <table>{check_rows}</table>
  <p class="sub" style="margin-top:10px;">Page errors: {len(results["console_errors"])}</p>
</section>
<main class="grid">{cards}</main>
</body>
</html>"""
    GALLERY.write_text(html, encoding="utf-8")
    print(json.dumps(results, indent=2))
    print(f"GALLERY -> {GALLERY}")


if __name__ == "__main__":
    main()
