"""Run python -m scripts.check_map_ui from a disposable test checkout."""

import os
import threading
import time

import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from playwright.sync_api import sync_playwright

from web.phone_api import router

app = FastAPI()
app.include_router(router)
app.mount("/static", StaticFiles(directory="web/static"))
app.mount("/", StaticFiles(directory="web/static", html=True))
server = uvicorn.Server(
    uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
)
threading.Thread(target=server.run, daemon=True).start()
deadline = time.monotonic() + 10
while not server.started:
    if time.monotonic() > deadline:
        raise RuntimeError("Unable to start test server")
    time.sleep(0.05)
port = server.servers[0].sockets[0].getsockname()[1]
base = f"http://127.0.0.1:{port}/"
with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
    p = b.new_page(viewport={"width": 1487, "height": 1058})
    p.on("pageerror", lambda e: print("error", str(e)[:150]))
    p.route(
        "**/*", lambda r: r.continue_() if r.request.url.startswith(base) else r.abort()
    )
    p.goto(base + "#/map")
    p.set_default_timeout(3500)
    p.wait_for_timeout(500)
    print(p.locator("#viewMap").get_attribute("class"))

    p.fill("#snmkMap input[type=tel]", "9876543210")
    p.click("#snmkMap .primary")
    p.wait_for_selector("text=Valid format")
    assert p.locator(".smMetrics b").first.inner_text() == "Valid format"

    p.click("#snmkMap button[type=reset]")
    assert p.locator("#smState").inner_text() == "Not checked"
    for w, h in [(1920, 1080), (1366, 768), (1024, 768), (390, 844), (360, 800)]:
        p.set_viewport_size({"width": w, "height": h})
        p.wait_for_timeout(300)

        box = p.locator("#snmkMap button[type=reset]").bounding_box()
        print(w, box)
        assert box["y"] + box["height"] <= h
        assert p.locator("#snmkMap").evaluate("e=>e.scrollWidth<=e.clientWidth+1")
        assert p.locator("#snmkMap nav button").all_text_contents()[:2] == [
            "Mobile Number",
            "Email",
        ]
    p.click('#snmkMap nav [data-mode="1"]')
    p.fill("#snmkMap input", "one+tag@example.org")
    p.click("#snmkMap .primary")
    p.wait_for_selector("text=Valid syntax", state="attached")

    p.click('#snmkMap nav [data-mode="0"]')
    p.click("#snmkMap .smPrivacy button")
    p.context.grant_permissions(["geolocation"])
    p.context.set_geolocation({"latitude": 0, "longitude": 0, "accuracy": 10})
    p.click("#snmkMap .primary")
    p.wait_for_selector("text=Browser device location", state="attached")
    p.wait_for_selector("#smMap .smMapEmpty")
    p.route("https://tile.openstreetmap.org/**", lambda route: route.abort())
    p.click("#smTiles")
    p.wait_for_selector("#smMap .smMapError")
    assert p.locator("#smMap .smMapError").count() == 1
    p.click("#snmkMap button[type=reset]")
    p.click("#snmkMap .primary")
    p.wait_for_selector("#smMap .smMapEmpty")
    assert p.locator("#smMap .smMapError").count() == 0
    p.click('#snmkMap nav [data-mode="5"]')
    assert "Browser device location" not in p.locator("#snmkMap").inner_text()
    for i in (4, 3, 7, 8, 10, 11, 9, 0):
        if i > 5:
            p.click("#snmkMap summary")
            assert p.locator(".smNavGroup h2").all_text_contents() == [
                "Location", "Authorized tools", "Network and reports"
            ]
        p.click('#snmkMap nav [data-mode="' + str(i) + '"]')
        assert p.locator("#viewMap .map-workspace").is_visible() == (i == 9)
    b.close()
    server.should_exit = True
    print("browser checks passed")
