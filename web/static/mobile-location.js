// The share payload stays on this device until the user copies or shares it.
export function mountGPS(host, app) {
  host.innerHTML = `
    <p>Uses this device's browser, independently of any phone number. Live mode stays on screen for up to 5 minutes. Only the latest reading is kept.</p>
    <div><button data-once>Get location</button><button data-live>Start live view</button>
    <button data-stop disabled>Stop</button><button data-clear>Clear GPS</button></div>
    <p role="status" data-status>Location permission is requested only when you start.</p>
    <output data-reading></output>
    <div data-actions hidden><button data-copy>Copy reading</button><button data-share>Share once</button>
    <button data-maps>Open in Google Maps</button></div>
    <p data-notice role="status"></p>` + (app ? `
    <p>Viewing a point may request map tiles for the area. Choose Offline for local viewing.</p>
    <button data-plot disabled>View on map</button>
    <hr><strong>Receive from a phone</strong>
    <p data-help>Send the page link. The owner chooses whether to send a reading back through their preferred messaging app.</p>
    <div data-links><button data-qr>Show QR code</button><button data-link>Copy page link</button>
    <p data-url></p><canvas hidden aria-label="QR code for the sharing page"></canvas></div>
    <label>Paste a shared reading or latitude, longitude
    <textarea data-import rows="2" maxlength="200" autocomplete="off"></textarea></label>
    <button data-preview>Review shared point</button>` : "");
  const get = name => host.querySelector("[data-" + name + "]");
  const status = message => { get("status").textContent = message; };
  const notice = message => { get("notice").textContent = message; };
  const markerId = "mobile_gps_preview";
  let watch = null, timer, generation = 0, reading = null;
  function removePoint() {
    if (!app) return;
    const state = app.state;
    const old = state.markerRecords[markerId];
    if (old && state.lastMarker && state.lastMarker.label === old.label) {
      state.lastMarker = null;
      state.accuracy = null;
    }
    app.removeMarker(markerId);
    document.querySelector('.v4-selected-marker-card[data-marker-id="mobile_gps_preview"]')?.remove();
    app.updateStatusBar();
  }
  function stop() {
    generation++;
    if (watch !== null) navigator.geolocation.clearWatch(watch);
    watch = null;
    clearTimeout(timer);
    if (!get("stop").disabled) status("Stopped. Any displayed reading is a snapshot.");
    get("stop").disabled = true;
  }
  function clear() {
    stop();
    removePoint();
    reading = null;
    get("reading").textContent = "";
    get("actions").hidden = true;
    if (app) {
      get("plot").disabled = true;
      get("import").value = "";
    }
    notice("");
    status("No reading selected.");
  }
  function display(lat, lng, radius, time, shared) {
    if (![lat, lng].every(Number.isFinite) || Math.abs(lat) > 90 || Math.abs(lng) > 180 ||
        (radius !== null && (!Number.isFinite(radius) || radius <= 0 || radius > 40000000)) ||
        (time !== null && (!Number.isFinite(time) || time > Date.now() + 5000 || time < 0))) {
      clear();
      status("Invalid coordinates, radius or timestamp.");
      return;
    }
    removePoint();
    const point = lat.toFixed(6) + ", " + lng.toFixed(6);
    const payload = time !== null && radius !== null
      ? "SNMK GPS | " + point + " | " + Math.ceil(radius) + " m | " + new Date(time).toISOString()
      : point;
    reading = { lat, lng, radius, time, shared, payload };
    get("reading").textContent = (shared ? "Shared · unverified" : "Browser estimate") + "\n" + point +
      "\n" + (radius === null ? "Unknown accuracy" : "Radius ±" + Math.ceil(radius) + " m") +
      "\n" + (time === null ? "Time unknown" : new Date(time).toLocaleString());
    get("actions").hidden = false;
    get("share").hidden = !navigator.share;
    const coarse = radius > 1000;
    get("maps").disabled = coarse;
    if (app) get("plot").disabled = coarse;
    notice(coarse ? "Estimate too broad for a pin. Try again outdoors." : "");
  }
  function start(live) {
    clear();
    if (!window.isSecureContext || !navigator.geolocation) {
      status("Use HTTPS or localhost in a browser with location support.");
      return;
    }
    const id = generation;
    get("stop").disabled = false;
    status("Waiting for permission and a fresh reading…");
    function success(position) {
      if (generation !== id) return;
      if (!live) stop();
      const c = position.coords;
      if (!Number.isFinite(position.timestamp) || Date.now() - position.timestamp > 30000 ||
          !Number.isFinite(c.accuracy)) {
        clear();
        status("Stale or incomplete location. Retry.");
        return;
      }
      status(live ? "Live on this device only · Stop to freeze a reading." : "One-time estimate");
      display(c.latitude, c.longitude, c.accuracy, position.timestamp, false);
    }
    function fail(error) {
      if (generation !== id) return;
      clear();
      status(({1:"Permission denied. Check browser location settings.", 2:"Location unavailable.", 3:"Location timed out."})[error.code] || "Location failed.");
    }
    const options = { enableHighAccuracy: true, maximumAge: 0, timeout: 15000 };
    try {
      if (live) {
        watch = navigator.geolocation.watchPosition(success, fail, options);
        timer = setTimeout(stop, 300000);
      } else navigator.geolocation.getCurrentPosition(success, fail, options);
    } catch (error) { fail(error); }
  }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); notice("Copied to clipboard."); }
    catch { notice("Clipboard unavailable. Select the displayed text to copy it."); }
  }
  get("once").onclick = () => start(false);
  get("live").onclick = () => start(true);
  get("stop").onclick = stop;
  get("clear").onclick = clear;
  get("copy").onclick = () => { stop(); if (reading) copy(reading.payload); };
  get("share").onclick = async () => {
    stop();
    if (!reading) return;
    try { await navigator.share({text: reading.payload}); }
    catch (error) { if (error.name !== "AbortError") notice("Sharing unavailable. Try Copy reading."); }
  };
  get("maps").onclick = () => {
    stop();
    if (reading && reading.radius <= 1000 && confirm("Send these coordinates to Google Maps?")) {
      window.open("https://www.google.com/maps/search/?api=1&query=" +
        encodeURIComponent(reading.lat + "," + reading.lng), "_blank", "noopener,noreferrer");
    }
  };
  document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); });
  window.addEventListener("pagehide", clear);
  window.addEventListener("hashchange", stop);
  if (!app) return;
  app.stopMobileGPS = stop;
  app.clearMobileGPS = clear;
  get("import").oninput = () => {
    const value = get("import").value;
    clear();
    get("import").value = value;
  };
  get("preview").onclick = () => {
    const text = get("import").value.trim();
    const match = /^SNMK GPS \| (.+?) \| (\d+) m \| (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z)$/.exec(text);
    const pair = app.util.parseCoordinates(match ? match[1] : text);
    if (!pair) { status("Paste a complete SNMK reading or coordinate pair."); return; }
    stop();
    status("Shared snapshot. The sender and time are unverified.");
    display(pair.lat, pair.lng, match ? Number(match[2]) : null, match ? Date.parse(match[3]) : null, true);
  };
  get("plot").onclick = () => {
    stop();
    if (!reading || reading.radius > 1000) return;
    const {lat,lng,radius,time,shared} = reading;
    const label = shared ? "Shared GPS snapshot" : "Mobile panel · this device";
    const marker = app.addMarker("unverified", [lat,lng], label, radius, {
      marker_id: markerId, layer_key: "shared", inspector_tab: "phone",
      source_provider: shared ? "User-supplied snapshot" : "Browser Geolocation API",
      source_type: shared ? "user_shared" : "browser_geolocation",
      observed_at: time === null ? "Unknown" : new Date(time).toISOString(),
      verification_status: "Unverified snapshot", geographic_precision: radius ? "Estimated area" : "Unknown",
      limitations: "Independent of the entered phone number."
    });
    if (!marker) return notice("Map unavailable.");
    const circle = app.state.markerRecords[markerId].circle;
    if (circle) app.state.map.fitBounds(circle.getBounds(), {maxZoom:17, padding:[24,24]});
    else app.state.map.setView([lat,lng], 14);
    notice("Snapshot plotted on the Shared layer.");
  };
  const url = new URL("/static/mobile-location.html", location.origin);
  if (url.protocol !== "https:" || /^(localhost|127\..*|\[::1\]|0\.0\.0\.0)$/.test(url.hostname)) {
    get("links").hidden = true;
    get("help").textContent = "Phone links require a trusted HTTPS address reachable from the phone. On localhost, paste coordinates shared by the phone owner.";
    return;
  }
  get("url").textContent = url.href;
  get("link").onclick = () => copy(url.href);
  get("qr").onclick = async () => {
    const canvas = host.querySelector("canvas");
    if (!canvas.hidden) { canvas.hidden = true; get("qr").textContent = "Show QR code"; return; }
    try {
      const data = await app.util.api("/api/map/phone/location-qr");
      if (data.url !== url.href) throw new Error("Origin mismatch");
      const size = data.matrix.length;
      canvas.width = canvas.height = size * 5;
      const ctx = canvas.getContext("2d");
      data.matrix.forEach((row,y) => row.forEach((bit,x) => {
        ctx.fillStyle = bit ? "#000" : "#fff";
        ctx.fillRect(x*5,y*5,5,5);
      }));
      canvas.hidden = false;
      get("qr").textContent = "Hide QR code";
    } catch { notice("QR unavailable. Copy the page link instead."); }
  };
}
const standalone = document.getElementById("gpsStandalone");
if (standalone) mountGPS(standalone, null);
