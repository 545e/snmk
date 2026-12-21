/* Only Network Overview can remember an explicit street-map choice. */
window.snmkBaseMap = function (container, button, note) {
  const bounds = [[-85.05112878, -180], [85.05112878, 180]];
  // Dynamic workspace CSS may finish loading after Leaflet calculates its zoom.
  if (!container.clientHeight) container.style.height = "clamp(300px, 42vh, 510px)";
  const map = L.map(container, {
    zoomAnimation: false,
    minZoom: 0, maxZoom: 6, zoomSnap: 0.1, scrollWheelZoom: false,
    maxBounds: bounds, maxBoundsViscosity: 1,
  });
  container.snmkLeaflet = map;
  const overview = L.imageOverlay("/static/map-world.svg", bounds, {
    pane: "tilePane", alt: "Generalized world coastlines", attribution: "Natural Earth",
    className: "snmk-world",
  }).addTo(map);
  let tiles;
  const network = container.id === "mapLeafletContainer";
  const key = "snmk.network.streetTiles.v1";
  const remember = (enabled) => {
    if (!network) return;
    try {
      if (enabled) localStorage.setItem(key, "on");
      else localStorage.removeItem(key);
    } catch { /* Storage is optional. */ }
  };
  button.type = "button";
  if (network) {
    button.textContent = "Show street map";
    const bar = button.parentElement;
    if (bar && bar.parentElement === container.parentElement && bar !== container) {
      container.before(bar);
      bar.style.cssText = "display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:8px 0";
    }
  }
  const fitWorld = () => map.fitBounds([[-55, -175], [72, 175]], { animate: false });
  fitWorld();
  let followWorld = true;
  map.on("movestart", () => { followWorld = false; });
  note.textContent = "Offline overview · Approximate coastlines. Loading street tiles shares the viewed area with OpenStreetMap.";
  if (network) note.textContent = "Show streets via OpenStreetMap. This shares the viewed area and saves your choice in this browser.";
  const offline = (failed) => {
    if (!failed) remember(false);
    const center = map.getCenter();
    map.stop();
    if (tiles) map.removeLayer(tiles);
    tiles = null;
    map.setView(center, Math.min(map.getZoom(), 4), { animate: false });
    map.setMaxZoom(6);
    button.textContent = failed ? "Retry street tiles" : network ? "Show street map" : "Load street tiles";
    note.textContent = (failed ? "Street tiles unavailable. " : "") +
      "Offline overview · Loading tiles shares the viewed area with OpenStreetMap.";
  };
  button.onclick = () => {
    if (tiles) return offline(false);
    map.setMaxZoom(19);
    const layer = L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      attribution: "© OpenStreetMap contributors", maxZoom: 19, noWrap: true,
      className: "map-tiles-dark",
    });
    tiles = layer;
    button.textContent = "Use offline map";
    note.textContent = "Street tiles enabled · OpenStreetMap receives the viewed area.";
    let loaded = 0;
    let failed = 0;
    layer.on("loading", () => { loaded = 0; failed = 0; });
    layer.on("tileload", () => { loaded++; });
    layer.on("tileerror", () => { failed++; });
    layer.on("load", () => {
      if (tiles !== layer) return;
      if (!loaded && failed) {
        // Leaflet still uses the layer's map after dispatching its load event.
        queueMicrotask(() => {
          if (tiles === layer && !loaded && failed) offline(true);
        });
        return;
      }
      if (loaded) {
        remember(true);
        note.textContent = failed
          ? "Some street tiles are unavailable. Pan or zoom to refresh."
          : "Street map active · OpenStreetMap receives the viewed area.";
      }
    });
    map.setView(map.getCenter(), Math.max(10, map.getZoom()), { animate: false });
    layer.addTo(map);
  };
  if (network) {
    // Wait for the network marker, avoiding requests for the initial world view.
    const restore = () => {
      if (map.getZoom() < 5 || tiles) return;
      map.off("moveend", restore);
      try {
        if (localStorage.getItem(key) === "on") button.click();
      } catch { /* Leave the local overview available. */ }
    };
    map.on("moveend", restore);
  }
  overview.on("error", () => {
    note.textContent = "The local map image is missing. Check your installation. Street tiles share the viewed area with OpenStreetMap.";
  });
  const observer = new ResizeObserver(() => {
    if (!container.clientWidth || !container.clientHeight) return;
    const refit = followWorld && !tiles;
    map.invalidateSize({ animate: false });
    if (refit) {
      fitWorld();
      followWorld = true;
    }
  });
  observer.observe(container);
  map.on("unload", () => {
    delete container.snmkLeaflet;
    observer.disconnect();
    button.onclick = null;
    tiles = null;
  });
  return map;
};
