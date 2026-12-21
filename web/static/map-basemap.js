/* Local overview. External tiles are requested only by the explicit button. */
window.snmkBaseMap = function (container, button, note) {
  const bounds = [[-85.05112878, -180], [85.05112878, 180]];
  // Dynamic workspace CSS may finish loading after Leaflet calculates its zoom.
  if (!container.clientHeight) container.style.height = "clamp(300px, 42vh, 510px)";
  const map = L.map(container, {
    zoomAnimation: false,
    minZoom: 0, maxZoom: 6, zoomSnap: 0.1, scrollWheelZoom: false,
    maxBounds: bounds, maxBoundsViscosity: 1,
  });
  const overview = L.imageOverlay("/static/map-world.svg", bounds, {
    pane: "tilePane", alt: "Generalized world coastlines", attribution: "Natural Earth",
    className: "snmk-world",
  }).addTo(map);
  let tiles;
  const fitWorld = () => map.fitBounds([[-55, -175], [72, 175]], { animate: false });
  fitWorld();
  let followWorld = true;
  map.on("movestart", () => { followWorld = false; });
  note.textContent = "Offline overview · Approximate coastlines. Loading street tiles shares the viewed area with OpenStreetMap.";
  const offline = (failed) => {
    const center = map.getCenter();
    map.stop();
    if (tiles) map.removeLayer(tiles);
    tiles = null;
    map.setView(center, Math.min(map.getZoom(), 4), { animate: false });
    map.setMaxZoom(6);
    button.textContent = failed ? "Retry street tiles" : "Load street tiles";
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
    layer.on("tileerror", () => {
      if (tiles === layer) offline(true);
    });
    map.setView(map.getCenter(), Math.max(10, map.getZoom()), { animate: false });
    layer.addTo(map);
  };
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
    observer.disconnect();
    button.onclick = null;
    tiles = null;
  });
  return map;
};
