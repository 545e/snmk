/* SNMK V4 MAP workspace controller.
   Classic script (the existing app loads classic scripts). One Leaflet
   instance is created for the lifetime of the page and reused by every tab. */
(function (global) {
  "use strict";

  var NS = (global.SNMKV4 = global.SNMKV4 || {});
  var OSM = "https://tile.openstreetmap.org/{z}/{x}/{y}.png";

  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  class ApiError extends Error {
    constructor(status, code, message) {
      super(message);
      this.status = status;
      this.code = code;
    }
  }

  async function api(path, options) {
    var opts = options || {};
    var headers = Object.assign({ "X-SNMK-Map": "1" }, opts.headers || {});
    var body = opts.body;
    if (body && !(body instanceof FormData) && typeof body !== "string") {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }
    if (typeof global.apiFetch !== "function") throw new ApiError(0, "CLIENT_MISSING", "API client is not loaded");
    var res = await global.apiFetch(path, {
      method: opts.method || (body ? "POST" : "GET"),
      headers: headers,
      body: body,
      signal: opts.signal,
      cache: "no-store",
      retries: 0,
    });
    var data = {};
    try {
      data = await res.json();
    } catch (e) {
      data = {};
    }
    if (!res.ok) {
      var detail = data && data.detail;
      var code = detail && detail.code ? detail.code : "HTTP_" + res.status;
      var message = detail && detail.message ? detail.message : typeof detail === "string" ? detail : "Request failed";
      throw new ApiError(res.status, code, message);
    }
    return data;
  }

  function stateBadge(state) {
    var key = String(state || "unavailable").toLowerCase();
    return '<span class="v4-state ' + esc(key) + '">' + esc(key.replace(/_/g, " ")) + "</span>";
  }

  function kv(rows) {
    return (
      "<dl class=\"v4-kv\">" +
      rows
        .filter(function (row) {
          return row && row[1] !== undefined && row[1] !== null && row[1] !== "";
        })
        .map(function (row) {
          return "<dt>" + esc(row[0]) + "</dt><dd>" + (row[2] ? row[1] : esc(row[1])) + "</dd>";
        })
        .join("") +
      "</dl>"
    );
  }

  function utcNow() {
    return new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function haversine(a, b) {
    var R = 6371008.8;
    var toRad = function (d) {
      return (d * Math.PI) / 180;
    };
    var dLat = toRad(b.lat - a.lat);
    var dLon = toRad(b.lng - a.lng);
    var s =
      Math.sin(dLat / 2) * Math.sin(dLat / 2) +
      Math.cos(toRad(a.lat)) * Math.cos(toRad(b.lat)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
    return 2 * R * Math.asin(Math.min(1, Math.sqrt(s)));
  }

  function bearing(a, b) {
    var toRad = function (d) {
      return (d * Math.PI) / 180;
    };
    var y = Math.sin(toRad(b.lng - a.lng)) * Math.cos(toRad(b.lat));
    var x =
      Math.cos(toRad(a.lat)) * Math.sin(toRad(b.lat)) -
      Math.sin(toRad(a.lat)) * Math.cos(toRad(b.lat)) * Math.cos(toRad(b.lng - a.lng));
    return (Math.atan2(y, x) * 180) / Math.PI;
  }

  function formatDistance(m) {
    return m >= 1000 ? (m / 1000).toFixed(2) + " km" : Math.round(m) + " m";
  }

  function parseCoordinates(text) {
    var raw = String(text || "").trim();
    var pair = raw.match(/^(-?\d+(?:\.\d+)?)\s*[,;\s]\s*(-?\d+(?:\.\d+)?)$/);
    if (pair) {
      var lat = Number(pair[1]);
      var lon = Number(pair[2]);
      if (lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) return { lat: lat, lng: lon };
      return null;
    }
    var re = /(\d{1,3})\s*[°d]\s*(?:(\d{1,2})\s*['m]\s*)?(?:(\d{1,2}(?:\.\d+)?)\s*["s]\s*)?([NSEW])/gi;
    var values = {};
    var match;
    var count = 0;
    while ((match = re.exec(raw))) {
      count += 1;
      var value = Number(match[1]) + Number(match[2] || 0) / 60 + Number(match[3] || 0) / 3600;
      if (match[4].toUpperCase() === "S" || match[4].toUpperCase() === "W") value = -value;
      values[match[4].toUpperCase()] = value;
    }
    if (count !== 2) return null;
    var latitude = "N" in values ? values.N : values.S;
    var longitude = "E" in values ? values.E : values.W;
    if (latitude === undefined || longitude === undefined) return null;
    if (latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180) return null;
    return { lat: latitude, lng: longitude };
  }

  var MARKER_STYLES = {
    my_location: { color: "#2F7BFF", label: "My device location" },
    verified: { color: "#25D6A2", label: "Verified authorized location" },
    approximate: { color: "#FFB000", label: "Approximate geographic information" },
    unverified: { color: "#FF8A3D", label: "Unverified supplied coordinates" },
    evidence: { color: "#A879FF", label: "Embedded evidence coordinates" },
    threat: { color: "#FF5364", label: "Confirmed threat-associated infrastructure" },
    historical: { color: "#8A97A8", label: "Historical evidence" },
  };

  NS.util = {
    esc: esc,
    api: api,
    ApiError: ApiError,
    stateBadge: stateBadge,
    kv: kv,
    utcNow: utcNow,
    haversine: haversine,
    bearing: bearing,
    formatDistance: formatDistance,
    parseCoordinates: parseCoordinates,
    MARKER_STYLES: MARKER_STYLES,
  };

  NS.state = {
    initialized: false,
    map: null,
    markers: null,
    measureLayer: null,
    tiles: null,
    tileKey: "",
    activeTab: "phone",
    consent: false,
    measure: false,
    compare: false,
    measurePoints: [],
    comparePoints: [],
    caseId: "",
    caseOptions: [],
    lastFile: null,
    fileHistory: [],
    capabilities: null,
    panels: {},
    panelsBuilt: false,
    jobs: {},
    workspace: {},
    pending: {},
  };

  var S = NS.state;

  function toast(message) {
    var el = document.getElementById("v4MapToast");
    if (!el) return;
    el.textContent = message;
    el.classList.add("show");
    clearTimeout(el._timer);
    el._timer = setTimeout(function () {
      el.classList.remove("show");
    }, 4200);
  }
  NS.toast = toast;

  function setStatus(message) {
    var el = document.getElementById("v4MapStatus");
    if (el) el.textContent = message;
  }

  function addMarker(kind, latlng, label, accuracy) {
    if (!S.map || !S.markers) return null;
    var style = MARKER_STYLES[kind] || MARKER_STYLES.unverified;
    var marker = global.L.circleMarker(latlng, {
      radius: 8,
      color: "#06112B",
      weight: 2,
      fillColor: style.color,
      fillOpacity: 0.95,
    });
    marker.bindPopup(
      "<b>" + esc(style.label) + "</b><br>" +
        esc(label || "") +
        "<br><span class=\"v4-mono\">" + latlng.lat.toFixed(6) + ", " + latlng.lng.toFixed(6) + "</span>" +
        (accuracy ? "<br>Accuracy ±" + Math.round(accuracy) + " m" : "") +
        "<br><span class=\"v4-mono\">" + esc(utcNow()) + "</span>"
    );
    marker.addTo(S.markers);
    if (accuracy) {
      global.L.circle(latlng, { radius: accuracy, color: style.color, weight: 1, fillOpacity: 0.08, fillColor: style.color }).addTo(S.markers);
    }
    return marker;
  }
  NS.addMarker = addMarker;

  function clearMarkers() {
    if (S.markers) S.markers.clearLayers();
    if (S.measureLayer) S.measureLayer.clearLayers();
    S.measurePoints = [];
    S.comparePoints = [];
  }
  NS.clearMarkers = clearMarkers;

  function tileLayer(key) {
    if (key === "offline") return null;
    var caps = S.capabilities || {};
    var urls = caps.tile_urls || {};
    var layers = caps.layers || {};
    if (key === "satellite" || key === "hybrid") {
      if (!layers.satellite || !urls.satellite) return null;
      return global.L.tileLayer(urls.satellite, { maxZoom: 19, attribution: esc(caps.attribution || "") });
    }
    if (key === "terrain") {
      if (!layers.terrain || !urls.terrain) return null;
      return global.L.tileLayer(urls.terrain, { maxZoom: 17, attribution: esc(caps.attribution || "") });
    }
    var street = urls.street || (caps.osm_default === false ? "" : OSM);
    if (!street) return null;
    return global.L.tileLayer(street, { maxZoom: 19, attribution: esc(caps.attribution || "OpenStreetMap contributors") });
  }

  function applyLayer(key) {
    if (!S.map) return;
    if (key === "offline") {
      if (S.tiles) { S.map.removeLayer(S.tiles); S.tiles = null; }
      if (S.hybridLabels) { S.map.removeLayer(S.hybridLabels); S.hybridLabels = null; }
      S.tileKey = "offline";
      setMapPlaceholder("Offline mode", "No imagery is requested. Coordinate tools, markers and evidence still work.", "retry");
      setStatus("Layer: offline · no external request · " + utcNow());
      return;
    }
    var layer = tileLayer(key);
    if (!layer) {
      toast("That layer is not configured. Use Settings → Integrations or configure a licensed tile URL.");
      var select = document.getElementById("v4LayerSelect");
      if (select) select.value = S.tileKey || "offline";
      return;
    }
    if (!S.consent) {
      toast("Load basemap consent first: tiles disclose the viewed area to the provider.");
      var sel2 = document.getElementById("v4LayerSelect");
      if (sel2) sel2.value = S.tileKey || "offline";
      return;
    }
    if (S.tiles) S.map.removeLayer(S.tiles);
    S.tiles = layer.addTo(S.map);
    var tiles = layer;
    var tileErrors = 0;
    tiles.on("tileerror", function () {
      tileErrors += 1;
      if (S.tiles !== tiles) return;
      setMapPlaceholder("Map imagery unavailable", "The tile provider did not return imagery for " + key + ". Check the provider URL, credentials or network connection. Coordinates and offline tools still work.", "retry");
      setStatus("Layer " + key + " · imagery unavailable");
    });
    tiles.on("tileload", function () {
      if (S.tiles !== tiles || tileErrors) return;
      setMapPlaceholder(null);
      setStatus("Layer " + key + " · imagery rendered · " + utcNow());
    });
    if (key === "hybrid") {
      var labels = tileLayer("street");
      if (labels) {
        labels.setOpacity(0.35);
        labels.addTo(S.map);
        S.hybridLabels = labels;
      }
    } else if (S.hybridLabels) {
      S.map.removeLayer(S.hybridLabels);
      S.hybridLabels = null;
    }
    S.tileKey = key;
    setStatus("Layer: " + key + " · " + (S.map.getCenter().lat.toFixed(4) + ", " + S.map.getCenter().lng.toFixed(4)) + " · " + utcNow());
  }
  NS.applyLayer = applyLayer;

  function loadTiles(remember) {
    // Pressing either load button is consent for this action; only the
    // "always this session" choice is remembered.
    S.consent = true;
    if (remember) {
      try {
        sessionStorage.setItem("snmk_v4_tile_consent", "1");
      } catch (e) {
        /* storage may be disabled */
      }
    }
    var banner = document.getElementById("v4Consent");
    if (banner) banner.style.display = "none";
    var select = document.getElementById("v4LayerSelect");
    if (select && select.value === "offline") select.value = "street";
    applyLayer((select && select.value) || "street");
  }

  function setMapPlaceholder(title, detail, actions) {
    var node = document.getElementById("v4MapPlaceholder");
    if (!node) return;
    if (!title) {
      node.hidden = true;
      node.innerHTML = "";
      return;
    }
    node.hidden = false;
    node.innerHTML =
      '<div class="v4-map-placeholder-card" role="status">' +
      "<b>" + esc(title) + "</b>" +
      '<p>' + esc(detail || "") + "</p>" +
      '<div class="v4-row">' +
      (actions === "retry" ? '<button type="button" class="v4-btn primary" id="v4MapRetry">Retry imagery</button>' : "") +
      '<button type="button" class="v4-btn" id="v4MapLoadStreet">Load street imagery</button>' +
      '<button type="button" class="v4-btn ghost" id="v4MapProviderSettings">Provider settings</button>' +
      "</div></div>";
    var retry = document.getElementById("v4MapRetry");
    if (retry) retry.onclick = function () { applyLayer((document.getElementById("v4LayerSelect") || {}).value || "street"); };
    var street = document.getElementById("v4MapLoadStreet");
    if (street) street.onclick = function () { loadTiles(false); };
    var settings = document.getElementById("v4MapProviderSettings");
    if (settings) settings.onclick = function () { if (typeof window.navToView === "function") window.navToView("integrations"); };
  }

  function offlineBase() {
    if (!S.map) return;
    // No world-outline placeholder: a miniature outline on a large panel reads
    // as a broken map. Show an honest empty state with real actions instead.
    S.offlineOverlay = null;
    setMapPlaceholder("Map imagery not loaded", "No tiles were requested. Load street imagery, or stay offline and use the coordinate tools.", "retry");
  }

  function buildShell(root) {
    root.innerHTML =
      '<section class="v4-map-shell" id="v4MapShell" aria-label="SNMK V4 MAP workspace">' +
      '<header class="v4-map-top">' +
      '<div class="v4-map-brand"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#00DAFF" stroke-width="2"><path d="M12 2L3 7V12C3 17.52 6.84 22.74 12 24C17.16 22.74 21 17.52 21 12V7L12 2Z"/><circle cx="12" cy="12" r="3"/></svg><span class="v4-brand-name">SNMK MAP</span><span class="v4-tag" id="snmkV4BuildMarker" data-build="4.0.0-20261222">SNMK V4</span></div>' +
      '<div class="v4-context-strip" id="v4ContextStrip">' +
      '<span class="v4-ctx">Workspace <b id="v4CtxWorkspace">Unavailable</b></span>' +
      '<span class="v4-ctx">Project <b id="v4CtxProject">Unavailable</b></span>' +
      '<span class="v4-ctx">Scope <b id="v4CtxScope">Unavailable</b></span>' +
      '<span class="v4-ctx">Case <select id="v4CaseSelect" aria-label="Active case"><option value="">No case selected</option></select></span>' +
      '<span class="v4-ctx"><span class="v4-health-dot" id="v4HealthDot"></span><span id="v4ProviderHealth">Providers: checking</span></span>' +
      "</div>" +
      '<div class="v4-top-actions">' +
      '<button type="button" class="v4-btn ghost v4-exit-mobile" id="v4ExitMobile" title="Close the full-screen MAP">Back</button>' +
      '<button type="button" class="v4-btn ghost" id="v4LegacyBtn" title="Open the original MAP network workspace">Legacy MAP</button>' +
      '<button type="button" class="v4-btn ghost" id="v4InspectorToggle" aria-pressed="true" title="Toggle inspector (\)">Inspector</button>' +
      "</div></header>" +
      '<div class="v4-map-body">' +
      '<div class="v4-map-canvas" id="v4MapCanvas">' +
      '<div id="v4Map" role="application" aria-label="Interactive map. Use arrow keys to pan and plus or minus to zoom."></div>' +
      '<div class="v4-map-placeholder" id="v4MapPlaceholder" hidden></div>' +
      '<div class="v4-map-toolbar" role="toolbar" aria-label="Map tools">' +
      '<div class="v4-map-search"><input id="v4SearchInput" type="text" placeholder="Coordinates or authorized address" aria-label="Search coordinates or authorized address" />' +
      '<label class="v4-note" style="margin:0;border:0;padding:0;font-size:10px;display:flex;gap:4px;align-items:center"><input type="checkbox" id="v4SearchConsent" /> external</label>' +
      '<button type="button" class="v4-tool" id="v4SearchBtn" title="Search (Enter)">Go</button></div>' +
      '<button type="button" class="v4-tool" id="v4ZoomIn" aria-label="Zoom in">+</button>' +
      '<button type="button" class="v4-tool" id="v4ZoomOut" aria-label="Zoom out">−</button>' +
      '<button type="button" class="v4-tool" id="v4Recenter" title="Recenter on the last marker">Recenter</button>' +
      '<button type="button" class="v4-tool" id="v4Fullscreen" title="Fullscreen">Fullscreen</button>' +
      '<button type="button" class="v4-tool" id="v4CopyCenter" title="Copy map centre">Copy</button>' +
      '<button type="button" class="v4-tool" id="v4Measure" aria-pressed="false" title="Measure distance">Measure</button>' +
      '<button type="button" class="v4-tool" id="v4Compare" aria-pressed="false" title="Compare two points">Compare</button>' +
      '<select class="v4-tool" id="v4LayerSelect" aria-label="Map layer" style="padding:0 6px">' +
      '<option value="street" selected>Street</option><option value="satellite">Satellite</option><option value="hybrid">Hybrid</option><option value="terrain">Terrain</option><option value="offline">Offline (no imagery)</option>' +
      "</select>" +
      '<button type="button" class="v4-tool" id="v4Export" disabled title="Export depends on the map provider licence">Export</button>' +
      "</div>" +
      '<div class="v4-map-legend" aria-label="Marker legend">' +
      Object.keys(MARKER_STYLES)
        .map(function (key) {
          return '<div class="v4-legend-row"><span class="v4-swatch" style="background:' + MARKER_STYLES[key].color + '"></span>' + esc(MARKER_STYLES[key].label) + "</div>";
        })
        .join("") +
      "</div>" +
      '<div class="v4-map-status" id="v4MapStatus" role="status" aria-live="polite">Map imagery not loaded</div>' +
      '<div class="v4-map-toast" id="v4MapToast" role="status" aria-live="polite"></div>' +
      '<div class="v4-card" id="v4Consent" style="position:absolute;z-index:520;left:12px;right:12px;bottom:12px;margin:0;display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
      '<span style="font-size:11.5px;color:var(--v4-text-2);flex:1;min-width:200px">Loading street or satellite tiles discloses the viewed area to the tile provider. Staying offline makes no external request.</span>' +
      '<button type="button" class="v4-btn primary" id="v4ConsentLoad">Load street tiles</button>' +
      '<button type="button" class="v4-btn" id="v4ConsentRemember">Always this session</button>' +
      '<button type="button" class="v4-btn ghost" id="v4ConsentOffline">Stay offline</button>' +
      "</div>" +
      "</div>" +
      '<aside class="v4-inspector" id="v4Inspector" aria-label="Investigation inspector">' +
      '<div class="v4-inspector-resize" id="v4InspectorResize" role="separator" aria-orientation="vertical" aria-label="Resize inspector" tabindex="0"></div>' +
      '<button type="button" class="v4-btn v4-inspector-reopen" id="v4InspectorReopen">Open inspector</button>' +
      '<button type="button" class="v4-sheet-handle" id="v4SheetHandle" aria-expanded="false" aria-controls="v4PanelArea">Inspector · drag or use arrow keys</button>' +
      '<div class="v4-tabs" id="v4Tabs" role="tablist" aria-label="MAP investigation tabs"></div>' +
      '<div class="v4-panel-scroll" id="v4PanelArea"><div class="v4-panel" id="v4Panel" role="tabpanel" tabindex="0"></div></div>' +
      '<footer class="v4-footer" id="v4Footer"><span class="v4-note" id="v4FooterNote">Select a case to enable evidence actions.</span><span class="v4-spacer"></span></footer>' +
      "</aside></div></section>";
  }

  function buildTabs() {
    var tabs = document.getElementById("v4Tabs");
    if (!tabs || tabs.childElementCount) return;
    tabs.innerHTML = (NS.panelOrder || Object.keys(NS.panels))
      .map(function (key, index) {
        var panel = NS.panels[key];
        return (
          '<button type="button" class="v4-tab" role="tab" id="v4Tab-' + esc(key) + '" aria-controls="v4Panel-' + esc(key) + '" aria-selected="' +
          (index === 0 ? "true" : "false") +
          '" tabindex="' + (index === 0 ? "0" : "-1") +
          '" data-tab="' + esc(key) + '"><span class="v4-num">0' + (index + 1) + "</span>" + esc(panel.title) + "</button>"
        );
      })
      .join("");
    tabs.addEventListener("click", function (event) {
      var button = event.target.closest("[data-tab]");
      if (button) selectTab(button.dataset.tab);
    });
    tabs.addEventListener("keydown", function (event) {
      var keys = NS.panelOrder || Object.keys(NS.panels);
      if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key)) return;
      event.preventDefault();
      var index = keys.indexOf(S.activeTab);
      if (event.key === "ArrowRight") index = (index + 1) % keys.length;
      if (event.key === "ArrowLeft") index = (index - 1 + keys.length) % keys.length;
      if (event.key === "Home") index = 0;
      if (event.key === "End") index = keys.length - 1;
      selectTab(keys[index]);
      var next = document.getElementById("v4Tab-" + keys[index]);
      if (next) next.focus();
    });
  }

  function buildPanels() {
    if (S.panelsBuilt) return;
    var host = document.getElementById("v4Panel");
    if (!host) return;
    var keys = NS.panelOrder || Object.keys(NS.panels);
    host.innerHTML = keys
      .map(function (key) {
        var panel = NS.panels[key];
        return (
          '<section class="v4-panel" id="v4Panel-' + esc(key) + '" role="tabpanel" aria-labelledby="v4Tab-' + esc(key) + '" data-panel="' + esc(key) + '"' +
          (key === S.activeTab ? "" : " hidden") +
          ">" +
          panel.render() +
          "</section>"
        );
      })
      .join("");
    keys.forEach(function (key) {
      try {
        NS.panels[key].bind(host.querySelector('[data-panel="' + key + '"]'));
      } catch (error) {
        console.error("V4 panel bind failed", key, error && error.name);
      }
    });
    S.panelsBuilt = true;
  }

  function selectTab(key, skipHistory) {
    if (!NS.panels[key]) return;
    if (S.activeTab === key && S.panelsBuilt) return;
    S.activeTab = key;
    document.querySelectorAll("#v4Tabs [data-tab]").forEach(function (button) {
      var active = button.dataset.tab === key;
      button.setAttribute("aria-selected", active ? "true" : "false");
      button.tabIndex = active ? 0 : -1;
    });
    document.querySelectorAll("#v4PanelArea [data-panel]").forEach(function (panel) {
      panel.hidden = panel.dataset.panel !== key;
    });
    var footer = document.getElementById("v4FooterNote");
    if (footer) footer.textContent = NS.panels[key].footer || "Actions apply to the selected item only.";
    if (!skipHistory) {
      try {
        var url = new URL(location.href);
        url.searchParams.set("mapTab", key);
        history.replaceState(null, "", url.toString());
      } catch (e) {
        /* history may be unavailable */
      }
    }
    if (typeof NS.panels[key].shown === "function") NS.panels[key].shown();
  }
  NS.selectTab = selectTab;

  function bindShell() {
    var shell = document.getElementById("v4MapShell");
    if (!shell || shell.dataset.bound) return;
    shell.dataset.bound = "1";

    var legacy = document.getElementById("v4LegacyBtn");
    if (legacy) legacy.onclick = function () { global.navToView("map"); };

    var exitMobile = document.getElementById("v4ExitMobile");
    if (exitMobile) exitMobile.onclick = function () { global.navToView("dashboard"); };

    var toggle = document.getElementById("v4InspectorToggle");
    if (toggle) toggle.onclick = function () {
      var inspector = document.getElementById("v4Inspector");
      setInspector(inspector.classList.contains("collapsed"));
    };

    var reopen = document.getElementById("v4InspectorReopen");
    if (reopen) reopen.onclick = function () { setInspector(true); };

    var consentLoad = document.getElementById("v4ConsentLoad");
    if (consentLoad) consentLoad.onclick = function () { loadTiles(false); };
    var consentRemember = document.getElementById("v4ConsentRemember");
    if (consentRemember) consentRemember.onclick = function () { loadTiles(true); };
    var consentOffline = document.getElementById("v4ConsentOffline");
    if (consentOffline) consentOffline.onclick = function () { document.getElementById("v4Consent").style.display = "none"; };

    var zoomIn = document.getElementById("v4ZoomIn");
    if (zoomIn) zoomIn.onclick = function () { S.map && S.map.zoomIn(); };
    var zoomOut = document.getElementById("v4ZoomOut");
    if (zoomOut) zoomOut.onclick = function () { S.map && S.map.zoomOut(); };
    var recenter = document.getElementById("v4Recenter");
    if (recenter) recenter.onclick = function () { if (S.map) S.map.setView([20, 10], 2); };
    var fullscreen = document.getElementById("v4Fullscreen");
    if (fullscreen) fullscreen.onclick = function () {
      var canvas = document.getElementById("v4MapCanvas");
      if (!document.fullscreenElement && canvas.requestFullscreen) canvas.requestFullscreen().catch(function () { toast("Fullscreen was refused"); });
      else if (document.exitFullscreen) document.exitFullscreen();
    };
    var copy = document.getElementById("v4CopyCenter");
    if (copy) copy.onclick = function () {
      if (!S.map) return;
      var center = S.map.getCenter();
      var text = center.lat.toFixed(6) + ", " + center.lng.toFixed(6);
      (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(
        function () { toast("Copied " + text); },
        function () { toast(text); }
      );
    };
    var measure = document.getElementById("v4Measure");
    if (measure) measure.onclick = function () { toggleMode("measure"); };
    var compare = document.getElementById("v4Compare");
    if (compare) compare.onclick = function () { toggleMode("compare"); };
    var layerSelect = document.getElementById("v4LayerSelect");
    if (layerSelect) layerSelect.onchange = function () { applyLayer(layerSelect.value); };
    var searchBtn = document.getElementById("v4SearchBtn");
    if (searchBtn) searchBtn.onclick = runSearch;
    var searchInput = document.getElementById("v4SearchInput");
    if (searchInput) searchInput.addEventListener("keydown", function (event) { if (event.key === "Enter") { event.preventDefault(); runSearch(); } });

    var resize = document.getElementById("v4InspectorResize");
    if (resize) {
      var dragging = false;
      var onMove = function (event) {
        if (!dragging) return;
        var width = Math.max(320, Math.min(560, window.innerWidth - event.clientX));
        shell.style.setProperty("--inspector", width + "px");
      };
      resize.addEventListener("pointerdown", function (event) { dragging = true; resize.setPointerCapture(event.pointerId); });
      resize.addEventListener("pointermove", onMove);
      resize.addEventListener("pointerup", function () { dragging = false; });
      resize.addEventListener("keydown", function (event) {
        if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
        event.preventDefault();
        var current = parseInt(getComputedStyle(document.getElementById("v4Inspector")).width, 10) || 400;
        var width = Math.max(320, Math.min(560, current + (event.key === "ArrowLeft" ? 16 : -16)));
        shell.style.setProperty("--inspector", width + "px");
      });
    }

    var sheet = document.getElementById("v4SheetHandle");
    if (sheet) {
      var startY = null;
      sheet.addEventListener("pointerdown", function (event) { startY = event.clientY; sheet.setPointerCapture(event.pointerId); });
      sheet.addEventListener("pointermove", function (event) {
        if (startY === null) return;
        if (startY - event.clientY > 28) { setSheet(true); startY = null; }
        else if (event.clientY - startY > 28) { setSheet(false); startY = null; }
      });
      sheet.addEventListener("pointerup", function () { startY = null; });
      sheet.addEventListener("keydown", function (event) {
        if (event.key === "ArrowUp" || event.key === "ArrowDown") {
          event.preventDefault();
          setSheet(event.key === "ArrowUp");
        }
      });
    }

    shell.addEventListener("keydown", function (event) {
      if (event.target.closest("input, textarea, select")) return;
      if (event.altKey && /^[1-8]$/.test(event.key)) {
        var keys = NS.panelOrder || Object.keys(NS.panels);
        selectTab(keys[Number(event.key) - 1]);
      } else if (event.key === "\\") {
        event.preventDefault();
        setInspector(document.getElementById("v4Inspector").classList.contains("collapsed"));
      } else if (event.key === "Escape") {
        S.measure = false;
        S.compare = false;
        updateModeButtons();
      }
    });
  }

  function setInspector(open) {
    var inspector = document.getElementById("v4Inspector");
    var toggle = document.getElementById("v4InspectorToggle");
    if (!inspector) return;
    inspector.classList.toggle("collapsed", !open);
    inspector.classList.toggle("expanded", open);
    if (toggle) toggle.setAttribute("aria-pressed", open ? "true" : "false");
    if (S.map) setTimeout(function () { S.map.invalidateSize(); }, 180);
  }

  function setSheet(expanded) {
    var inspector = document.getElementById("v4Inspector");
    var handle = document.getElementById("v4SheetHandle");
    if (!inspector) return;
    inspector.classList.toggle("collapsed", !expanded);
    inspector.classList.toggle("expanded", expanded);
    if (handle) handle.setAttribute("aria-expanded", expanded ? "true" : "false");
    if (S.map) setTimeout(function () { S.map.invalidateSize(); }, 180);
  }

  function toggleMode(mode) {
    if (mode === "measure") {
      S.measure = !S.measure;
      S.compare = false;
    } else {
      S.compare = !S.compare;
      S.measure = false;
    }
    S.measurePoints = [];
    S.comparePoints = [];
    if (S.measureLayer) S.measureLayer.clearLayers();
    updateModeButtons();
    toast(S.measure ? "Measure: click two points" : S.compare ? "Compare: click two points" : "Map click mode off");
  }

  function updateModeButtons() {
    var measure = document.getElementById("v4Measure");
    var compare = document.getElementById("v4Compare");
    if (measure) measure.setAttribute("aria-pressed", S.measure ? "true" : "false");
    if (compare) compare.setAttribute("aria-pressed", S.compare ? "true" : "false");
  }

  function onMapClick(event) {
    if (!S.measure && !S.compare) return;
    var points = S.measure ? S.measurePoints : S.comparePoints;
    if (points.length >= 2) points.length = 0;
    points.push(event.latlng);
    var color = S.measure ? "#00DAFF" : "#A879FF";
    global.L.circleMarker(event.latlng, { radius: 5, color: color, fillColor: color, fillOpacity: 0.9 }).addTo(S.measureLayer);
    if (points.length === 2) {
      var a = points[0];
      var b = points[1];
      var meters = haversine(a, b);
      var brg = (bearing(a, b) + 360) % 360;
      global.L.polyline([a, b], { color: color, weight: 2, dashArray: S.measure ? null : "5 5" }).addTo(S.measureLayer);
      var mid = global.L.latLng((a.lat + b.lat) / 2, (a.lng + b.lng) / 2);
      global.L.marker(mid, { icon: global.L.divIcon({ className: "", html: '<span style="background:#07182F;border:1px solid ' + color + ';color:#F4F8FF;padding:2px 6px;border-radius:5px;font:11px var(--v4-mono,monospace);white-space:nowrap">' + formatDistance(meters) + " · " + brg.toFixed(1) + "°</span>" }) }).addTo(S.measureLayer);
    }
  }

  async function runSearch() {
    var input = document.getElementById("v4SearchInput");
    if (!input || !input.value.trim()) return;
    var query = input.value.trim();
    var parsed = parseCoordinates(query);
    if (parsed) {
      S.map.setView([parsed.lat, parsed.lng], 13);
      addMarker("unverified", [parsed.lat, parsed.lng], "Searched coordinates");
      return;
    }
    var consent = document.getElementById("v4SearchConsent");
    try {
      var result = await api("/api/map/locations/resolve", { body: { query: query, confirm_external: !!(consent && consent.checked) } });
      var rows = (result.data && result.data.results) || [];
      if (!rows.length) {
        toast(result.data && result.data.reason ? result.data.reason : "No authorized match. Confirm the address before use.");
        return;
      }
      var first = rows[0];
      S.map.setView([first.latitude, first.longitude], 14);
      addMarker("approximate", [first.latitude, first.longitude], "Address match (unconfirmed) · " + first.label);
      toast("Address match is unconfirmed. Verify before relying on it.");
    } catch (error) {
      toast(error.message || "Search failed");
    }
  }

  async function loadCapabilities() {
    try {
      var caps = await api("/api/map/capabilities");
      S.capabilities = caps;
      var configured = (caps.providers || []).filter(function (p) { return p.state === "CONFIGURED"; }).length;
      var total = (caps.providers || []).length;
      var health = document.getElementById("v4ProviderHealth");
      if (health) health.textContent = "Providers: " + configured + "/" + total + " configured";
      var dot = document.getElementById("v4HealthDot");
      if (dot) dot.className = "v4-health-dot" + (configured === total ? " ok" : configured ? "" : " off");
      var select = document.getElementById("v4LayerSelect");
      if (select) {
        Array.from(select.options).forEach(function (option) {
          if (option.value === "offline") return;
          var available = option.value === "street" ? caps.layers.street : option.value === "satellite" ? caps.layers.satellite : option.value === "hybrid" ? caps.layers.hybrid : caps.layers.terrain;
          option.disabled = !available;
          option.textContent = option.textContent.replace(/ \(unavailable\)$/, "") + (available ? "" : " (unavailable)");
        });
      }
    } catch (error) {
      var health2 = document.getElementById("v4ProviderHealth");
      if (health2) health2.textContent = "Providers: unavailable";
    }
  }

  async function loadContext() {
    try {
      var ctx = await api("/api/context");
      S.workspace = ctx || {};
      var workspace = document.getElementById("v4CtxWorkspace");
      var project = document.getElementById("v4CtxProject");
      var scope = document.getElementById("v4CtxScope");
      if (workspace) workspace.textContent = ctx.workspace_name || ctx.workspace || "Default workspace";
      if (project) project.textContent = ctx.project_name || ctx.project || "No active project";
      if (scope) scope.textContent = ctx.authorized_scope || ctx.target || "Scope unavailable";
    } catch (error) {
      /* leave the explicit Unavailable labels */
    }
    try {
      var cases = await api("/api/forensics/cases?limit=100");
      var rows = cases.cases || cases.items || (Array.isArray(cases) ? cases : []);
      S.caseOptions = rows;
      var select = document.getElementById("v4CaseSelect");
      if (select) {
        select.innerHTML = '<option value="">No case selected</option>' + rows.map(function (row) {
          var id = row.id || row.case_id;
          return '<option value="' + esc(id) + '">' + esc((row.case_number ? row.case_number + " · " : "") + (row.case_name || row.name || id)) + "</option>";
        }).join("");
        var announceCase = function (value) {
          S.caseId = value;
          select.value = value;
          document.querySelectorAll(".v4-case-select").forEach(function (node) { node.value = value; });
          var note = document.getElementById("v4FooterNote");
          if (note) note.textContent = S.caseId ? "Case " + S.caseId + " selected. Evidence actions enabled." : "Select a case to enable evidence actions.";
          document.dispatchEvent(new CustomEvent("snmk:case-changed", { detail: { caseId: S.caseId } }));
        };
        select.onchange = function () { announceCase(select.value); };
        document.querySelectorAll(".v4-case-select").forEach(function (node) {
          node.innerHTML = select.innerHTML;
          node.onchange = function () { announceCase(node.value); };
        });
      }
    } catch (error) {
      /* no case list available; evidence tab allows a manual case id */
    }
  }

  function sizeShell() {
    var shell = document.getElementById("v4MapShell");
    if (!shell) return;
    if (window.innerWidth <= 900) {
      shell.style.height = window.innerHeight + "px";
      // The global header is tall on phones; bring the MAP to the top of the
      // viewport so the map and the bottom sheet are both usable.
      setTimeout(function () { shell.scrollIntoView({ block: "start" }); }, 30);
      return;
    }
    var top = shell.getBoundingClientRect().top;
    shell.style.height = Math.max(420, window.innerHeight - top) + "px";
  }

  function init() {
    var root = document.getElementById("viewMapV4");
    if (!root) return;
    if (S.initialized) {
      sizeShell();
      if (S.map) setTimeout(function () { S.map.invalidateSize(); }, 60);
      return;
    }
    S.initialized = true;
    buildShell(root);
    try {
      S.consent = sessionStorage.getItem("snmk_v4_tile_consent") === "1";
    } catch (e) {
      S.consent = false;
    }
    var banner = document.getElementById("v4Consent");
    if (banner && S.consent) banner.style.display = "none";

    S.map = global.L.map("v4Map", { zoomControl: false, preferCanvas: true, worldCopyJump: true }).setView([20, 10], 2);
    global.L.control.scale({ imperial: false }).addTo(S.map);
    S.markers = global.L.layerGroup().addTo(S.map);
    S.measureLayer = global.L.layerGroup().addTo(S.map);
    offlineBase();
    S.map.on("click", onMapClick);
    S.map.on("moveend zoomend", function () {
      var center = S.map.getCenter();
      setStatus("Layer: " + (S.tileKey || "offline outline") + " · " + center.lat.toFixed(4) + ", " + center.lng.toFixed(4) + " · zoom " + S.map.getZoom() + " · " + utcNow());
    });

    buildTabs();
    buildPanels();
    bindShell();
    sizeShell();
    window.addEventListener("resize", sizeShell);
    loadCapabilities();
    loadContext();

    if (S.consent) {
      var rememberedLayer = document.getElementById("v4LayerSelect");
      if (rememberedLayer && rememberedLayer.value === "offline") rememberedLayer.value = "street";
      applyLayer((rememberedLayer && rememberedLayer.value) || "street");
    }

    var initial = new URL(location.href).searchParams.get("mapTab");
    var moreTool = null;
    // Keep old deep links working after the V4 primary navigation regroup.
    var aliases = { website: "network", ip: "network", threat_intel: "more", evidence: "more" };
    if (aliases[initial]) {
      if (initial === "threat_intel" || initial === "evidence") moreTool = initial;
      initial = aliases[initial];
    }
    var order = NS.panelOrder || Object.keys(NS.panels);
    if (initial && NS.panels[initial] && order.indexOf(initial) >= 0) selectTab(initial, true);
    else selectTab(S.activeTab, true);
    if (moreTool && typeof NS.openMoreTool === "function") NS.openMoreTool(moreTool);
  }

  NS.init = init;
  global.initMapV4 = init;
})(window);
