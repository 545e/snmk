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
    var raw = String(text || "").trim().replace(/−/g, "-")
      .replace(/[′’]/g, "'").replace(/[″”]/g, '"');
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
    var end = 0;
    while ((match = re.exec(raw))) {
      var gap = raw.slice(end, match.index).trim();
      if (gap && (!count || (gap !== "," && gap !== ";"))) return null;
      if (Number(match[2]) >= 60 || Number(match[3]) >= 60) return null;
      end = re.lastIndex;
      count += 1;
      var value = Number(match[1]) + Number(match[2] || 0) / 60 + Number(match[3] || 0) / 3600;
      if (match[4].toUpperCase() === "S" || match[4].toUpperCase() === "W") value = -value;
      values[match[4].toUpperCase()] = value;
    }
    if (count !== 2 || raw.slice(end).trim()) return null;
    var latitude = "N" in values ? values.N : values.S;
    var longitude = "E" in values ? values.E : values.W;
    if (latitude === undefined || longitude === undefined) return null;
    if (latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180) return null;
    return { lat: latitude, lng: longitude };
  }

  var MARKER_STYLES = {
    saved: {
      color: "#A879FF", label: "Saved address", layer: "assets", tab: "phone",
      verification: "Operator record", icon: "●",
    },
    my_location: {
      color: "#2F7BFF",
      label: "My device location",
      layer: "my_location",
      tab: "location",
      verification: "Device GPS (browser)",
      icon: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/><circle cx="12" cy="12" r="7"/></svg>',
    },
    verified: {
      color: "#25D6A2",
      label: "Verified authorized location",
      layer: "assets",
      tab: "location",
      verification: "Verified",
      icon: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true"><path d="M20 10c0 6-8 12-8 12S4 16 4 10a8 8 0 1 1 16 0Z"/><path d="m9 10 2 2 4-4"/></svg>',
    },
    approximate: {
      color: "#FFB000",
      label: "Approximate ISP / network region",
      layer: "isp",
      tab: "wifi",
      verification: "Approximate",
      icon: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true"><path d="M5 12.6a11 11 0 0 1 14 0"/><path d="M8.5 16a6 6 0 0 1 7 0"/><path d="M2 9.2a16 16 0 0 1 20 0"/><circle cx="12" cy="19.5" r="1"/></svg>',
    },
    unverified: {
      color: "#FF8A3D",
      label: "Unverified shared coordinates",
      layer: "shared",
      tab: "shared",
      verification: "Unverified",
      icon: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="m8.6 13.5 6.8 4M15.4 6.5l-6.8 4"/></svg>',
    },
    asset: {
      color: "#00DAFF",
      label: "Authorized asset / infrastructure",
      layer: "assets",
      tab: "network",
      verification: "Infrastructure",
      icon: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/></svg>',
    },
    evidence: {
      color: "#A879FF",
      label: "Embedded GPS evidence",
      layer: "evidence",
      tab: "file",
      verification: "Embedded metadata",
      icon: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/></svg>',
    },
    threat: {
      color: "#FF5364",
      label: "Confirmed threat infrastructure",
      layer: "threat",
      tab: "network",
      verification: "Evidence-backed threat",
      icon: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true"><path d="m10.3 3.9-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3.1l-8-14a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/></svg>',
    },
    historical: {
      color: "#8A97A8",
      label: "Historical / inactive location",
      layer: "historical",
      tab: "location",
      verification: "Historical",
      icon: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    },
  };

  var LAYER_DEFS = [
    { key: "my_location", label: "My Location", color: "#2F7BFF" },
    { key: "shared", label: "Shared Locations", color: "#FF8A3D" },
    { key: "assets", label: "Authorized Assets", color: "#00DAFF" },
    { key: "network", label: "Network Infrastructure", color: "#00DAFF" },
    { key: "isp", label: "ISP Regions", color: "#FFB000" },
    { key: "evidence", label: "Evidence Locations", color: "#A879FF" },
    { key: "historical", label: "Historical Locations", color: "#8A97A8" },
    { key: "threat", label: "Verified Threat Infrastructure", color: "#FF5364" },
    { key: "ranges", label: "Distance rings", color: "#14B8A6" },
    { key: "accuracy", label: "Accuracy Areas", color: "#9EB1CC" },
    { key: "labels", label: "Marker Labels", color: "#F4F8FF" },
  ];

  // Professional 16px stroke icons for the nine primary MAP options.
  var TAB_ICONS = {
    phone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1 1 .4 2 .7 2.9a2 2 0 0 1-.5 2.1L8.1 9.9a16 16 0 0 0 6 6l1.2-1.2a2 2 0 0 1 2.1-.5c.9.3 1.9.6 2.9.7a2 2 0 0 1 1.7 2Z"/></svg>',
    email: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg>',
    location: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 10c0 6-8 12-8 12S4 16 4 10a8 8 0 1 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg>',
    wifi: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.6a11 11 0 0 1 14 0"/><path d="M8.5 16a6 6 0 0 1 7 0"/><path d="M2 9.2a16 16 0 0 1 20 0"/><circle cx="12" cy="19.5" r="1"/></svg>',
    shared: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="m8.6 13.5 6.8 4M15.4 6.5l-6.8 4"/></svg>',
    network: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15 15 0 0 1 0 20 15 15 0 0 1 0-20Z"/></svg>',
    flows: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 19V9"/><path d="M10 19V5"/><path d="M16 19v-7"/><path d="M22 19V3"/></svg>',
    file: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/></svg>',
    mobile_geo: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="7" y="2" width="10" height="20" rx="2"/><circle cx="12" cy="11" r="2.2"/><path d="M12 18h.01"/></svg>',
    threat_intel: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="M12 8v4M12 16h.01"/></svg>',
    evidence: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/></svg>',
    more: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
  };
  NS.tabIcons = TAB_ICONS;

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
    layerGroups: {},
    layerVisible: {
      my_location: true,
      shared: true,
      assets: true,
      network: true,
      isp: true,
      evidence: true,
      historical: true,
      threat: true,
      ranges: true,
      accuracy: true,
      labels: false,
    },
    markerRecords: {},
    markerSeq: 0,
    selectedMarkerId: null,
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
    initialCenter: [17.6868, 83.2185],
    initialZoom: 13,
    regionLabel: "Demo region · Visakhapatnam",
    lastMarker: null,
    accuracy: null,
    watchId: null,
    resizer: null,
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
    S.statusMessage = message || "";
    updateStatusBar();
  }

  function layerLabel(key) {
    var labels = {
      street: "Street",
      dark: "Dark street",
      light: "Light street",
      satellite: "Satellite",
      hybrid: "Hybrid",
      terrain: "Terrain",
      offline: "Offline",
    };
    return labels[key] || "Street";
  }

  function updateStatusBar() {
    if (!S.map) return;
    var center;
    var zoom;
    try {
      // Leaflet throws "Set map center and zoom first" until the map has
      // finished loading; init timers can fire before that on re-entry.
      center = S.map.getCenter();
      zoom = S.map.getZoom();
    } catch (e) {
      return;
    }
    var coords = document.getElementById("v4StatCoords");
    var shown = S.lastMarker ? S.lastMarker.latlng : center;
    if (coords) coords.textContent = (S.lastMarker ? "" : "Map center ") + shown.lat.toFixed(5) + ", " + shown.lng.toFixed(5);
    var source = document.getElementById("v4StatSource");
    if (source) source.textContent = S.lastMarker ? S.lastMarker.label : "No selection";
    var layer = document.getElementById("v4StatLayer");
    if (layer) layer.textContent = layerLabel(S.tileKey || "street");
    var zoomEl = document.getElementById("v4StatZoom");
    if (zoomEl) zoomEl.textContent = "z" + zoom;
    var accuracy = document.getElementById("v4StatAccuracy");
    if (accuracy) {
      accuracy.hidden = !S.accuracy;
      accuracy.textContent = S.accuracy ? "±" + Math.round(S.accuracy) + " m" : "";
    }
    var region = document.getElementById("v4StatRegion");
    if (region) region.textContent = S.lastMarker ? "" : S.regionLabel;
    var time = document.getElementById("v4StatTime");
    if (time) time.textContent = new Date().toISOString().slice(11, 16) + " UTC";
  }
  NS.updateStatusBar = updateStatusBar;

  function dataAge(iso) {
    if (!iso) return "just now";
    var ts = Date.parse(iso);
    if (!isFinite(ts)) return "unknown";
    var sec = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (sec < 60) return sec + "s ago";
    if (sec < 3600) return Math.round(sec / 60) + "m ago";
    if (sec < 86400) return Math.round(sec / 3600) + "h ago";
    return Math.round(sec / 86400) + "d ago";
  }

  function formatAccuracy(meters) {
    if (!meters || !isFinite(meters) || meters <= 0) return "Not supplied";
    return meters >= 1000 ? "±" + (meters / 1000).toFixed(2) + " km" : "±" + Math.round(meters) + " m";
  }

  function ensureLayerGroups() {
    if (!S.map) return;
    LAYER_DEFS.forEach(function (def) {
      if (def.key === "labels") return;
      if (!S.layerGroups[def.key]) {
        S.layerGroups[def.key] = global.L.layerGroup();
        if (S.layerVisible[def.key] !== false) S.layerGroups[def.key].addTo(S.map);
      }
    });
  }

  function makeMarkerIcon(kind, label, selected) {
    var style = MARKER_STYLES[kind] || MARKER_STYLES.unverified;
    var showLabel = !!S.layerVisible.labels && !!label;
    var html =
      '<div class="v4-gis-pin' + (selected ? " is-selected" : "") + '" style="--pin-color:' + style.color + '" data-kind="' + esc(kind) + '">' +
      '<span class="v4-gis-pin-core">' + style.icon + "</span>" +
      (showLabel ? '<span class="v4-gis-pin-label">' + esc(label) + "</span>" : "") +
      "</div>";
    return global.L.divIcon({
      className: "v4-gis-icon-wrap",
      html: html,
      iconSize: [30, 30],
      iconAnchor: [15, 15],
      popupAnchor: [0, -16],
    });
  }

  function renderSelectedMarkerInspector(record) {
    if (!record) return;
    var tabKey = record.inspector_tab || (MARKER_STYLES[record.kind] && MARKER_STYLES[record.kind].tab) || "location";
    if (NS.panels && NS.panels[tabKey]) selectTab(tabKey);
    var host = document.getElementById("v4Panel-" + tabKey);
    if (!host) return;
    var existing = host.querySelector(".v4-selected-marker-card");
    if (existing) existing.remove();
    var style = MARKER_STYLES[record.kind] || MARKER_STYLES.unverified;
    var card = document.createElement("div");
    card.className = "v4-result v4-selected-marker-card";
    card.setAttribute("data-marker-id", record.marker_id);
    card.innerHTML =
      '<div class="v4-row" style="justify-content:space-between;align-items:center">' +
      '<span class="v4-badge" style="border-color:' + style.color + ';color:' + style.color + '">' + esc(style.label) + "</span>" +
      '<button type="button" class="v4-btn ghost" data-dismiss-marker-card style="padding:2px 8px;font-size:11px">Close</button>' +
      "</div>" +
      '<h3 style="margin:6px 0 4px;font-size:14px">' + esc(record.label) + "</h3>" +
      kv([
        ["Marker ID", record.marker_id],
        ["Source", record.source_provider || record.source_type],
        ["Coordinates", record.lat.toFixed(6) + ", " + record.lng.toFixed(6)],
        ["Address", record.address || ""],
        ["Precision", record.geographic_precision],
        ["Accuracy", record.accuracy ? formatAccuracy(record.accuracy) : "Not supplied"],
        ["Verification", record.verification_status],
        ["Confidence", record.confidence_description || ""],
        ["Observed", record.observed_at + " (" + dataAge(record.observed_at) + ")"],
        ["Case", record.case_id || ""],
        ["Evidence", record.evidence_id || ""],
        ["Asset", record.authorized_asset_id || ""],
        ["Limitations", record.limitations || ""],
      ]);
    var dismiss = card.querySelector("[data-dismiss-marker-card]");
    if (dismiss) dismiss.onclick = function () { card.remove(); };
    host.insertBefore(card, host.firstChild);
    var scrollArea = document.getElementById("v4PanelArea");
    if (scrollArea) scrollArea.scrollTop = 0;
  }

  function buildPopupHtml(record) {
    var style = MARKER_STYLES[record.kind] || MARKER_STYLES.unverified;
    return (
      '<div class="v4-popup-card" data-marker-id="' + esc(record.marker_id) + '">' +
      '<div class="v4-popup-head" style="border-left:3px solid ' + style.color + ';padding-left:8px">' +
      '<div class="v4-popup-type" style="color:' + style.color + '">' + esc(style.label) + "</div>" +
      '<div class="v4-popup-title">' + esc(record.label) + "</div>" +
      "</div>" +
      '<div class="v4-popup-grid">' +
      '<span>Source</span><b>' + esc(record.source_provider || record.source_type) + "</b>" +
      '<span>Coordinates</span><b class="v4-mono">' + record.lat.toFixed(6) + ", " + record.lng.toFixed(6) + "</b>" +
      (record.address ? '<span>Address</span><b>' + esc(record.address) + "</b>" : "") +
      '<span>Precision</span><b>' + esc(record.geographic_precision) + "</b>" +
      '<span>Accuracy</span><b>' + esc(record.accuracy ? formatAccuracy(record.accuracy) : "Not supplied") + "</b>" +
      '<span>Status</span><b>' + esc(record.verification_status) + "</b>" +
      (record.confidence_description ? '<span>Confidence</span><b>' + esc(record.confidence_description) + "</b>" : "") +
      '<span>Observed</span><b class="v4-mono">' + esc(record.observed_at.slice(0, 19).replace("T", " ")) + " · " + esc(dataAge(record.observed_at)) + "</b>" +
      (record.case_id ? '<span>Case</span><b>' + esc(record.case_id) + "</b>" : "") +
      (record.evidence_id ? '<span>Evidence</span><b>' + esc(record.evidence_id) + "</b>" : "") +
      (record.authorized_asset_id ? '<span>Asset</span><b>' + esc(record.authorized_asset_id) + "</b>" : "") +
      (record.limitations ? '<span>Limitations</span><b>' + esc(record.limitations) + "</b>" : "") +
      "</div>" +
      '<div class="v4-popup-actions">' +
      '<button type="button" class="v4-btn primary" data-p-act="details">View Details</button>' +
      '<button type="button" class="v4-btn" data-p-act="copy">Copy</button>' +
      '<button type="button" class="v4-btn" data-p-act="center">Center</button>' +
      '<button type="button" class="v4-btn" data-p-act="zoom">Zoom</button>' +
      '<button type="button" class="v4-btn" data-p-act="draft">Add to Draft</button>' +
      '<button type="button" class="v4-btn ghost" data-p-act="hide">Hide</button>' +
      '<button type="button" class="v4-btn ghost" data-p-act="close">Close</button>' +
      "</div></div>"
    );
  }

  function bindPopupActions(popupEl, record) {
    if (!popupEl) return;
    popupEl.querySelectorAll("[data-p-act]").forEach(function (btn) {
      btn.onclick = function (event) {
        event.stopPropagation();
        var act = btn.getAttribute("data-p-act");
        if (act === "details") {
          renderSelectedMarkerInspector(record);
        } else if (act === "copy") {
          var txt = record.lat.toFixed(6) + ", " + record.lng.toFixed(6);
          (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(
            function () { toast("Copied " + txt); },
            function () { toast(txt); }
          );
        } else if (act === "center") {
          S.map && S.map.panTo([record.lat, record.lng]);
        } else if (act === "zoom") {
          var targetZoom = record.accuracy && record.accuracy < 250 ? 16 : record.accuracy && record.accuracy < 2000 ? 14 : record.kind === "approximate" ? 10 : 15;
          S.map && S.map.setView([record.lat, record.lng], targetZoom);
        } else if (act === "draft") {
          var rows = [];
          try { rows = JSON.parse(sessionStorage.getItem("snmk_v4_drafts") || "[]"); } catch (e) { rows = []; }
          rows.unshift({ marker: { marker_id: record.marker_id, type: record.kind, label: record.label, lat: record.lat, lng: record.lng, source: record.source_provider, accuracy: record.accuracy, verification: record.verification_status }, case_id: S.caseId || "", at: new Date().toISOString() });
          try { sessionStorage.setItem("snmk_v4_drafts", JSON.stringify(rows.slice(0, 40))); } catch (e) {}
          toast("Marker added to session draft (" + rows.length + " item(s)).");
        } else if (act === "hide") {
          removeMarker(record.marker_id);
          toast("Marker hidden from map. Stored evidence is preserved.");
        } else if (act === "close") {
          S.map && S.map.closePopup();
        }
      };
    });
  }

  function selectMarker(markerId, syncInspector) {
    if (S.selectedMarkerId && S.markerRecords[S.selectedMarkerId]) {
      var prev = S.markerRecords[S.selectedMarkerId];
      if (prev.marker) prev.marker.setIcon(makeMarkerIcon(prev.kind, prev.label, false));
    }
    S.selectedMarkerId = markerId;
    var rec = S.markerRecords[markerId];
    if (!rec) return;
    if (rec.marker) rec.marker.setIcon(makeMarkerIcon(rec.kind, rec.label, true));
    S.lastMarker = { kind: rec.kind, latlng: global.L.latLng(rec.lat, rec.lng), label: rec.label };
    S.accuracy = rec.accuracy || null;
    updateStatusBar();
    if (syncInspector !== false) renderSelectedMarkerInspector(rec);
  }
  NS.selectMarker = selectMarker;

  function removeMarker(markerId) {
    var rec = S.markerRecords[markerId];
    if (!rec) return;
    if (rec.marker && S.layerGroups[rec.layer_key]) S.layerGroups[rec.layer_key].removeLayer(rec.marker);
    if (rec.circle && S.layerGroups.accuracy) S.layerGroups.accuracy.removeLayer(rec.circle);
    if (S.markers && rec.marker) S.markers.removeLayer(rec.marker);
    if (S.selectedMarkerId === markerId) S.selectedMarkerId = null;
    delete S.markerRecords[markerId];
    updateMarkerCount();
  }
  NS.removeMarker = removeMarker;

  function updateMarkerCount() {
    var el = document.getElementById("v4MarkerCountBadge");
    var count = Object.keys(S.markerRecords).length;
    if (el) el.textContent = count ? String(count) : "0";
  }

  function refreshMarkerLabels() {
    Object.keys(S.markerRecords).forEach(function (id) {
      var rec = S.markerRecords[id];
      if (rec && rec.marker) {
        rec.marker.setIcon(makeMarkerIcon(rec.kind, rec.label, S.selectedMarkerId === id));
      }
    });
  }

  var LOW_ACCURACY_THRESHOLD_M = 1000;
  var GOOD_ACCURACY_TARGET_M = 20;
  var IMPROVE_TIMEOUT_MS = 60000;
  NS.LOW_ACCURACY_THRESHOLD_M = LOW_ACCURACY_THRESHOLD_M;
  NS.GOOD_ACCURACY_TARGET_M = GOOD_ACCURACY_TARGET_M;
  NS.IMPROVE_TIMEOUT_MS = IMPROVE_TIMEOUT_MS;

  // Shared reusable geolocation service (honest accuracy, zero silent IP fallback)
  var _geoState = { watchId: null, timer: null, attemptId: 0, startedAt: 0, best: null };

  function classifyAccuracy(meters) {
    if (typeof meters !== "number" || !isFinite(meters) || meters < 0) {
      return { key: "unavailable", label: "Accuracy unavailable", low: false };
    }
    if (meters <= 10) return { key: "very_high", label: "Very high accuracy", low: false };
    if (meters <= 50) return { key: "high", label: "High accuracy", low: false };
    if (meters <= 100) return { key: "moderate", label: "Moderate accuracy", low: false };
    if (meters <= 1000) return { key: "approximate", label: "Approximate location", low: false };
    return { key: "low", label: "LOW ACCURACY — EXACT POSITION UNAVAILABLE", low: true };
  }

  function validatePosition(pos) {
    if (!pos || !pos.coords) return null;
    var c = pos.coords;
    if (typeof c.latitude !== "number" || !isFinite(c.latitude) || c.latitude < -90 || c.latitude > 90) return null;
    if (typeof c.longitude !== "number" || !isFinite(c.longitude) || c.longitude < -180 || c.longitude > 180) return null;
    var ts = (typeof pos.timestamp === "number" && isFinite(pos.timestamp) && pos.timestamp > 0) ? pos.timestamp : Date.now();
    // Reject readings older than 2 minutes as stale
    if (Date.now() - ts > 120000) return null;
    var acc = (typeof c.accuracy === "number" && isFinite(c.accuracy) && c.accuracy >= 0) ? c.accuracy : null;
    return {
      latitude: c.latitude,
      longitude: c.longitude,
      accuracy: acc,
      altitude: (typeof c.altitude === "number" && isFinite(c.altitude)) ? c.altitude : null,
      altitudeAccuracy: (typeof c.altitudeAccuracy === "number" && isFinite(c.altitudeAccuracy)) ? c.altitudeAccuracy : null,
      heading: (typeof c.heading === "number" && isFinite(c.heading)) ? c.heading : null,
      speed: (typeof c.speed === "number" && isFinite(c.speed)) ? c.speed : null,
      timestamp: new Date(ts).toISOString(),
      rawTimestamp: ts,
      source: "Browser Device Geolocation",
      quality: classifyAccuracy(acc),
    };
  }

  function stopGeoWatch() {
    _geoState.attemptId += 1;
    if (_geoState.timer !== null) { clearTimeout(_geoState.timer); _geoState.timer = null; }
    if (_geoState.watchId !== null && navigator.geolocation) {
      navigator.geolocation.clearWatch(_geoState.watchId);
      _geoState.watchId = null;
    }
  }

  async function queryGeoPermission() {
    if (!navigator.permissions || !navigator.permissions.query) return "prompt/unavailable";
    try {
      var st = await navigator.permissions.query({ name: "geolocation" });
      return st && st.state ? st.state : "unknown";
    } catch (e) {
      return "unavailable";
    }
  }

  function platformGuidance() {
    var ua = (navigator.userAgent || "").toLowerCase();
    if (ua.indexOf("android") >= 0) return "Android: Enable Location + allow browser permission + enable Precise Location.";
    if (ua.indexOf("iphone") >= 0 || ua.indexOf("ipad") >= 0) return "iOS: Settings → Privacy & Security → Location Services → Browser → While Using + Precise Location.";
    return "Windows: Settings → Privacy & Security → Location. Note: desktops without GPS hardware report coarse Wi-Fi/OS estimates.";
  }

  NS.geo = {
    classifyAccuracy: classifyAccuracy,
    validatePosition: validatePosition,
    stopWatch: stopGeoWatch,
    queryPermission: queryGeoPermission,
    platformGuidance: platformGuidance,
    isWatching: function () { return _geoState.watchId !== null; },
    acquireOnce: function (onOk, onErr) {
      if (!navigator.geolocation) { if (onErr) onErr({ code: 0, message: "Browser does not support Geolocation API." }); return; }
      stopGeoWatch();
      var myId = _geoState.attemptId;
      var started = Date.now();
      navigator.geolocation.getCurrentPosition(
        function (pos) {
          if (myId !== _geoState.attemptId) return;
          var clean = validatePosition(pos);
          if (!clean) { if (onErr) onErr({ code: 2, message: "Received malformed or stale location reading." }); return; }
          clean.elapsedMs = Date.now() - started;
          if (onOk) onOk(clean);
        },
        function (err) {
          if (myId !== _geoState.attemptId) return;
          if (onErr) onErr(err);
        },
        { enableHighAccuracy: true, maximumAge: 0, timeout: 30000 }
      );
    },
    improveAccuracy: function (onUpdate, onDone, onErr) {
      if (!navigator.geolocation) { if (onErr) onErr({ code: 0, message: "Browser does not support Geolocation API." }); return; }
      stopGeoWatch();
      var myId = _geoState.attemptId;
      _geoState.startedAt = Date.now();
      _geoState.best = null;
      _geoState.watchId = navigator.geolocation.watchPosition(
        function (pos) {
          if (myId !== _geoState.attemptId) return;
          var clean = validatePosition(pos);
          if (!clean) return;
          clean.elapsedMs = Date.now() - _geoState.startedAt;
          if (!_geoState.best || (clean.accuracy !== null && (_geoState.best.accuracy === null || clean.accuracy < _geoState.best.accuracy))) {
            _geoState.best = clean;
          }
          if (onUpdate) onUpdate(_geoState.best, clean);
          if (clean.accuracy !== null && clean.accuracy <= GOOD_ACCURACY_TARGET_M) {
            var best = _geoState.best;
            stopGeoWatch();
            if (onDone) onDone(best, "target_reached");
          }
        },
        function (err) {
          if (myId !== _geoState.attemptId) return;
          stopGeoWatch();
          if (onErr) onErr(err);
        },
        { enableHighAccuracy: true, maximumAge: 0, timeout: 30000 }
      );
      _geoState.timer = setTimeout(function () {
        if (myId !== _geoState.attemptId) return;
        var best = _geoState.best;
        stopGeoWatch();
        if (onDone) onDone(best, "timeout_60s");
      }, IMPROVE_TIMEOUT_MS);
    },
  };

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", function () { if (document.hidden) stopGeoWatch(); });
  }
  if (typeof global.addEventListener === "function") {
    global.addEventListener("pagehide", stopGeoWatch);
  }

  function fitMapToAccuracy(latlng, accuracy) {
    if (!S.map) return;
    var pt = Array.isArray(latlng) ? global.L.latLng(Number(latlng[0]), Number(latlng[1])) : latlng;
    if (!pt || !isFinite(pt.lat) || !isFinite(pt.lng)) return;
    if (typeof accuracy === "number" && isFinite(accuracy) && accuracy > 0) {
      var dLat = accuracy / 111320;
      var cosLat = Math.max(0.1, Math.cos((pt.lat * Math.PI) / 180));
      var dLng = accuracy / (111320 * cosLat);
      var bounds = global.L.latLngBounds(
        [Math.max(-85, pt.lat - dLat), Math.max(-180, pt.lng - dLng)],
        [Math.min(85, pt.lat + dLat), Math.min(180, pt.lng + dLng)]
      );
      var capZoom = accuracy > LOW_ACCURACY_THRESHOLD_M ? 11 : accuracy > 150 ? 14 : 16;
      S.map.fitBounds(bounds, { padding: [36, 36], maxZoom: capZoom, animate: false });
      return;
    }
    // No accuracy supplied — do not zoom to misleading street-level
    S.map.setView(pt, 10);
  }
  NS.fitMapToAccuracy = fitMapToAccuracy;

  var locationGeneration = 0;
  var deviceId = "rk_browser_device_location";
  var manualId = "rk_location_manual";

  function locationMessage(message) {
    var out = document.getElementById("v4LocMineOut");
    if (out) out.textContent = message;
    if (message) toast(message);
  }

  function clearLocation() {
    ++locationGeneration;
    [deviceId, manualId].forEach(function (id) {
      var rec = S.markerRecords[id];
      if (rec && S.lastMarker && S.lastMarker.kind === rec.kind &&
          S.lastMarker.latlng.lat === rec.lat && S.lastMarker.latlng.lng === rec.lng) {
        S.lastMarker = null;
        S.accuracy = null;
      }
      removeMarker(id);
      var card = document.querySelector('.v4-selected-marker-card[data-marker-id="' + id + '"]');
      if (card) card.remove();
    });
    var summary = document.getElementById("v4LocSummary");
    if (summary) summary.textContent = "No location selected.";
    locationMessage("");
    updateStatusBar();
  }
  NS.clearLocation = clearLocation;

  function requestDeviceLocation() {
    clearLocation();
    var generation = locationGeneration;
    if (!global.isSecureContext || !navigator.geolocation) {
      locationMessage("Location requires HTTPS or localhost and browser support.");
      return;
    }
    locationMessage("Waiting for a fresh device reading…");
    navigator.geolocation.getCurrentPosition(
      function (position) {
        if (generation !== locationGeneration) return;
        var c = position.coords;
        var age = Date.now() - position.timestamp;
        if (!Number.isFinite(age) || age < -5000 || age > 30000 ||
            !Number.isFinite(c.latitude) || Math.abs(c.latitude) > 90 ||
            !Number.isFinite(c.longitude) || Math.abs(c.longitude) > 180 ||
            !Number.isFinite(c.accuracy) || c.accuracy <= 0) {
          locationMessage("Invalid or stale reading. No pin placed. Retry location.");
          return;
        }
        var radius = formatAccuracy(c.accuracy);
        if (c.accuracy > 1000) {
          locationMessage("LOW ACCURACY — EXACT POSITION UNAVAILABLE (" + radius + "). No pin placed. Retry or use Shared Mobile GPS.");
          return;
        }
        var accLabel = c.accuracy <= 20 ? "High accuracy"
          : c.accuracy <= 100 ? "Good accuracy"
          : c.accuracy <= 500 ? "Moderate accuracy"
          : "Low accuracy";
        var point = [c.latitude, c.longitude];
        var observed = new Date(position.timestamp).toISOString();
        var marker = addMarker("my_location", point, "Device location (Browser Geolocation)", c.accuracy, {
          marker_id: deviceId,
          observed_at: observed,
          source_type: "DEVICE_GEOLOCATION",
          source_provider: "Browser Geolocation API (OS/Wi-Fi/GPS)",
          geographic_precision: accLabel,
          verification_status: "Browser-reported estimate",
          confidence_description: accLabel + " (" + radius + ")",
          inspector_tab: "location",
          layer_key: "my_location",
          limitations: "Browser geolocation may use GPS, Wi-Fi, cellular, or OS location services. Actual location may differ."
        });
        if (!marker) return locationMessage("Map unavailable. Retry when ready.");
        selectMarker(deviceId, false);
        var circle = S.markerRecords[deviceId].circle;
        if (circle) S.map.fitBounds(circle.getBounds(), { maxZoom: 17, padding: [24, 24] });
        else S.map.setView(point, 14);
        var summary = document.getElementById("v4LocSummary");
        if (summary) summary.textContent = "Browser estimate · " + c.latitude.toFixed(6) +
          ", " + c.longitude.toFixed(6) + " · " + radius + " · " + observed;
        locationMessage("One-time device estimate " + radius + ". Tap the marker for details.");
      },
      function (error) {
        if (generation !== locationGeneration) return;
        var reasons = { 1: "Permission denied", 2: "Position unavailable", 3: "Request timed out" };
        locationMessage((reasons[error.code] || "Location failed") + ". No pin placed.");
      },
      { enableHighAccuracy: true, timeout: 30000, maximumAge: 0 }
    );
  }
  NS.requestDeviceLocation = requestDeviceLocation;

  function addMarker(kind, latlng, label, accuracy, meta) {
    if (!S.map) return null;
    ensureLayerGroups();
    var point = Array.isArray(latlng) ? global.L.latLng(Number(latlng[0]), Number(latlng[1])) : latlng;
    if (!point || !isFinite(point.lat) || !isFinite(point.lng)) {
      toast("No valid coordinates to plot");
      return null;
    }
    var info = meta || {};
    var style = MARKER_STYLES[kind] || MARKER_STYLES.unverified;
    var layerKey = info.layer_key || style.layer || "shared";
    var markerId = info.marker_id || info.observation_id || (info.replace_key ? "rk_" + info.replace_key : "mk_" + (++S.markerSeq) + "_" + kind);

    // Deduplicate: replace outdated observation for the same marker_id / replace_key
    if (S.markerRecords[markerId]) {
      removeMarker(markerId);
    }

    var record = {
      marker_id: markerId,
      kind: kind,
      layer_key: layerKey,
      lat: point.lat,
      lng: point.lng,
      label: label || style.label,
      accuracy: (typeof accuracy === "number" && isFinite(accuracy) && accuracy > 0) ? accuracy : null,
      source_type: info.source_type || kind,
      source_provider: info.source_provider || style.label,
      address: info.address || "",
      geographic_precision: info.geographic_precision || (kind === "approximate" ? "region / city (approximate)" : kind === "evidence" ? "embedded metadata" : "supplied coordinates"),
      verification_status: info.verification_status || style.verification || "Unverified",
      confidence_description: info.confidence_description || "",
      observed_at: info.observed_at || new Date().toISOString(),
      case_id: info.case_id || S.caseId || "",
      evidence_id: info.evidence_id || "",
      authorized_asset_id: info.authorized_asset_id || "",
      inspector_tab: info.inspector_tab || style.tab || "location",
      limitations: info.limitations || (kind === "approximate" ? "Approximate network/ISP region — not a precise building or person location." : ""),
      marker: null,
      circle: null,
    };

    var marker = global.L.marker(point, {
      icon: makeMarkerIcon(kind, record.label, false),
      title: record.label,
      riseOnHover: true,
    });
    marker.bindTooltip(
      '<div class="v4-tip"><b>' + esc(record.label) + "</b><br><span>" + esc(style.label) + " · " + esc(record.source_provider) + " · " + esc(record.verification_status) + "</span></div>",
      { direction: "top", offset: [0, -14], opacity: 0.96 }
    );
    marker.bindPopup(buildPopupHtml(record), {
      maxWidth: 320,
      autoPanPaddingTopLeft: [18, 64],
      autoPanPaddingBottomRight: [18, 42],
      className: "v4-gis-popup",
    });
    marker.on("click", function () {
      selectMarker(record.marker_id, true);
    });
    marker.on("popupopen", function (ev) {
      bindPopupActions(ev.popup.getElement(), record);
    });

    if (!S.layerGroups[layerKey]) {
      S.layerGroups[layerKey] = global.L.layerGroup().addTo(S.map);
    }
    marker.addTo(S.layerGroups[layerKey]);
    record.marker = marker;

    // Only draw an accuracy circle when a real numeric accuracy value was supplied
    if (record.accuracy) {
      var circle = global.L.circle(point, {
        radius: record.accuracy,
        color: style.color,
        weight: 1.5,
        dashArray: kind === "approximate" ? "6 4" : null,
        fillOpacity: 0.08,
        fillColor: style.color,
      });
      circle.bindPopup(
        '<div class="v4-popup-card"><div class="v4-popup-title">' + esc(record.label) + " — accuracy area</div>" +
        '<div class="v4-popup-grid"><span>Source</span><b>' + esc(record.source_provider) + "</b>" +
        '<span>Radius</span><b>' + esc(formatAccuracy(record.accuracy)) + "</b>" +
        '<span>Note</span><b>Approximate area — does not imply the entire area is verified.</b></div></div>'
      );
      if (!S.layerGroups.accuracy) S.layerGroups.accuracy = global.L.layerGroup().addTo(S.map);
      circle.addTo(S.layerGroups.accuracy);
      record.circle = circle;
    }

    S.markerRecords[markerId] = record;
    S.lastMarker = { kind: kind, latlng: point, label: record.label };
    S.accuracy = record.accuracy;
    updateStatusBar();
    updateMarkerCount();
    return marker;
  }
  NS.addMarker = addMarker;

  function clearMarkers() {
    if (NS.stopPhoneWatch) NS.stopPhoneWatch();
    if (NS.clearMobileGPS) NS.clearMobileGPS();
    clearLocation();
    Object.keys(S.layerGroups).forEach(function (k) {
      if (S.layerGroups[k]) S.layerGroups[k].clearLayers();
    });
    if (S.markers) S.markers.clearLayers();
    if (S.measureLayer) S.measureLayer.clearLayers();
    S.markerRecords = {};
    S.selectedMarkerId = null;
    S.measurePoints = [];
    S.comparePoints = [];
    S.lastMarker = null;
    S.accuracy = null;
    updateMarkerCount();
    updateStatusBar();
  }
  NS.clearMarkers = clearMarkers;

  function tileLayer(key) {
    if (key === "offline") return null;
    var caps = S.capabilities || {};
    var urls = caps.tile_urls || {};
    var layers = caps.layers || {};
    if (key === "satellite" || key === "hybrid") {
      if (!layers.satellite || !urls.satellite) return null;
      return global.L.tileLayer(urls.satellite, {
        maxZoom: 20,
        maxNativeZoom: 19,
        tileSize: 256,
        detectRetina: true,
        noWrap: true,
        crossOrigin: true,
        attribution: esc(caps.attribution || "MapTiler / licensed satellite provider"),
      });
    }
    if (key === "terrain") {
      if (!layers.terrain || !urls.terrain) return null;
      return global.L.tileLayer(urls.terrain, {
        maxZoom: 19,
        maxNativeZoom: 17,
        tileSize: 256,
        detectRetina: true,
        noWrap: true,
        crossOrigin: true,
        attribution: esc(caps.attribution || ""),
      });
    }
    var street = urls.street || (caps.osm_default === false ? "" : OSM);
    if (!street) return null;
    var className = key === "dark" ? "v4-tiles-dark" : key === "light" ? "v4-tiles-light" : "";
    return global.L.tileLayer(street, {
      maxZoom: 20,
      maxNativeZoom: 19,
      tileSize: 256,
      detectRetina: true,
      noWrap: true,
      crossOrigin: true,
      className: className,
      attribution: esc(caps.attribution || "OpenStreetMap contributors"),
    });
  }

  function applyLayer(key) {
    if (!S.map) return;
    if (key === "offline") {
      if (S.tiles) { S.map.removeLayer(S.tiles); S.tiles = null; }
      if (S.hybridLabels) { S.map.removeLayer(S.hybridLabels); S.hybridLabels = null; }
      S.tileKey = "offline";
      setMapPlaceholder("Offline mode", "No imagery is requested. Coordinate tools, markers and evidence still work.", "offline");
      updateStatusBar();
      return;
    }
    var layer = tileLayer(key);
    if (!layer) {
      var fallbackNote = key === "satellite" || key === "hybrid"
        ? "Satellite provider not configured (configure MAPTILER_API_KEY or SNMK_SATELLITE_TILES_URL in API Keys). Retaining available street map."
        : "That layer is not configured. Use API Keys → Integrations to configure a licensed tile URL.";
      toast(fallbackNote);
      setStatus("Satellite provider not configured · street map active");
      var select = document.getElementById("v4LayerSelect");
      if (select) select.value = S.tileKey || "street";
      if (!S.tiles && key !== "street") applyLayer("street");
      return;
    }
    if (S.tiles) S.map.removeLayer(S.tiles);
    S.tiles = layer.addTo(S.map);
    var tiles = layer;
    // A failed request at a previous zoom must not mask the next viewport.
    var tileErrors = 0;
    tiles.on("loading", function () { tileErrors = 0; });
    tiles.on("tileerror", function () {
      tileErrors += 1;
    });
    tiles.on("load", function () {
      if (S.tiles !== tiles || !tileErrors) return;
      var bounds = S.map.getContainer().getBoundingClientRect();
      var visible = Array.from(tiles.getContainer().querySelectorAll("img.leaflet-tile-loaded")).some(function (img) {
        var box = img.getBoundingClientRect();
        return img.naturalWidth && box.right > bounds.left && box.left < bounds.right &&
          box.bottom > bounds.top && box.top < bounds.bottom;
      });
      if (visible) {
        setMapPlaceholder(null);
        setStatus("Layer " + key + " · some tiles unavailable");
        return;
      }
      setMapPlaceholder("Map imagery unavailable", "The tile provider did not return imagery for " + key + ". Check the provider URL, credentials or network connection. Coordinates and offline tools still work.", "retry");
      setStatus("Layer " + key + " · imagery unavailable");
    });
    tiles.on("tileload", function () {
      if (S.tiles !== tiles) return;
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
    updateStatusBar();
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
      (actions === "offline" ? "" : '<button type="button" class="v4-btn" id="v4MapLoadStreet">Load street imagery</button>') +
      '<button type="button" class="v4-btn ghost" id="v4MapProviderSettings">Provider settings</button>' +
      '<button type="button" class="v4-btn ghost" id="v4MapOfflineCoords">Offline coordinates</button>' +
      "</div></div>";
    var retry = document.getElementById("v4MapRetry");
    if (retry) retry.onclick = function () { applyLayer((document.getElementById("v4LayerSelect") || {}).value || "street"); };
    var street = document.getElementById("v4MapLoadStreet");
    if (street) street.onclick = function () { loadTiles(false); };
    var settings = document.getElementById("v4MapProviderSettings");
    if (settings) settings.onclick = function () { if (typeof window.navToView === "function") window.navToView("integrations"); };
    var offlineCoords = document.getElementById("v4MapOfflineCoords");
    if (offlineCoords) offlineCoords.onclick = function () {
      var input = document.getElementById("v4SearchInput");
      if (input) { input.focus(); input.select(); }
    };
  }

  function buildShell(root) {
    root.innerHTML =
      '<section class="v4-map-shell" id="v4MapShell" aria-label="SNMK V4 MAP workspace">' +
      '<header class="v4-workspace-head">' +
      '<div class="v4-workspace-title">' +
      '<div class="v4-workspace-kicker">SNMK MAP <span>Investigation workspace</span></div>' +
      '<h1>Map workspace</h1>' +
      '<p class="v4-workspace-sub" id="v4ContextStrip">' +
      '<span class="v4-ctx" id="v4CtxWorkspace">Default workspace</span>' +
      '<span class="v4-ctx" id="v4CtxProject">No active project</span>' +
      '<span class="v4-ctx" id="v4CtxScope">Scope unavailable</span>' +
      "</p></div>" +
      '<div class="v4-head-actions">' +
      '<button type="button" class="v4-btn ghost" id="v4NetworkTools" aria-expanded="false" aria-controls="v4FeatureRail">Network tools</button>' +
      '<label class="v4-ctx v4-case-ctx">Case <select id="v4CaseSelect" aria-label="Active case"><option value="">No case selected</option></select></label>' +
      '<span class="v4-ctx v4-provider-ctx"><span class="v4-health-dot" id="v4HealthDot"></span><span id="v4ProviderHealth">Providers: checking</span></span>' +
      '<button type="button" class="v4-btn ghost v4-exit-mobile" id="v4ExitMobile" title="Close the full-screen MAP">Back</button>' +
      '<button type="button" class="v4-btn ghost v4-icon-btn" id="v4InspectorToggle" aria-pressed="true" title="Toggle inspector (\\)" aria-label="Toggle inspector">' +
      '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M15 4v16"/></svg></button>' +
      "</div></header>" +
      '<nav class="v4-tabs" id="v4Tabs" role="tablist" aria-label="MAP investigation tabs"></nav>' +
      "<nav class=\"v4-feature-rail\" id=\"v4FeatureRail\" aria-label=\"Network intelligence features\">\n      <button type=\"button\" class=\"v4-feature-btn\" data-v4-feature=\"overview\">Network Overview</button>\n      <button type=\"button\" class=\"v4-feature-btn\" data-v4-feature=\"packets\">Packet Analyzer</button>\n      <button type=\"button\" class=\"v4-feature-btn\" data-v4-feature=\"flows\">Traffic Flows</button>\n      <button type=\"button\" class=\"v4-feature-btn\" data-v4-feature=\"origin\">Network Origin</button>\n      <button type=\"button\" class=\"v4-feature-btn\" data-v4-feature=\"geolocation\">Geolocation &amp; Coordinates</button>\n      <button type=\"button\" class=\"v4-feature-btn\" data-v4-feature=\"devices\">Device Discovery</button>\n      <button type=\"button\" class=\"v4-feature-btn\" data-v4-feature=\"topology\">Network Topology</button>\n      <button type=\"button\" class=\"v4-feature-btn\" data-v4-feature=\"dns\">DNS Intelligence</button>\n    </nav>" +
      '<div class="v4-map-body">' +
      '<div class="v4-map-canvas" id="v4MapCanvas">' +
      '<div class="v4-map-stage" id="v4MapStage">' +
      '<div id="v4Map" role="application" aria-label="Interactive map. Use arrow keys to pan and plus or minus to zoom."></div>' +
      '<div class="v4-map-placeholder" id="v4MapPlaceholder" hidden></div>' +
      '<div class="v4-map-toolbar v4-toolbar-top" role="toolbar" aria-label="Map tools">' +
      '<div class="v4-map-search">' +
      '<svg class="v4-search-icon" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>' +
      '<input id="v4SearchInput" type="text" placeholder="Search coordinates or authorized address" aria-label="Search coordinates or authorized address" />' +
      '<label class="v4-search-consent" title="Allow an external address lookup (discloses the query to the geocoder)"><input type="checkbox" id="v4SearchConsent" /> external</label>' +
      '<button type="button" class="v4-tool primary" id="v4SearchBtn" title="Search (Enter)">Go</button></div>' +
      '<span class="v4-toolbar-spacer"></span>' +
      '<select class="v4-tool v4-layer-select" id="v4LayerSelect" aria-label="Map layer">' +
      '<option value="street" selected>Street</option><option value="dark">Dark street</option><option value="light">Light street</option><option value="satellite">Satellite</option><option value="hybrid">Hybrid</option><option value="terrain">Terrain</option><option value="offline">Offline (no imagery)</option>' +
      "</select>" +
      '<button type="button" class="v4-tool" id="v4LayersBtn" title="Layers & Markers" aria-label="Layers and markers" aria-expanded="false">Layers <span class="v4-count-pill" id="v4MarkerCountBadge">0</span></button>' +
      '<button type="button" class="v4-tool v4-icon-btn" id="v4Fullscreen" title="Fullscreen" aria-label="Fullscreen">' +
      '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M8 3H5a2 2 0 0 0-2 2v3M16 3h3a2 2 0 0 1 2 2v3M8 21H5a2 2 0 0 1-2-2v-3M16 21h3a2 2 0 0 0 2-2v-3"/></svg></button>' +
      '<button type="button" class="v4-tool v4-icon-btn" id="v4MapSettings" title="Map settings" aria-label="Map settings" aria-expanded="false">' +
      '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/></svg></button>' +
      "</div>" +
      '<div class="v4-toolbar-panel v4-layers-panel" id="v4LayersPanel" hidden>' +
      '<div class="v4-row" style="justify-content:space-between"><b style="font-size:12px">Layers &amp; Markers</b><button type="button" class="v4-tool" id="v4LayersClose" aria-label="Close">×</button></div>' +
      '<input type="text" class="v4-layer-search" id="v4MarkerSearch" placeholder="Search markers…" aria-label="Search markers" />' +
      '<div class="v4-layer-toggles" id="v4LayerToggles">' +
      LAYER_DEFS.map(function (def) {
        var checked = S.layerVisible[def.key] !== false ? " checked" : "";
        return '<label class="v4-layer-row"><input type="checkbox" data-layer-key="' + esc(def.key) + '"' + checked + ' /><span class="v4-swatch" style="background:' + def.color + '"></span><span>' + esc(def.label) + "</span></label>";
      }).join("") +
      "</div>" +
      '<div class="v4-row" style="flex-wrap:wrap;gap:6px;margin-top:8px">' +
      '<button type="button" class="v4-tool" id="v4LayersAll">Show All</button>' +
      '<button type="button" class="v4-tool" id="v4LayersNone">Hide All</button>' +
      '<button type="button" class="v4-tool" id="v4FitMarkers">Fit Visible</button>' +
      '<button type="button" class="v4-tool" id="v4ResetView">Reset View</button>' +
      '<button type="button" class="v4-tool" id="v4ClearSessionMarkers" title="Clears map markers only; does not delete stored evidence">Clear Markers</button>' +
      "</div>" +
      '<div class="v4-note" style="margin:6px 0 0">Clearing map markers never deletes stored evidence.</div>' +
      "</div>" +
      '<div class="v4-toolbar-panel" id="v4ToolbarPanel" hidden>' +
      '<div class="v4-row" style="justify-content:space-between"><b style="font-size:12px">Map tools</b><button type="button" class="v4-tool" id="v4ToolsClose" aria-label="Close">×</button></div>' +
      '<div class="v4-row">' +
      '<button type="button" class="v4-tool" id="v4Measure" aria-pressed="false" title="Measure distance">Measure</button>' +
      '<button type="button" class="v4-tool" id="v4Compare" aria-pressed="false" title="Compare two points">Compare</button>' +
      '<button type="button" class="v4-tool" id="v4CopyCenter" title="Copy map centre">Copy centre</button>' +
      '<button type="button" class="v4-tool" id="v4Export" disabled title="Export depends on the map provider licence">Export</button>' +
      "</div>" +
      '<div class="v4-legend" aria-label="Marker legend">' +
      Object.keys(MARKER_STYLES)
        .map(function (key) {
          return '<div class="v4-legend-row"><span class="v4-swatch" style="background:' + MARKER_STYLES[key].color + '"></span>' + esc(MARKER_STYLES[key].label) + "</div>";
        })
        .join("") +
      "</div>" +
      '<div class="v4-note" style="margin:4px 0 0">External tiles disclose the viewed area. Choose Offline (no imagery) in the layer selector to make no tile request.</div>' +
      "</div>" +
      '<div class="v4-map-controls" role="group" aria-label="Map controls">' +
      '<button type="button" class="v4-tool v4-icon-btn" id="v4ZoomIn" aria-label="Zoom in" title="Zoom in">+</button>' +
      '<button type="button" class="v4-tool v4-icon-btn" id="v4ZoomOut" aria-label="Zoom out" title="Zoom out">−</button>' +
      '<button type="button" class="v4-tool v4-icon-btn" id="v4MyLocation" aria-label="My location" title="My location (asks permission)">' +
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/><circle cx="12" cy="12" r="7"/></svg></button>' +
      '<button type="button" class="v4-tool v4-icon-btn" id="v4Recenter" aria-label="Recenter" title="Recenter">' +
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/></svg></button>' +
      "</div>" +
      '<div class="v4-map-toast" id="v4MapToast" role="status" aria-live="polite"></div>' +
      "</div>" +
      '<div class="v4-map-statusbar" id="v4MapStatusBar" role="status" aria-live="polite">' +
      '<span class="v4-stat" id="v4StatCoords">--, --</span>' +
      '<span class="v4-stat" id="v4StatSource">No selection</span>' +
      '<span class="v4-stat" id="v4StatLayer">Street</span>' +
      '<span class="v4-stat" id="v4StatZoom">z--</span>' +
      '<span class="v4-stat" id="v4StatAccuracy" hidden></span>' +
      '<span class="v4-stat v4-stat-region" id="v4StatRegion"></span>' +
      '<span class="v4-stat v4-stat-time" id="v4StatTime"></span>' +
      "</div>" +
      "</div>" +
      '<aside class="v4-inspector" id="v4Inspector" aria-label="Investigation inspector">' +
      '<div class="v4-inspector-resize" id="v4InspectorResize" role="separator" aria-orientation="vertical" aria-label="Resize inspector" tabindex="0"></div>' +
      '<button type="button" class="v4-btn v4-inspector-reopen" id="v4InspectorReopen">Open inspector</button>' +
      '<button type="button" class="v4-sheet-handle" id="v4SheetHandle" aria-expanded="false" aria-controls="v4PanelArea">Inspector · drag or use arrow keys</button>' +
      '<div class="v4-panel-scroll" id="v4PanelArea"><div class="v4-panel" id="v4Panel" role="tabpanel" tabindex="0"></div></div>' +
      '<footer class="v4-footer" id="v4Footer"><span class="v4-note" id="v4FooterNote">Select a case to enable evidence actions.</span><span class="v4-spacer"></span>' +
      '<button type="button" class="v4-btn" id="v4FooterCopy">Copy</button>' +
      '<button type="button" class="v4-btn primary" id="v4FooterDraft">Add to draft</button>' +
      "</footer>" +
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
          '" data-tab="' + esc(key) + '">' + (TAB_ICONS[key] || "") + "<span>" + esc(panel.title) + "</span></button>"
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
    if (NS.stopPhoneWatch) NS.stopPhoneWatch();
    else stopGeoWatch();
    locationGeneration++;
    if (key !== "phone" && NS.stopMobileGPS) NS.stopMobileGPS();
    S.activeTab = key;
    document.querySelectorAll("#v4Tabs [data-tab]").forEach(function (button) {
      var active = button.dataset.tab === key;
      button.setAttribute("aria-selected", active ? "true" : "false");
      button.tabIndex = active ? 0 : -1;
    });
    document.querySelectorAll("#v4PanelArea [data-panel]").forEach(function (panel) {
      panel.hidden = panel.dataset.panel !== key;
    });
    var scrollArea = document.getElementById("v4PanelArea");
    if (scrollArea) scrollArea.scrollTop = 0;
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

    var exitMobile = document.getElementById("v4ExitMobile");
    if (exitMobile) exitMobile.onclick = function () { global.navToView("dashboard"); };

    var toggle = document.getElementById("v4InspectorToggle");
    if (toggle) toggle.onclick = function () {
      var inspector = document.getElementById("v4Inspector");
      setInspector(inspector.classList.contains("collapsed"));
    };

    var reopen = document.getElementById("v4InspectorReopen");
    if (reopen) reopen.onclick = function () { setInspector(true); };

    var footerCopy = document.getElementById("v4FooterCopy");
    if (footerCopy) footerCopy.onclick = function () { if (NS.copyResult) NS.copyResult(); };
    var footerDraft = document.getElementById("v4FooterDraft");
    if (footerDraft) footerDraft.onclick = function () {
      if (!S.lastResult) { toast("Nothing to add yet. Run a check first."); return; }
      var rows = [];
      try { rows = JSON.parse(sessionStorage.getItem("snmk_v4_drafts") || "[]"); } catch (e) { rows = []; }
      rows.unshift({ result: S.lastResult, case_id: S.caseId || "", at: new Date().toISOString() });
      try { sessionStorage.setItem("snmk_v4_drafts", JSON.stringify(rows.slice(0, 40))); } catch (e) { /* storage may be full */ }
      var note = document.getElementById("v4FooterNote");
      if (note) note.textContent = "Added to this session's draft · " + rows.length + " item(s).";
      toast("Added to this session's draft. Use More Tools → Evidence to save it to a case.");
    };

    var settings = document.getElementById("v4MapSettings");
    var toolbarPanel = document.getElementById("v4ToolbarPanel");
    var layersBtn = document.getElementById("v4LayersBtn");
    var layersPanel = document.getElementById("v4LayersPanel");
    if (settings && toolbarPanel) settings.onclick = function () {
      var open = toolbarPanel.hidden;
      toolbarPanel.hidden = !open;
      if (layersPanel) layersPanel.hidden = true;
      if (layersBtn) layersBtn.setAttribute("aria-expanded", "false");
      settings.setAttribute("aria-expanded", open ? "true" : "false");
    };
    var toolsClose = document.getElementById("v4ToolsClose");
    if (toolsClose && toolbarPanel) toolsClose.onclick = function () {
      toolbarPanel.hidden = true;
      if (settings) settings.setAttribute("aria-expanded", "false");
    };
    if (layersBtn && layersPanel) layersBtn.onclick = function () {
      var open = layersPanel.hidden;
      layersPanel.hidden = !open;
      if (toolbarPanel) toolbarPanel.hidden = true;
      if (settings) settings.setAttribute("aria-expanded", "false");
      layersBtn.setAttribute("aria-expanded", open ? "true" : "false");
    };
    var layersClose = document.getElementById("v4LayersClose");
    if (layersClose && layersPanel) layersClose.onclick = function () {
      layersPanel.hidden = true;
      if (layersBtn) layersBtn.setAttribute("aria-expanded", "false");
    };
    var layerToggles = document.getElementById("v4LayerToggles");
    if (layerToggles) layerToggles.addEventListener("change", function (event) {
      var input = event.target.closest("[data-layer-key]");
      if (!input) return;
      var key = input.getAttribute("data-layer-key");
      S.layerVisible[key] = !!input.checked;
      if (key === "labels") {
        refreshMarkerLabels();
        return;
      }
      var group = S.layerGroups[key];
      if (!group || !S.map) return;
      if (input.checked) group.addTo(S.map);
      else S.map.removeLayer(group);
    });
    var setAllLayers = function (visible) {
      LAYER_DEFS.forEach(function (def) {
        if (def.key === "labels") return;
        S.layerVisible[def.key] = visible;
        var cb = document.querySelector('#v4LayerToggles [data-layer-key="' + def.key + '"]');
        if (cb) cb.checked = visible;
        var g = S.layerGroups[def.key];
        if (g && S.map) {
          if (visible) g.addTo(S.map);
          else S.map.removeLayer(g);
        }
      });
    };
    var allBtn = document.getElementById("v4LayersAll");
    if (allBtn) allBtn.onclick = function () { setAllLayers(true); };
    var noneBtn = document.getElementById("v4LayersNone");
    if (noneBtn) noneBtn.onclick = function () { setAllLayers(false); };
    var fitBtn = document.getElementById("v4FitMarkers");
    if (fitBtn) fitBtn.onclick = function () {
      var pts = [];
      Object.keys(S.markerRecords).forEach(function (id) {
        var r = S.markerRecords[id];
        if (r && S.layerVisible[r.layer_key] !== false) pts.push([r.lat, r.lng]);
      });
      if (!pts.length) { toast("No visible markers to fit."); return; }
      if (pts.length === 1) S.map.setView(pts[0], 14);
      else S.map.fitBounds(pts, { padding: [48, 48], maxZoom: 15 });
    };
    var resetBtn = document.getElementById("v4ResetView");
    if (resetBtn) resetBtn.onclick = function () { S.map && S.map.setView(S.initialCenter, S.initialZoom); };
    var clearBtn = document.getElementById("v4ClearSessionMarkers");
    if (clearBtn) clearBtn.onclick = function () {
      clearMarkers();
      toast("Session markers cleared. Stored evidence is untouched.");
    };
    var markerSearch = document.getElementById("v4MarkerSearch");
    if (markerSearch) markerSearch.addEventListener("input", function () {
      var q = markerSearch.value.trim().toLowerCase();
      Object.keys(S.markerRecords).forEach(function (id) {
        var r = S.markerRecords[id];
        if (!r || !r.marker) return;
        var el = r.marker.getElement();
        if (!el) return;
        var match = !q || (r.label + " " + r.source_provider + " " + r.kind + " " + r.marker_id).toLowerCase().indexOf(q) >= 0;
        el.style.opacity = match ? "1" : "0.18";
      });
    });

    var zoomIn = document.getElementById("v4ZoomIn");
    if (zoomIn) zoomIn.onclick = function () { S.map && S.map.zoomIn(); };
    var zoomOut = document.getElementById("v4ZoomOut");
    if (zoomOut) zoomOut.onclick = function () { S.map && S.map.zoomOut(); };
    var recenter = document.getElementById("v4Recenter");
    if (recenter) recenter.onclick = function () {
      if (!S.map) return;
      if (S.lastMarker) S.map.setView(S.lastMarker.latlng, Math.max(S.map.getZoom(), 14));
      else S.map.setView(S.initialCenter, S.initialZoom);
    };
    var myLocation = document.getElementById("v4MyLocation");
    if (myLocation) myLocation.onclick = function () { requestDeviceLocation(); };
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
    if (!open && NS.stopPhoneWatch) NS.stopPhoneWatch();
    if (!open && NS.stopMobileGPS) NS.stopMobileGPS();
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
      if (caps.region_label) S.regionLabel = caps.region_label;
      if (Array.isArray(caps.default_center) && caps.default_center.length === 2 && S.map && !S.lastMarker) {
        var nearInitial = Math.abs(S.map.getCenter().lat - S.initialCenter[0]) < 0.01 && Math.abs(S.map.getCenter().lng - S.initialCenter[1]) < 0.01;
        if (nearInitial) {
          S.initialCenter = [Number(caps.default_center[0]), Number(caps.default_center[1])];
          S.initialZoom = Number(caps.default_zoom) || S.initialZoom;
          S.map.setView(S.initialCenter, S.initialZoom);
        }
      }
      updateStatusBar();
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
          var available = option.value === "street" ? caps.layers.street
            : option.value === "dark" ? (caps.layers.dark !== undefined ? caps.layers.dark : caps.layers.street)
            : option.value === "light" ? (caps.layers.light !== undefined ? caps.layers.light : caps.layers.street)
            : option.value === "satellite" ? caps.layers.satellite
            : option.value === "hybrid" ? caps.layers.hybrid
            : caps.layers.terrain;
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
      // Deduplicate strictly by unique case_id (never by title alone)
      var seenIds = {};
      var uniqueRows = rows.filter(function (row) {
        var id = String(row.id || row.case_id || "").trim();
        if (!id || seenIds[id]) return false;
        seenIds[id] = true;
        return true;
      });
      S.caseOptions = uniqueRows;
      var select = document.getElementById("v4CaseSelect");
      if (select) {
        select.innerHTML = '<option value="">No case selected</option>' + uniqueRows.map(function (row) {
          var id = row.id || row.case_id;
          var label = (row.case_number ? row.case_number + " · " : "") + (row.case_name || row.name || id) + (row.status ? " [" + row.status + "]" : "");
          return '<option value="' + esc(id) + '" title="' + esc(id) + '">' + esc(label) + "</option>";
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
    var viewport = document.getElementById("mainViewport");
    var viewportBottom = viewport ? viewport.getBoundingClientRect().bottom : window.innerHeight;
    var available = Math.min(window.innerHeight, viewportBottom || window.innerHeight) - top - 8;
    shell.style.height = Math.max(420, available) + "px";
  }

  function init() {
    var root = document.getElementById("viewMapV4");
    if (!root) return;
    if (S.initialized) {
      sizeShell();
      if (S.map) setTimeout(function () { S.map.invalidateSize(); updateStatusBar(); }, 60);
      return;
    }
    // A previous render may have been replaced without our knowledge. Never
    // create a second Leaflet instance on a container that already has one.
    var container = document.getElementById("v4Map");
    if (container && container._leaflet_id) {
      root.innerHTML = "";
    }
    S.initialized = true;
    buildShell(root);

    S.map = global.L.map("v4Map", {
      zoomControl: false,
      preferCanvas: true,
      worldCopyJump: false,
      maxBounds: [[-85.0511, -180], [85.0511, 180]],
      maxBoundsViscosity: 1.0,
    });
    global.L.control.scale({ imperial: false, position: "bottomleft" }).addTo(S.map);
    S.markers = global.L.layerGroup().addTo(S.map);
    ensureLayerGroups();
    S.measureLayer = global.L.layerGroup().addTo(S.map);
    S.map.on("click", onMapClick);
    S.map.on("moveend zoomend", updateStatusBar);

    buildTabs();
    var featureRail = document.getElementById("v4FeatureRail");
    if (featureRail && !featureRail.dataset.bound) {
      var toolsButton = document.getElementById("v4NetworkTools");
      featureRail.hidden = true;
      toolsButton.onclick = function () {
        featureRail.hidden = !featureRail.hidden;
        toolsButton.setAttribute("aria-expanded", String(!featureRail.hidden));
      };
      featureRail.dataset.bound = "1";
      featureRail.addEventListener("click", function (event) {
        var button = event.target.closest("[data-v4-feature]");
        if (!button) return;
        var feature = button.dataset.v4Feature;
        if (feature === "flows") {
          selectTab("flows");
          return;
        }
        var legacyTabs = {
          overview: "overview",
          packets: "packets",
          origin: "origin",
          geolocation: "geolocation",
          devices: "devices",
          topology: "topology",
          dns: "dns",
        };
        if (legacyTabs[feature] && typeof global.navToView === "function") {
          global.navToView("map_legacy");
          global.setTimeout(function () {
            if (typeof global.switchMapTab === "function") global.switchMapTab(legacyTabs[feature]);
          }, 0);
        }
      });
    }
    buildPanels();
    bindShell();
    sizeShell();
    window.addEventListener("resize", sizeShell);

    // The MAP view is created while the route becomes active; wait for a real
    // layout box before the first setView so Leaflet never falls back to zoom 0.
    var startMap = function () {
      if (!S.map) return;
      S.map.invalidateSize();
      S.map.setView(S.initialCenter, S.initialZoom);
      applyLayer("street");
      updateStatusBar();
    };
    if (typeof global.requestAnimationFrame === "function") global.requestAnimationFrame(startMap);
    else setTimeout(startMap, 30);
    setTimeout(function () {
      sizeShell();
      if (S.map) { S.map.invalidateSize(); updateStatusBar(); }
    }, 240);

    var stage = document.getElementById("v4MapStage");
    if (stage && typeof global.ResizeObserver === "function") {
      if (S.resizer) S.resizer.disconnect();
      S.resizer = new global.ResizeObserver(function () {
        if (!S.map) return;
        S.map.invalidateSize();
      });
      S.resizer.observe(stage);
    }

    loadCapabilities();
    loadContext();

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

  // A deliberate sidebar entry returns to the number form. Leave explicit
  // deep links and browser history alone, and reuse the existing Leaflet map.
  var mapEntry = document.getElementById("navItemMap");
  if (mapEntry) mapEntry.addEventListener("click", function () {
    if (!S.initialized || !document.querySelector("#viewMapV4.active")) return;
    selectTab("phone", true);
    var number = document.querySelector('#v4Panel-phone [data-mob-sub="number"]');
    if (number && number.getAttribute("aria-selected") !== "true") number.click();
    setInspector(true);
    var rail = document.getElementById("v4FeatureRail");
    if (rail && !rail.hidden) document.getElementById("v4NetworkTools").click();
    var url = new URL(location.href);
    if (url.searchParams.has("mapTab")) {
      url.searchParams.delete("mapTab");
      history.replaceState(history.state, "", url.toString());
    }
  });

  NS.init = init;
  global.initMapV4 = init;
})(window);
