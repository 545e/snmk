/* ==========================================================================
   SNMK MAP V5 — Secure Geographic Investigation & Mobile Intelligence
   Frontend application. Scoped to #viewMapV5.
   ========================================================================== */

(function () {
  "use strict";

  const API_BASE = "/api/map/v5";
  const DEFAULT_REGION = "IN";

  // ------------------------------------------------------------------ DOM refs
  const $ = (id) => document.getElementById(id);

  const lockScreen = $("mv5-lock-screen");
  const workspace = $("mv5-workspace");

  // Lock screen
  const lockPasscode = $("mv5-lock-passcode");
  const lockToggle = $("mv5-lock-toggle");
  const lockUnlockBtn = $("mv5-lock-unlock");
  const lockBackBtn = $("mv5-lock-back");
  const lockForgotBtn = $("mv5-lock-forgot");
  const lockError = $("mv5-lock-error");
  const lockLoading = $("mv5-lock-loading");

  // Workspace header
  const mapLockBtn = $("mv5-map-lock-btn");
  const providerPill = $("mv5-provider-pill");
  const providerStatus = $("mv5-provider-status");

  // Map
  const mapDiv = $("mv5-map");

  // Inspector
  const inspector = $("mv5-inspector");
  const inspectorCollapse = $("mv5-inspector-collapse");
  const inspectorExpand = $("mv5-inspector-expand");
  const tabs = document.querySelectorAll(".mv5-inspector-tab");
  const panels = document.querySelectorAll(".mv5-panel");

  // Number tab
  const countrySelect = $("mv5-country-select");
  const flagEl = $("mv5-flag");
  const callingCodeEl = $("mv5-calling-code");
  const numberInput = $("mv5-number-input");
  const analyzeBtn = $("mv5-analyze-btn");
  const clearBtn = $("mv5-clear-btn");
  const copyBtn = $("mv5-copy-btn");
  const numberResult = $("mv5-number-result");
  const numberHint = $("mv5-number-hint");

  // Authorized profile tab
  const profileList = $("mv5-profile-list");
  const addContactBtn = $("mv5-add-contact");
  const emptyProfile = $("mv5-empty-profile");

  // GPS tab
  const gpsStatus = $("mv5-gps-status");
  const gpsCoords = $("mv5-gps-coords");
  const gpsUseBtn = $("mv5-gps-use");
  const gpsUpdateBtn = $("mv5-gps-update");
  const gpsClearBtn = $("mv5-gps-clear");

  // ------------------------------------------------------------------ State
  let state = {
    unlocked: false,
    expiresAt: null,
    setupRequired: false,
    map: null,
    markers: {},
    activeMarkerId: null,
    inspectorWidth: 360,
    isResizing: false,
    isCollapsed: false,
    watchId: null,
    currentPosition: null,
  };

  // Country data (flag emoji + calling code) for the selector.
  const COUNTRIES = [
    { code: "IN", name: "India", flag: "\u{1F1EE}\u{1F1F3}", calling: "91" },
    { code: "US", name: "United States", flag: "\u{1F1FA}\u{1F1F8}", calling: "1" },
    { code: "GB", name: "United Kingdom", flag: "\u{1F1EC}\u{1F1E7}", calling: "44" },
    { code: "AE", name: "United Arab Emirates", flag: "\u{1F1E6}\u{1F1EA}", calling: "971" },
    { code: "SG", name: "Singapore", flag: "\u{1F1F8}\u{1F1EC}", calling: "65" },
    { code: "AU", name: "Australia", flag: "\u{1F1FA}\u{1F1FE}", calling: "61" },
    { code: "CA", name: "Canada", flag: "\u{1F1E8}\u{1F1E6}", calling: "1" },
    { code: "DE", name: "Germany", flag: "\u{1F1E9}\u{1F1EA}", calling: "49" },
    { code: "FR", name: "France", flag: "\u{1F1EB}\u{1F1F7}", calling: "33" },
    { code: "JP", name: "Japan", flag: "\u{1F1EF}\u{1F1F5}", calling: "81" },
  ];

  // ------------------------------------------------------------------ Init
  function init() {
    // MAP V5 markup is only fully present on the MAP V5 view. On other SPA
    // views, bind only the elements that exist instead of dereferencing null.
    const hasWorkspace = Boolean(countrySelect && mapDiv && workspace && lockScreen && lockPasscode);
    if (hasWorkspace) {
      renderLockScreen();
      bindLockEvents();
      bindWorkspaceEvents();
      bindInspectorTabs();
      bindInspectorResize();
      bindPhoneInput();
      bindGPS();
      initMap();

      // Tab keyboard handling
      tabs.forEach((t) => {
        t.addEventListener("keydown", (e) => {
          if (e.key === "ArrowRight") focusNextTab(e.target);
          if (e.key === "ArrowLeft") focusPrevTab(e.target);
        });
      });
    } else if (lockPasscode && lockToggle && lockError && lockLoading) {
      bindLockEvents();
      return;
    } else {
      return;
    }

    // Hide URL bar on mobile
    if (typeof window.scrollTo === "function") {
      setTimeout(() => window.scrollTo(0, 0), 100);
    }
  }

  // ------------------------------------------------------------------ Lock screen
  async function renderLockScreen() {
    try {
      const res = await fetch(`${API_BASE}/access/status`, { credentials: "same-origin" });
      if (!res.ok) {
        showWorkspace(false);
        return;
      }
      const data = await res.json();
      state.setupRequired = data.setup_required === true;
      state.unlocked = data.map_unlocked === true;
      state.expiresAt = data.expiresAt;

      if (state.setupRequired) {
        lockPasscode.minLength = 6;
      }
      showWorkspace(state.unlocked);
    } catch (err) {
      console.error("MAP status failed", err);
      showWorkspace(false);
    }
  }

  function showWorkspace(unlocked) {
    if (unlocked) {
      lockScreen.style.display = "none";
      workspace.style.display = "flex";
      mapLockBtn.textContent = "Lock MAP";
      mapLockBtn.classList.add("btn-danger");
      providerPill.className = "mv5-badge mv5-badge-healthy";
      providerStatus.textContent = "MAP unlocked";
      providerPill.title = "Secure MAP workspace is unlocked";
    } else {
      workspace.style.display = "none";
      lockScreen.style.display = "flex";
      mapLockBtn.textContent = "Unlock MAP";
      mapLockBtn.classList.remove("btn-danger");
      providerPill.className = "mv5-badge mv5-badge-offline";
      providerStatus.textContent = "MAP locked";
      providerPill.title = "Unlock MAP to access protected data";
      if (state.map) {
        mapDiv.style.display = "none";
      }
    }
    updateInspectorHeaderLock();
  }

  function bindLockEvents() {
    lockToggle.addEventListener("click", () => {
      const revealed = lockPasscode.type === "text";
      lockPasscode.type = revealed ? "password" : "text";
      lockToggle.textContent = revealed ? "\u{1F576}" : "\u{1F575}";
    });

    lockPasscode.addEventListener("input", () => {
      lockError.classList.remove("show");
      let v = lockPasscode.value.replace(/\D/g, "");
      if (v.length > 16) v = v.slice(0, 16);
      lockPasscode.value = v;
    });

    lockPasscode.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        handleUnlock();
      }
      if (e.key === "Escape") {
        lockPasscode.value = "";
        lockError.classList.remove("show");
      }
    });

    lockUnlockBtn.addEventListener("click", handleUnlock);
    lockBackBtn.addEventListener("click", () => {
      if (typeof window.navToView === "function") window.navToView("dashboard");
    });
    lockForgotBtn.addEventListener("click", () => {
      alert("Forgot passcode: contact your authorized administrator for secure recovery. The passcode is never stored in plaintext and cannot be recovered from the client.");
    });
  }

  async function handleUnlock() {
    const passcode = lockPasscode.value;
    if (!passcode) {
      showLockError("Enter your MAP access passcode.");
      return;
    }
    setLockLoading(true);
    lockError.classList.remove("show");
    try {
      const res = await fetch(`${API_BASE}/access/unlock`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Requested-With": "SNMK" },
        credentials: "same-origin",
        body: JSON.stringify({ passcode }),
      });
      await res.json();
      if (res.ok) {
        state.unlocked = true;
        state.expiresAt = data.expiresAt;
        lockPasscode.value = "";
        showWorkspace(true);
        refreshProviderHealth();
      } else {
        showLockError((data && data.detail && data.detail.message) || "Invalid MAP passcode.");
        lockPasscode.value = "";
      }
    } catch (err) {
      showLockError("Unable to reach the MAP access service.");
    } finally {
      setLockLoading(false);
    }
  }

  async function handleLock() {
    try {
      const res = await fetch(`${API_BASE}/access/lock`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Requested-With": "SNMK" },
        credentials: "same-origin",
      });
      await res.json();
      if (res.ok) {
        state.unlocked = false;
        state.expiresAt = null;
        clearSensitiveData();
        showWorkspace(false);
      }
    } catch (err) {
      console.error("Lock failed", err);
      state.unlocked = false;
      clearSensitiveData();
      showWorkspace(false);
    }
  }

  function showLockError(msg) {
    lockError.textContent = msg;
    lockError.classList.add("show");
    lockPasscode.focus();
  }

  function setLockLoading(loading) {
    lockLoading.style.display = loading ? "block" : "none";
    lockUnlockBtn.disabled = loading;
  }

  // ------------------------------------------------------------------ Workspace events
  function bindWorkspaceEvents() {
    mapLockBtn.addEventListener("click", () => {
      if (state.unlocked) handleLock();
      else {
        lockPasscode.focus();
        showWorkspace(false);
      }
    });

    window.addEventListener("storage", (e) => {
      if (e.key === "snmk_map_locked") {
        state.unlocked = false;
        clearSensitiveData();
        showWorkspace(false);
      }
    });

    document.addEventListener("visibilitychange", () => {
      if (document.hidden && state.unlocked) {
        localStorage.setItem("snmk_map_idle_at", String(Date.now()));
        // Remote integration: lock MAP when a coarse-pointer (mobile) device
        // hides the tab, protecting against background exposure.
        if (window.matchMedia("(pointer:coarse)").matches) {
          handleLock();
        }
      }
    });

    // Remote integration: keepalive lock on page hide so the MAP session is
    // revoked server-side even if the tab is closed without an explicit lock.
    window.addEventListener("pagehide", () => {
      if (!state.unlocked) return;
      mapDiv.style.display = "none";
      fetch(`${API_BASE}/access/lock`, {
        method: "POST",
        keepalive: true,
        headers: { "X-Requested-With": "SNMK" },
      }).catch(() => {});
      state.unlocked = false;
      showWorkspace(false);
    });
  }

  function clearSensitiveData() {
    numberResult.innerHTML = "";
    numberHint.textContent = "";
    profileList.innerHTML = "";
    profileList.appendChild(emptyProfile);
    gpsCoords.textContent = "--";
    gpsStatus.textContent = "Idle";
    state.currentPosition = null;
    clearMarkers();
    if (state.map) {
      mapDiv.style.display = "none";
    }
    try { localStorage.setItem("snmk_map_locked", "1"); } catch (e) {}
  }

  function updateInspectorHeaderLock() {
    // No-op placeholder; header reflects provider pill state.
  }

  // ------------------------------------------------------------------ Phone input
  function bindPhoneInput() {
    countrySelect.innerHTML = "";
    COUNTRIES.forEach((c) => {
      const o = document.createElement("option");
      o.value = c.code;
      o.textContent = `${c.flag} ${c.name} (+${c.calling})`;
      countrySelect.appendChild(o);
    });
    countrySelect.value = DEFAULT_REGION;
    updateCountryDisplay(DEFAULT_REGION);

    countrySelect.addEventListener("change", () => {
      updateCountryDisplay(countrySelect.value);
      numberInput.focus();
    });

    numberInput.addEventListener("input", () => {
      numberResult.innerHTML = "";
      numberHint.textContent = "";
    });

    numberInput.addEventListener("paste", (e) => {
      e.preventDefault();
      const text = (e.clipboardData || window.clipboardData).getData("text");
      const digits = (text || "").replace(/\D/g, "");
      numberInput.value = digits;
      numberInput.dispatchEvent(new Event("input"));
    });

    analyzeBtn.addEventListener("click", handleAnalyze);
    numberInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        handleAnalyze();
      }
    });

    clearBtn.addEventListener("click", () => {
      numberInput.value = "";
      numberResult.innerHTML = "";
      numberHint.textContent = "";
      numberInput.focus();
    });

    copyBtn.addEventListener("click", () => {
      const masked = numberResult.dataset.masked;
      if (!masked) return;
      navigator.clipboard
        .writeText(masked)
        .then(() => {
          const old = copyBtn.textContent;
          copyBtn.textContent = "Copied";
          setTimeout(() => (copyBtn.textContent = old), 1400);
        })
        .catch(() => {});
    });
  }

  function updateCountryDisplay(code) {
    const c = COUNTRIES.find((x) => x.code === code) || COUNTRIES[0];
    flagEl.textContent = c.flag;
    callingCodeEl.textContent = "+" + c.calling;
  }

  async function handleAnalyze() {
    if (!state.unlocked) {
      showWorkspace(false);
      return;
    }
    const number = numberInput.value.trim();
    const country = countrySelect.value;
    if (!number) {
      numberHint.textContent = "Enter a telephone number.";
      return;
    }
    analyzeBtn.disabled = true;
    analyzeBtn.textContent = "Analyzing…";
    numberResult.innerHTML = "";
    numberHint.textContent = "";
    try {
      const res = await fetch(`${API_BASE}/mobile/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "SNMK",
        },
        credentials: "same-origin",
        body: JSON.stringify({ country, number }),
      });
      await res.json();
      if (res.ok && data.success) {
        renderNumberResult(data);
      } else {
        numberHint.textContent = (data && data.error && data.error.message) || "Unable to analyze the number.";
      }
    } catch (err) {
      numberHint.textContent = "Network error while analyzing the number.";
    } finally {
      analyzeBtn.disabled = false;
      analyzeBtn.textContent = "Analyze Number";
    }
  }

  function renderNumberResult(d) {
    const masked = d.masked_number || "Unavailable";
    const typeLabel = (d.number_type || "unknown").replace(/_/g, " ").toUpperCase();
    const region = d.numbering_region || "—";
    const tz = (d.time_zones && d.time_zones.length) ? d.time_zones.join(", ") : "—";
    const html = `
      <div class="mv5-row"><span class="label">Masked number</span><span class="value" style="font-variant-numeric:tabular-nums">${escapeHtml(masked)}</span></div>
      <div class="mv5-row"><span class="label">Country</span><span class="value">${escapeHtml(d.country || "—")}</span></div>
      <div class="mv5-row"><span class="label">Calling code</span><span class="value">+${escapeHtml(d.country_code || "—")}</span></div>
      <div class="mv5-row"><span class="label">Region code</span><span class="value">${escapeHtml(d.region_code || "—")}</span></div>
      <div class="mv5-row"><span class="label">Number type</span><span class="value">${escapeHtml(typeLabel)}</span></div>
      <div class="mv5-row"><span class="label">Format valid</span><span class="value">${d.valid_format ? "Yes" : "No"}</span></div>
      <div class="mv5-row"><span class="label">Original carrier</span><span class="value">${escapeHtml(d.original_carrier || "Not available")}</span></div>
      <div class="mv5-row"><span class="label">Numbering region</span><span class="value">${escapeHtml(region)}</span></div>
      <div class="mv5-row"><span class="label">Time zones</span><span class="value">${escapeHtml(tz)}</span></div>
      <div class="mv5-row"><span class="label">Source</span><span class="value">${escapeHtml(d.source || "local_numbering_metadata")}</span></div>
      <div class="mv5-row"><span class="label">Analyzed at</span><span class="value">${escapeHtml(d.analyzed_at || "—")}</span></div>
    `;
    numberResult.innerHTML = html;
    numberResult.dataset.masked = masked || "";
    numberHint.innerHTML = `<strong>Limitations:</strong> ${escapeHtml(d.limitation || "")}`;
    numberHint.style.display = "block";

    copyBtn.style.display = "inline-block";
  }

  // ------------------------------------------------------------------ Authorized contacts
  async function loadContacts() {
    if (!state.unlocked) return;
    try {
      const res = await fetch(`${API_BASE}/contacts?limit=50`, {
        headers: { "X-Requested-With": "SNMK" },
        credentials: "same-origin",
      });
      if (!res.ok) return;
      const contacts = await res.json();
      renderContacts(contacts);
    } catch (err) {
      console.error("Contacts load failed", err);
    }
  }

  function renderContacts(contacts) {
    profileList.innerHTML = "";
    if (!contacts || contacts.length === 0) {
      profileList.appendChild(emptyProfile);
      return;
    }
    contacts.forEach((c) => {
      const card = document.createElement("div");
      card.className = "mv5-card";
      card.innerHTML = `
        <div class="mv5-row"><span class="label">Contact</span><span class="value">${escapeHtml(c.display_name || "—")}</span></div>
        <div class="mv5-row"><span class="label">Organization</span><span class="value">${escapeHtml(c.organization || "—")}</span></div>
        <div class="mv5-row"><span class="label">Consent</span><span class="value">${c.consent_granted ? "Granted" : "Not granted"}</span></div>
        <div class="mv5-row"><span class="label">Identity</span><span class="value">${c.identity_verified ? "Verified" : "Unverified"}</span></div>
        <div class="mv5-row"><span class="label">Contact ID</span><span class="value" style="font-size:12px">${escapeHtml(c.id || "—")}</span></div>
      `;
      const viewBtn = document.createElement("button");
      viewBtn.className = "mv5-btn-small primary";
      viewBtn.textContent = "View details";
      viewBtn.addEventListener("click", () => viewContact(c.id));
      card.appendChild(viewBtn);
      profileList.appendChild(card);
    });
  }

  async function viewContact(id) {
    try {
      const res = await fetch(`${API_BASE}/contacts/${id}`, {
        headers: { "X-Requested-With": "SNMK" },
        credentials: "same-origin",
      });
      if (!res.ok) return;
      const c = await res.json();
      const detail = `
        <strong>${escapeHtml(c.display_name)}</strong><br>
        Organization: ${escapeHtml(c.organization || "—")}<br>
        Case ID: ${escapeHtml(c.case_id || "—")}<br>
        Consent: ${c.consent_granted ? "Granted" : "Not granted"}<br>
        Identity: ${c.identity_verified ? "Verified" : "Unverified"}<br>
        Last updated: ${escapeHtml(c.last_updated || "—")}
      `;
      alert(detail);
    } catch (err) {
      console.error("View contact failed", err);
    }
  }

  addContactBtn.addEventListener("click", () => {
    const name = prompt("Enter the authorized contact display name:");
    if (!name) return;
    createContact(name);
  });

  async function createContact(name) {
    try {
      const res = await fetch(`${API_BASE}/contacts`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "SNMK",
        },
        credentials: "same-origin",
        body: JSON.stringify({ display_name: name, consent_granted: false }),
      });
      if (res.ok) {
        loadContacts();
      } else {
        alert("Failed to create contact.");
      }
    } catch (err) {
      console.error("Create contact failed", err);
    }
  }

  // ------------------------------------------------------------------ GPS / Device location
  function bindGPS() {
    gpsUseBtn.addEventListener("click", requestDeviceLocation);
    gpsUpdateBtn.addEventListener("click", requestDeviceLocation);
    gpsClearBtn.addEventListener("click", clearGPS);
  }

  function requestDeviceLocation() {
    if (!state.unlocked) {
      showWorkspace(false);
      return;
    }
    if (!navigator.geolocation) {
      gpsStatus.textContent = "Unsupported browser";
      return;
    }
    gpsStatus.textContent = "Requesting permission…";
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        state.currentPosition = {
          lat: pos.coords.latitude,
          lon: pos.coords.longitude,
          acc: pos.coords.accuracy,
          alt: pos.coords.altitude,
          ts: pos.timestamp,
        };
        renderGPS(state.currentPosition);
        centerMapOnPosition(state.currentPosition);
        placeMarker("gps", state.currentPosition.lat, state.currentPosition.lon, {
          label: "My device GPS",
          color: "green",
          source: "Device GPS",
        });
        gpsUseBtn.textContent = "Location captured";
      },
      (err) => {
        let msg = "Location unavailable.";
        if (err.code === 1) msg = "Permission denied.";
        else if (err.code === 2) msg = "Position unavailable.";
        else if (err.code === 3) msg = "Location timeout.";
        gpsStatus.textContent = msg;
      },
      { enableHighAccuracy: true, timeout: 15000, maximumAge: 0 },
    );
  }

  function renderGPS(p) {
    gpsCoords.textContent = `${p.lat.toFixed(6)}, ${p.lon.toFixed(6)}`;
    gpsStatus.textContent = `Accurate within ~${Math.round(p.acc || 0)} m`;
    gpsUpdateBtn.textContent = "Update pin";
  }

  function clearGPS() {
    state.currentPosition = null;
    gpsCoords.textContent = "--";
    gpsStatus.textContent = "Idle";
    removeMarker("gps");
  }

  // ------------------------------------------------------------------ Map (Leaflet)
  function initMap() {
    if (typeof L === "undefined") {
      console.error("Leaflet not loaded");
      return;
    }
    if (state.map) return;
    state.map = L.map("mv5-map", {
      center: [20.5937, 78.9629],
      zoom: 5,
      zoomControl: false,
      attributionControl: true,
    });

    L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
      attribution: "&copy; OpenStreetMap contributors",
      maxZoom: 19,
    }).addTo(state.map);

    L.control.zoom({ position: "topright" }).addTo(state.map);

    state.map.on("resize", () => state.map.invalidateSize());

    window.addEventListener("resize", () => {
      if (state.map) setTimeout(() => state.map.invalidateSize(), 200);
    });
  }

  function centerMapOnPosition(p) {
    if (!state.map) return;
    state.map.setView([p.lat, p.lon], 14);
  }

  function placeMarker(id, lat, lon, opts = {}) {
    if (!state.map) return;
    removeMarker(id);
    const color = opts.color || "blue";
    const marker = L.circleMarker([lat, lon], {
      radius: 8,
      color: color === "blue" ? "#2478FF" : color === "green" ? "#22C98B" : color === "orange" ? "#F5B942" : color === "purple" ? "#A879FF" : "#64748b",
      fillOpacity: 0.6,
      weight: 2,
    }).addTo(state.map);
    marker.bindPopup(`<b>${escapeHtml(opts.label || "Marker")}</b><br>${escapeHtml(opts.source || "")}`);
    state.markers[id] = marker;
    return marker;
  }

  function removeMarker(id) {
    const m = state.markers[id];
    if (m) {
      state.map.removeLayer(m);
      delete state.markers[id];
    }
    if (state.activeMarkerId === id) state.activeMarkerId = null;
  }

  function clearMarkers() {
    Object.keys(state.markers).forEach((id) => removeMarker(id));
  }

  // ------------------------------------------------------------------ Provider health
  async function refreshProviderHealth() {
    try {
      const res = await fetch(`${API_BASE}/providers/status`, {
        headers: { "X-Requested-With": "SNMK" },
        credentials: "same-origin",
      });
      if (!res.ok) return;
      await res.json();
      const total = data.total || 0;
      const healthy = data.healthy || 0;
      providerStatus.textContent = `Providers: ${healthy}/${total} healthy`;
      providerPill.className =
        healthy === total && total > 0
          ? "mv5-badge mv5-badge-healthy"
          : healthy > 0
            ? "mv5-badge mv5-badge-degraded"
            : "mv5-badge mv5-badge-offline";
    } catch (err) {
      providerStatus.textContent = "Provider check unavailable";
    }
  }

  // ------------------------------------------------------------------ Inspector tabs
  function bindInspectorTabs() {
    tabs.forEach((t) => {
      t.addEventListener("click", () => {
        tabs.forEach((x) => x.classList.remove("active"));
        panels.forEach((p) => p.classList.remove("active"));
        t.classList.add("active");
        const panelId = `mv5-${t.dataset.tab}-panel`;
        const p = $(panelId);
        if (p) p.classList.add("active");
        if (t.dataset.tab === "contacts") loadContacts();
      });
    });
  }

  function focusNextTab(current) {
    const arr = Array.from(tabs);
    let i = arr.indexOf(current);
    arr[(i + 1) % arr.length].click();
  }
  function focusPrevTab(current) {
    const arr = Array.from(tabs);
    let i = arr.indexOf(current);
    arr[(i - 1 + arr.length) % arr.length].click();
  }

  // ------------------------------------------------------------------ Inspector resize / collapse
  function bindInspectorResize() {
    const handle = $("mv5-inspector-resize-handle");
    if (!handle) return;
    let startX = 0;
    let startWidth = 0;
    handle.addEventListener("mousedown", (e) => {
      state.isResizing = true;
      startX = e.clientX;
      startWidth = inspector.offsetWidth;
      document.addEventListener("mousemove", onResizeMove);
      document.addEventListener("mouseup", onResizeUp);
      e.preventDefault();
    });
    function onResizeMove(e) {
      if (!state.isResizing) return;
      let w = startWidth + (e.clientX - startX);
      w = Math.max(340, Math.min(w, window.innerWidth - 320));
      inspector.style.width = w + "px";
      inspector.style.maxWidth = w + "px";
      state.inspectorWidth = w;
    }
    function onResizeUp() {
      state.isResizing = false;
      document.removeEventListener("mousemove", onResizeMove);
      document.removeEventListener("mouseup", onResizeUp);
    }
  }

  inspectorCollapse.addEventListener("click", () => {
    state.isCollapsed = true;
    inspector.style.width = "64px";
    inspectorCollapse.style.display = "none";
    inspectorExpand.style.display = "inline-flex";
  });
  inspectorExpand.addEventListener("click", () => {
    state.isCollapsed = false;
    inspector.style.width = state.inspectorWidth + "px";
    inspector.style.maxWidth = state.inspectorWidth + "px";
    inspectorCollapse.style.display = "inline-flex";
    inspectorExpand.style.display = "none";
  });

  // ------------------------------------------------------------------ Bootstrap
  function escapeHtml(s) {
    if (s == null) return "";
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  window.initMapV5 = function () {
    if (workspace.style.display === "flex" || lockScreen.style.display === "flex") {
      if (state.map) state.map.invalidateSize();
      return;
    }
    renderLockScreen();
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
