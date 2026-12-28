/* SNMK V4 MAP inspectors. Primary navigation: Mobile Number, Email,
   My Location, Wi-Fi & ISP, Shared Location, Network Geolocation,
   Traffic Flows, File Forensics and More Tools (Threat Intel, Evidence and launchers). */
(function (NS) {
  "use strict";

  var U = NS.util;
  var S = NS.state;
  var esc = U.esc;
  var api = U.api;
  var badge = U.stateBadge;
  var kv = U.kv;
  var PANELS = (NS.panels = NS.panels || {});
  NS.panelOrder = ["phone", "email", "location", "wifi", "shared", "network", "flows", "file", "more"];

  function saveSessionNote(parsed, note) {
    S.notes = Array.isArray(S.notes) ? S.notes : [];
    S.notes.unshift({ latitude: parsed.lat, longitude: parsed.lng, note: note, at: new Date().toISOString(), case_id: S.caseId || "" });
    S.notes = S.notes.slice(0, 40);
    return S.notes.length;
  }

  function el(root, selector) {
    return root.querySelector(selector);
  }

  function all(root, selector) {
    return Array.from(root.querySelectorAll(selector));
  }

  function setText(root, selector, text) {
    var node = el(root, selector);
    if (node) node.textContent = text;
  }

  function setHtml(root, selector, html) {
    var node = el(root, selector);
    if (node) node.innerHTML = html;
  }

  function showError(root, selector, error) {
    var message = error && error.message ? error.message : "Request failed";
    var code = error && error.code ? error.code : "ERROR";
    setHtml(root, selector, '<div class="v4-error" role="alert"><b>' + esc(code) + "</b> · " + esc(message) + "</div>");
  }

  function busy(button, on) {
    if (!button) return;
    if (on) {
      button.dataset.label = button.textContent;
      button.textContent = "Working…";
      button.disabled = true;
    } else {
      button.textContent = button.dataset.label || button.textContent;
      button.disabled = false;
    }
  }

  function flatten(obj, prefix, out, depth) {
    out = out || [];
    depth = depth || 0;
    if (out.length >= 80 || depth > 4 || obj === null || obj === undefined) return out;
    if (typeof obj !== "object") {
      out.push([prefix, obj]);
      return out;
    }
    Object.keys(obj).forEach(function (key) {
      var value = obj[key];
      var path = prefix ? prefix + "." + key : key;
      if (value && typeof value === "object" && !Array.isArray(value)) flatten(value, path, out, depth + 1);
      else if (Array.isArray(value)) {
        var items = value.slice(0, 12).map(function (item) {
          if (item && typeof item === "object") return item.name || item.interface_name || item.ipv4 || item.address || JSON.stringify(item).slice(0, 80);
          return String(item);
        });
        out.push([path, items.join(", ") + (value.length > 12 ? " …" : "")]);
      } else out.push([path, value]);
    });
    return out;
  }

  function metaTable(obj) {
    var rows = flatten(obj).filter(function (row) { return row[1] !== "" && row[1] !== null; });
    if (!rows.length) return '<div class="v4-empty">No metadata fields were extracted.</div>';
    return '<dl class="v4-kv">' + rows.map(function (row) {
      return "<dt>" + esc(row[0]) + "</dt><dd>" + esc(row[1]) + "</dd>";
    }).join("") + "</dl>";
  }

  function resultCard(env, extra) {
    if (!env) return "";
    return '<div class="v4-card">' +
      '<div class="v4-row" style="justify-content:space-between">' +
      '<b style="font-size:12px">' + esc(env.module) + "</b>" +
      badge((env.data && env.data.state) || env.verification) +
      "</div>" +
      '<div class="v4-mono" style="color:var(--v4-text-2);margin:4px 0">' + esc(env.source) + " · " + esc(env.collected_at_utc) + "</div>" +
      kv([
        ["Verification", env.verification],
        ["Confidence", env.confidence_basis],
        ["Precision", env.precision],
        ["Privacy", env.privacy_class],
      ]) +
      (extra || "") +
      ((env.warnings || []).length ? env.warnings.map(function (warning) { return '<div class="v4-warning">' + esc(warning) + "</div>"; }).join("") : "") +
      "</div>";
  }

  // Record the last envelope for the footer copy action.
  function remember(env) {
    S.lastResult = env;
    if (NS.updateFooter) NS.updateFooter();
    return env;
  }

  // -------------------------------------------------------------------------
  // 1. Location
  // -------------------------------------------------------------------------
  PANELS.location = {
    title: "My Location",
    footer: "Coordinates are parsed locally. External geocoding needs consent.",
    render: function () {
      return (
        '<div class="v4-panel" id="v4LocationPanel">' +
        '<h2>My Location</h2><p class="v4-lead">One-shot device location, shared coordinates or an authorized address.</p>' +
        '<div class="v4-seg" role="group" aria-label="Location input type">' +
        '<button type="button" data-lmode="mine" aria-pressed="true">My Location</button>' +
        '<button type="button" data-lmode="shared" aria-pressed="false">Shared Coordinates</button>' +
        '<button type="button" data-lmode="address" aria-pressed="false">Authorized Address</button>' +
        "</div>" +
        '<section data-lsection="mine">' +
        '<p>Browser location is requested once, only after you press the button. No background tracking.</p>' +
        '<div class="v4-row" style="flex-wrap:wrap;gap:6px">' +
        '<button type="button" class="v4-btn primary" id="v4LocMine">Use My Location</button>' +
        '<button type="button" class="v4-btn" id="v4LocImprove" aria-pressed="false">Improve Accuracy</button>' +
        '<button type="button" class="v4-btn" id="v4LocClear">Clear location</button>' +
        '</div>' +
        '<div id="v4LocMineOut" aria-live="polite"></div>' +
        "</section>" +
        '<section data-lsection="shared" hidden>' +
        '<div class="v4-field"><label for="v4CoordCombined">Combined coordinates (decimal or DMS)</label><input id="v4CoordCombined" placeholder="12.9716, 77.5946 or 12°58\'17.8&quot;N 77°35\'40.6&quot;E" /></div>' +
        '<div class="v4-row"><div class="v4-field" style="flex:1"><label for="v4Lat">Latitude</label><input id="v4Lat" inputmode="decimal" placeholder="-90 … 90" /></div>' +
        '<div class="v4-field" style="flex:1"><label for="v4Lon">Longitude</label><input id="v4Lon" inputmode="decimal" placeholder="-180 … 180" /></div></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4CoordPreview">Parse &amp; preview</button>' +
        '<button type="button" class="v4-btn" id="v4CoordUpdate">Update pin</button>' +
        '<button type="button" class="v4-btn" id="v4CoordCopy">Copy</button>' +
        '<button type="button" class="v4-btn" id="v4CoordRecenter">Recenter</button>' +
        '<button type="button" class="v4-btn" id="v4CoordMeasure">Measure</button>' +
        '<button type="button" class="v4-btn" id="v4CoordCompare">Compare</button>' +
        '<button type="button" class="v4-btn primary" id="v4CoordSaveEvidence">Save to evidence</button></div>' +
        '<div id="v4CoordOut" aria-live="polite"></div>' +
        '<div class="v4-field"><label for="v4CoordNote">Case note (kept in this browser until saved)</label><textarea id="v4CoordNote" maxlength="2000"></textarea></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn" id="v4CoordSaveNote">Add note</button><span class="v4-note" id="v4CoordNoteOut" style="margin:0;border:0;padding:0"></span></div>' +
        "</section>" +
        '<section data-lsection="address" hidden>' +
        '<div class="v4-field"><label for="v4Address">Authorized address</label><input id="v4Address" maxlength="300" placeholder="Customer or authorized organizational address" /></div>' +
        '<label style="display:flex;gap:7px;align-items:flex-start;font-size:11.5px;color:var(--v4-text-2);margin-bottom:9px"><input type="checkbox" id="v4AddressConsent" /> I confirm this address may be sent to the configured geocoder for matching.</label>' +
        '<button type="button" class="v4-btn primary" id="v4AddressResolve">Resolve address</button>' +
        '<div id="v4AddressOut" aria-live="polite"></div>' +
        "</section>" +
        '<h3>Summary</h3><div id="v4LocSummary"><div class="v4-empty">No location selected.</div></div>' +
        "</div>"
      );
    },
    bind: function (root) {
      var mode = "mine";
      all(root, "[data-lmode]").forEach(function (button) {
        button.onclick = function () {
          mode = button.dataset.lmode;
          all(root, "[data-lmode]").forEach(function (b) { b.setAttribute("aria-pressed", b === button ? "true" : "false"); });
          all(root, "[data-lsection]").forEach(function (section) { section.hidden = section.dataset.lsection !== mode; });
        };
      });
      function summary(rows) {
        setHtml(root, "#v4LocSummary", '<div class="v4-card">' + kv(rows) + "</div>");
      }
      el(root, "#v4LocMine").onclick = NS.requestDeviceLocation;
      var locWatchId = null;
      var locTimer = null;
      var bestLoc = null;
      function stopLocImprove() {
        if (locWatchId !== null && navigator.geolocation) {
          navigator.geolocation.clearWatch(locWatchId);
          locWatchId = null;
        }
        if (locTimer !== null) {
          clearTimeout(locTimer);
          locTimer = null;
        }
        var btn = el(root, "#v4LocImprove");
        if (btn) {
          btn.textContent = "Improve Accuracy";
          btn.setAttribute("aria-pressed", "false");
        }
      }
      var locImproveBtn = el(root, "#v4LocImprove");
      if (locImproveBtn) {
        locImproveBtn.onclick = function () {
          if (!navigator.geolocation) {
            setHtml(root, "#v4LocMineOut", '<div class="v4-error">Browser geolocation unavailable. Use Shared Mobile GPS for mobile device coordinates.</div>');
            return;
          }
          if (locWatchId !== null) {
            stopLocImprove();
            return;
          }
          bestLoc = null;
          locImproveBtn.textContent = "Cancel Improve";
          locImproveBtn.setAttribute("aria-pressed", "true");
          locTimer = setTimeout(function () {
            stopLocImprove();
            if (!bestLoc) setHtml(root, "#v4LocMineOut", '<div class="v4-note">Accuracy improvement stopped after 60s without a valid reading.</div>');
          }, 60000);
          locWatchId = navigator.geolocation.watchPosition(
            function (pos) {
              var c = pos.coords || {};
              var ageMs = Date.now() - (pos.timestamp || Date.now());
              if (!Number.isFinite(c.latitude) || !Number.isFinite(c.longitude) || Math.abs(c.latitude) > 90 || Math.abs(c.longitude) > 180 || ageMs > 60000) return;
              if (bestLoc && bestLoc.timestamp > pos.timestamp) return;
              if (!bestLoc || !c.accuracy || !bestLoc.accuracy || c.accuracy <= bestLoc.accuracy || pos.timestamp > bestLoc.timestamp) {
                bestLoc = { latitude: c.latitude, longitude: c.longitude, accuracy: c.accuracy || null, timestamp: pos.timestamp };
                NS.addMarker("my_location", [c.latitude, c.longitude], "Device location (Browser Geolocation)", c.accuracy || null, {
                  replace_key: "browser_device_location",
                  source_type: "DEVICE_GEOLOCATION",
                  source_provider: "Browser Geolocation API (OS/Wi-Fi/GPS)",
                  inspector_tab: "location",
                  layer_key: "my_location",
                });
                var accText = c.accuracy ? "±" + Math.round(c.accuracy) + " m" : "unknown";
                setHtml(root, "#v4LocMineOut", '<div class="v4-card">' + kv([["Latitude", c.latitude.toFixed(6)], ["Longitude", c.longitude.toFixed(6)], ["Accuracy", accText], ["Reading age", Math.max(0, Math.round(ageMs / 1000)) + " s"], ["Source", "Browser Geolocation API (OS/Wi-Fi/GPS)"]]) + "</div>");
                if (c.accuracy && c.accuracy <= 20) stopLocImprove();
              }
            },
            function (err) {
              stopLocImprove();
              var msg = err && err.code === 1 ? "Location permission denied. Use Shared Mobile GPS if desktop location is unavailable." : "Unable to improve device location accuracy.";
              setHtml(root, "#v4LocMineOut", '<div class="v4-error">' + esc(msg) + "</div>");
            },
            { enableHighAccuracy: true, maximumAge: 0, timeout: 30000 }
          );
        };
      }
      window.addEventListener("pagehide", stopLocImprove);
      document.addEventListener("visibilitychange", function () { if (document.hidden) stopLocImprove(); });
      el(root, "#v4LocClear").onclick = function () { stopLocImprove(); NS.clearLocation(); };
      function readCoordinates() {
        var combined = el(root, "#v4CoordCombined").value;
        if (combined.trim()) return U.parseCoordinates(combined);
        var lat = el(root, "#v4Lat").value;
        var lon = el(root, "#v4Lon").value;
        if (lat === "" || lon === "") return null;
        return U.parseCoordinates(lat + ", " + lon);
      }
      el(root, "#v4CoordPreview").onclick = function () {
        var parsed = readCoordinates();
        if (!parsed) {
          setHtml(root, "#v4CoordOut", '<div class="v4-error">Invalid coordinates. Use decimal pairs or DMS with hemispheres; latitude −90…90, longitude −180…180.</div>');
          return;
        }
        setHtml(root, "#v4CoordOut", '<div class="v4-card">' + badge("available") + kv([["Latitude", parsed.lat], ["Longitude", parsed.lng], ["CRS", "WGS84 (EPSG:4326)"], ["Precision", "exact input"], ["Source", "user-supplied"]]) + "</div>");
      };
      el(root, "#v4CoordUpdate").onclick = function () {
        var parsed = readCoordinates();
        if (!parsed) { setHtml(root, "#v4CoordOut", '<div class="v4-error">Nothing to plot: coordinates are invalid.</div>'); return; }
        NS.clearLocation();
        NS.addMarker("unverified", [parsed.lat, parsed.lng], "Shared coordinates (user-supplied)", null, {
          marker_id: "rk_location_manual", inspector_tab: "location", layer_key: "shared"
        });
        if (S.map) S.map.setView([parsed.lat, parsed.lng], 14);
        summary([
          ["Latitude", parsed.lat],
          ["Longitude", parsed.lng],
          ["CRS", "WGS84"],
          ["Source", "user-supplied"],
          ["Accuracy", "not reported (user-supplied point)"],
          ["Status", "unverified"],
          ["Timestamp", new Date().toISOString()],
          ["Verification", "unverified"],
          ["Precision", "exact input"],
        ]);
      };
      el(root, "#v4CoordCopy").onclick = function () {
        var parsed = readCoordinates();
        var text = parsed ? parsed.lat + ", " + parsed.lng : "";
        if (!text) return;
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Copied " + text); }, function () { NS.toast(text); });
      };
      el(root, "#v4CoordRecenter").onclick = function () {
        var parsed = readCoordinates();
        if (parsed && S.map) S.map.setView([parsed.lat, parsed.lng], 14);
      };
      el(root, "#v4CoordMeasure").onclick = function () { document.getElementById("v4Measure").click(); };
      el(root, "#v4CoordCompare").onclick = function () { document.getElementById("v4Compare").click(); };
      el(root, "#v4CoordSaveNote").onclick = function () {
        var parsed = readCoordinates();
        var note = el(root, "#v4CoordNote").value.trim();
        if (!parsed) { setText(root, "#v4CoordNoteOut", "Add valid coordinates first."); return; }
        if (!note) { setText(root, "#v4CoordNoteOut", "Write a note first."); return; }
        var total = saveSessionNote(parsed, note);
        setText(root, "#v4CoordNoteOut", "Note kept in this session · " + total + " total.");
      };
      function waitForJob(jobId) {
        var attempts = 0;
        return new Promise(function (resolve, reject) {
          function check() {
            attempts += 1;
            api("/api/map/jobs/" + encodeURIComponent(jobId)).then(function (job) {
              if (job.status === "completed") return resolve(job);
              if (job.status === "failed" || job.status === "cancelled") return reject(new Error(job.error_message || ("Analysis job " + job.status)));
              if (attempts >= 50) return reject(new Error("Timed out waiting for the analysis job"));
              setTimeout(check, 600);
            }, reject);
          }
          check();
        });
      }
      el(root, "#v4CoordSaveEvidence").onclick = async function () {
        var button = el(root, "#v4CoordSaveEvidence");
        var parsed = readCoordinates();
        if (!parsed) {
          setHtml(root, "#v4CoordOut", '<div class="v4-error">Cannot save: coordinates are invalid.</div>');
          return;
        }
        if (!S.caseId) {
          setHtml(root, "#v4CoordOut", '<div class="v4-error">Select a case in the header first. Evidence is always case-scoped.</div>');
          return;
        }
        busy(button, true);
        try {
          var at = new Date().toISOString();
          var record = {
            kind: "map-location",
            crs: "WGS84 (EPSG:4326)",
            latitude: parsed.lat,
            longitude: parsed.lng,
            source: "user-supplied shared coordinates",
            accuracy_m: null,
            status: "unverified",
            captured_at_utc: at,
            case_id: S.caseId,
          };
          var name = "location-" + parsed.lat.toFixed(6) + "_" + parsed.lng.toFixed(6) + ".json";
          var form = new FormData();
          form.append("file", new File([JSON.stringify(record, null, 2)], name, { type: "application/json" }), name);
          form.append("case_id", S.caseId);
          var started = await api("/api/map/files", {
            method: "POST",
            body: form,
            headers: { "Idempotency-Key": "loc-" + S.caseId + "-" + parsed.lat.toFixed(6) + "-" + parsed.lng.toFixed(6) + "-" + at },
          });
          await waitForJob(started.job_id);
          var saved = await api("/api/cases/" + encodeURIComponent(S.caseId) + "/evidence", {
            body: { job_id: started.job_id, note: "Location " + parsed.lat + ", " + parsed.lng },
          });
          setHtml(root, "#v4CoordOut", '<div class="v4-card">' + badge("verified") + " Evidence " + esc(saved.evidence_id) + (saved.duplicate ? " already existed (no duplicate saved)." : " saved with a custody event.") + "</div>");
        } catch (error) {
          showError(root, "#v4CoordOut", error);
        } finally {
          busy(button, false);
        }
      };
    },
  };

  // -------------------------------------------------------------------------
  // 2. Phone
  // -------------------------------------------------------------------------
  PANELS.mobile_geo = {
    title: "Mobile GPS",
    footer: "Foreground device GPS only with explicit permission. No silent or background tracking.",
    render: function () {
      return (
        '<h2>Mobile GPS &amp; Geolocation</h2>' +
        '<p class="v4-sub">Explicit device GPS reading, optional foreground watch (stops when you leave this tab), authorized enrolled devices, and expiring voluntary sharing.</p>' +
        '<div class="v4-card"><b>A. This Device Mobile GPS</b>' +
        '<div class="v4-row" style="margin-top:8px;flex-wrap:wrap;gap:6px">' +
        '<button type="button" class="v4-btn primary" id="v45GeoRequest">Get Current GPS</button>' +
        '<button type="button" class="v4-btn" id="v45GeoImprove" aria-pressed="false">Improve Accuracy (60s)</button>' +
        '<button type="button" class="v4-btn" id="v45GeoWatch" aria-pressed="false">Start Foreground Watch</button>' +
        '<button type="button" class="v4-btn" id="v45GeoCenter" disabled>Center Map</button>' +
        '<button type="button" class="v4-btn" id="v45GeoCopy" disabled>Copy</button>' +
        '<button type="button" class="v4-btn" id="v45GeoSave" disabled>Save to Case</button>' +
        '<button type="button" class="v4-btn ghost" id="v45GeoClear">Clear</button>' +
        '</div>' +
        '<div id="v45GeoHttpsNote" class="v4-note" style="margin-top:6px" hidden></div>' +
        '<div id="v45GeoAccuracyBadge" style="margin-top:6px" hidden></div>' +
        '<div id="v45GeoOut" class="v4-note" style="margin-top:8px">No GPS reading yet. Browser asks explicit permission only when you click.</div></div>' +
        '<div class="v4-card" style="margin-top:10px"><b>B. Authorized Enrolled Mobile Devices</b>' +
        '<div class="v4-field" style="margin-top:8px"><label for="v45DevLabel">Device label</label><input id="v45DevLabel" placeholder="e.g. Authorized Field Phone (synthetic)" /></div>' +
        '<div class="v4-field"><label for="v45DevPlat">Platform</label><select id="v45DevPlat"><option value="android">Android</option><option value="ios">iOS</option><option value="tablet">Tablet</option><option value="other">Other</option></select></div>' +
        '<label class="v4-row" style="font-size:12px;gap:6px;margin:6px 0"><input type="checkbox" id="v45DevConsent" /> Device owner gave explicit consent</label>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v45DevAdd">Enroll Device</button><button type="button" class="v4-btn" id="v45DevRefresh">Refresh</button></div>' +
        '<div id="v45DevList" style="margin-top:8px"></div></div>' +
        '<div class="v4-card" style="margin-top:10px"><b>C. Voluntary Sharing Sessions</b>' +
        '<div id="v45SharePolicy" class="v4-note" style="margin-top:6px">Checking policy…</div>' +
        '<div class="v4-row" style="margin-top:8px;gap:6px"><input id="v45ShareLabel" placeholder="Session label" style="flex:1" /><button type="button" class="v4-btn" id="v45ShareCreate">Create Session</button></div>' +
        '<div id="v45ShareList" style="margin-top:8px"></div></div>'
      );
    },
    bind: function (root) {
      var geoOut = el(root, "#v45GeoOut");
      var accBadge = el(root, "#v45GeoAccuracyBadge");
      var httpsNote = el(root, "#v45GeoHttpsNote");
      var reqBtn = el(root, "#v45GeoRequest");
      var improveBtn = el(root, "#v45GeoImprove");
      var watchBtn = el(root, "#v45GeoWatch");
      var centerBtn = el(root, "#v45GeoCenter");
      var copyBtn = el(root, "#v45GeoCopy");
      var saveBtn = el(root, "#v45GeoSave");
      var lastGps = null;
      var watchId = null;
      var improveTimer = null;
      var permState = "prompt/unknown";
      if (navigator.permissions && navigator.permissions.query) {
        navigator.permissions.query({ name: "geolocation" }).then(function (st) {
          permState = st.state;
          st.onchange = function () {
            permState = st.state;
            if (st.state === "denied") stopWatch();
          };
        }).catch(function () {});
      }

      if (httpsNote && location.protocol !== "https:" && location.hostname !== "localhost" && location.hostname !== "127.0.0.1") {
        httpsNote.hidden = false;
        httpsNote.textContent = "Note: Mobile browsers require HTTPS for GPS access. Use an HTTPS origin on Android/iOS.";
      }

      var accuracyLevel = function (m) {
        if (!m || !isFinite(m) || m <= 0) return { label: "Accuracy unknown", cls: "revoked" };
        if (m <= 20) return { label: "High accuracy (±" + Math.round(m) + " m)", cls: "reported" };
        if (m <= 100) return { label: "Good accuracy (±" + Math.round(m) + " m)", cls: "reported" };
        if (m <= 500) return { label: "Moderate accuracy (±" + Math.round(m) + " m)", cls: "" };
        if (m <= 1000) return { label: "Low accuracy (±" + Math.round(m) + " m)", cls: "revoked" };
        return { label: "LOW ACCURACY — EXACT POSITION UNAVAILABLE (±" + Math.round(m) + " m)", cls: "revoked" };
      };

      var applyPosition = function (pos, recenter, allowWorse) {
        var c = pos && pos.coords;
        if (!c || !Number.isFinite(c.latitude) || !Number.isFinite(c.longitude) || Math.abs(c.latitude) > 90 || Math.abs(c.longitude) > 180) return;
        var posMs = pos.timestamp || Date.now();
        var ageSec = Math.max(0, Math.round((Date.now() - posMs) / 1000));
        if (ageSec > 60) return; // Reject stale readings
        if (lastGps && lastGps.timestampMs && posMs < lastGps.timestampMs) return; // Prevent older async result overwriting newer
        if (!allowWorse && lastGps && lastGps.accuracy && c.accuracy && c.accuracy > lastGps.accuracy) return;

        var ts = new Date(posMs).toISOString();
        lastGps = {
          latitude: c.latitude,
          longitude: c.longitude,
          accuracy: c.accuracy || null,
          altitude: c.altitude,
          heading: c.heading,
          speed: c.speed,
          timestamp: ts,
          timestampMs: posMs,
        };
        if (accBadge) {
          var lvl = accuracyLevel(c.accuracy);
          accBadge.hidden = false;
          accBadge.innerHTML = '<span class="v45-fresh-pill ' + lvl.cls + '">' + esc(lvl.label) + "</span>";
        }
        if (geoOut) {
          geoOut.innerHTML = kv([
            ["Latitude", c.latitude.toFixed(6)],
            ["Longitude", c.longitude.toFixed(6)],
            ["Accuracy", c.accuracy ? "±" + Math.round(c.accuracy) + " m" : "Not supplied"],
            ["Timestamp", ts],
            ["Reading age", ageSec + " s"],
            ["Permission status", permState],
            ["Altitude", c.altitude !== null && c.altitude !== undefined ? Math.round(c.altitude) + " m" : "Unavailable"],
            ["Heading", c.heading !== null && c.heading !== undefined ? Math.round(c.heading) + "°" : "Unavailable"],
            ["Speed", c.speed !== null && c.speed !== undefined ? c.speed.toFixed(1) + " m/s" : "Unavailable"],
            ["Mode", watchId !== null ? "Foreground watch (active)" : "One-shot reading"],
            ["Source", "Browser Geolocation API (OS/Wi-Fi/GPS)"],
          ]);
        }
        if (centerBtn) centerBtn.disabled = false;
        if (copyBtn) copyBtn.disabled = false;
        if (saveBtn) saveBtn.disabled = false;
        NS.addMarker("my_location", [c.latitude, c.longitude], "Device location (Browser Geolocation)", c.accuracy || null, {
          replace_key: "browser_device_location",
          source_type: "DEVICE_GEOLOCATION",
          source_provider: "Browser Geolocation API (OS/Wi-Fi/GPS)",
          geographic_precision: c.accuracy && c.accuracy <= 20 ? "High accuracy" : accuracyLevel(c.accuracy).label,
          verification_status: "Device-reported (explicit permission)",
          confidence_description: c.accuracy ? "Provider-supplied radius ±" + Math.round(c.accuracy) + " m" : "No accuracy supplied",
          observed_at: ts,
          inspector_tab: "mobile_geo",
          layer_key: "my_location",
          limitations: "Browser geolocation may use GPS, Wi-Fi, cellular, or OS location services; never guaranteed exact satellite GPS.",
        });
        if (recenter && S.map) {
          var targetZoom = c.accuracy && c.accuracy <= 100 ? 16 : c.accuracy && c.accuracy <= 500 ? 14 : 11;
          S.map.setView([c.latitude, c.longitude], targetZoom);
        }
      };

      var showGeoError = function (err) {
        var msg = err && err.code === 1 ? "Permission denied by browser/device. Use Shared Mobile GPS (Section C) for mobile coordinates."
          : err && err.code === 2 ? "Position unavailable. Check Windows/device location services or use Shared Mobile GPS."
          : err && err.code === 3 ? "Location request timed out (30s). Retry or use Shared Mobile GPS."
          : "Geolocation failed.";
        if (geoOut) geoOut.innerHTML = '<div class="v4-error">' + esc(msg) + "</div>";
      };

      var stopWatch = function () {
        if (watchId !== null && navigator.geolocation) {
          navigator.geolocation.clearWatch(watchId);
          watchId = null;
        }
        if (improveTimer !== null) {
          clearTimeout(improveTimer);
          improveTimer = null;
        }
        if (watchBtn) {
          watchBtn.textContent = "Start Foreground Watch";
          watchBtn.setAttribute("aria-pressed", "false");
        }
        if (improveBtn) {
          improveBtn.textContent = "Improve Accuracy (60s)";
          improveBtn.setAttribute("aria-pressed", "false");
        }
      };
      root._stopGpsWatch = stopWatch;

      if (reqBtn) reqBtn.onclick = function () {
        if (!navigator.geolocation) {
          if (geoOut) geoOut.textContent = "Geolocation API unavailable in this browser.";
          return;
        }
        busy(reqBtn, true);
        navigator.geolocation.getCurrentPosition(
          function (pos) { busy(reqBtn, false); applyPosition(pos, true, true); },
          function (err) { busy(reqBtn, false); showGeoError(err); },
          { enableHighAccuracy: true, timeout: 30000, maximumAge: 0 }
        );
      };

      if (improveBtn) improveBtn.onclick = function () {
        if (!navigator.geolocation) {
          if (geoOut) geoOut.textContent = "Geolocation API unavailable in this browser.";
          return;
        }
        if (watchId !== null) {
          stopWatch();
          NS.toast("Accuracy improvement cancelled.");
          return;
        }
        improveBtn.textContent = "Cancel Improve";
        improveBtn.setAttribute("aria-pressed", "true");
        improveTimer = setTimeout(function () {
          stopWatch();
          NS.toast("Accuracy improvement completed (60s limit).");
        }, 60000);
        watchId = navigator.geolocation.watchPosition(
          function (pos) {
            applyPosition(pos, true, false);
            if (pos && pos.coords && pos.coords.accuracy && pos.coords.accuracy <= 20) {
              stopWatch();
              NS.toast("High accuracy achieved (±" + Math.round(pos.coords.accuracy) + " m).");
            }
          },
          function (err) { showGeoError(err); stopWatch(); },
          { enableHighAccuracy: true, timeout: 30000, maximumAge: 0 }
        );
      };

      if (improveBtn) improveBtn.onclick = function () {
        if (!navigator.geolocation) {
          if (geoOut) geoOut.textContent = "Geolocation API unavailable in this browser.";
          return;
        }
        if (watchId !== null) {
          stopWatch();
          NS.toast("Accuracy improvement cancelled.");
          return;
        }
        improveBtn.textContent = "Cancel Improve";
        improveBtn.setAttribute("aria-pressed", "true");
        improveTimer = setTimeout(function () {
          stopWatch();
          NS.toast("Accuracy improvement completed (60s limit).");
        }, 60000);
        watchId = navigator.geolocation.watchPosition(
          function (pos) {
            applyPosition(pos, true, false);
            if (pos && pos.coords && pos.coords.accuracy && pos.coords.accuracy <= 20) {
              stopWatch();
              NS.toast("High accuracy achieved (±" + Math.round(pos.coords.accuracy) + " m).");
            }
          },
          function (err) { showGeoError(err); stopWatch(); },
          { enableHighAccuracy: true, timeout: 30000, maximumAge: 0 }
        );
      };

      if (watchBtn) watchBtn.onclick = function () {
        if (!navigator.geolocation) {
          if (geoOut) geoOut.textContent = "Geolocation API unavailable in this browser.";
          return;
        }
        if (watchId !== null) {
          stopWatch();
          NS.toast("Foreground GPS watch stopped.");
          return;
        }
        watchId = navigator.geolocation.watchPosition(
          function (pos) { applyPosition(pos, false, true); },
          function (err) { showGeoError(err); stopWatch(); },
          { enableHighAccuracy: true, timeout: 30000, maximumAge: 0 }
        );
        watchBtn.textContent = "Stop Foreground Watch";
        watchBtn.setAttribute("aria-pressed", "true");
        NS.toast("Foreground GPS watch active — stops automatically when you leave this page.");
      };
      window.addEventListener("pagehide", stopWatch);

      if (centerBtn) centerBtn.onclick = function () {
        if (lastGps && S.map) S.map.setView([lastGps.latitude, lastGps.longitude], lastGps.accuracy && lastGps.accuracy < 150 ? 16 : 13);
      };

      if (copyBtn) copyBtn.onclick = function () {
        if (!lastGps) return;
        var text = lastGps.latitude.toFixed(6) + ", " + lastGps.longitude.toFixed(6);
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(
          function () { NS.toast("Copied " + text); },
          function () { NS.toast(text); }
        );
      };

      if (saveBtn) saveBtn.onclick = async function () {
        if (!lastGps) return;
        busy(saveBtn, true);
        try {
          var res = await api("/api/map/observations", {
            body: {
              observation_id: "gps_" + Date.now(),
              marker_id: "rk_browser_device_location",
              marker_type: "my_location",
              source_type: "browser_geolocation",
              source_provider: "Device GPS / Browser Geolocation API",
              latitude: lastGps.latitude,
              longitude: lastGps.longitude,
              accuracy_meters: lastGps.accuracy && lastGps.accuracy > 0 ? lastGps.accuracy : null,
              geographic_precision: lastGps.accuracy && lastGps.accuracy <= 30 ? "high-precision device GPS" : "device-reported location",
              verification_status: "device-reported (explicit permission)",
              observed_at: lastGps.timestamp,
              case_id: S.caseId || "",
              display_label: "Mobile GPS reading",
              limitations: "Device-reported accuracy only; never guarantees exact physical position.",
            },
          });
          NS.toast("GPS observation saved" + (S.caseId ? " to case " + S.caseId : "") + " (" + ((res.marker && res.marker.observation_id) || "ok") + ").");
        } catch (err) {
          NS.toast(err.message || "Failed to save GPS observation.");
        } finally {
          busy(saveBtn, false);
        }
      };

      document.addEventListener("visibilitychange", function () {
        if (document.hidden && watchId !== null) stopWatch();
      });

      var clearBtn = el(root, "#v45GeoClear");
      if (clearBtn) clearBtn.onclick = function () {
        stopWatch();
        lastGps = null;
        if (centerBtn) centerBtn.disabled = true;
        if (copyBtn) copyBtn.disabled = true;
        if (saveBtn) saveBtn.disabled = true;
        if (accBadge) { accBadge.hidden = true; accBadge.innerHTML = ""; }
        if (geoOut) geoOut.textContent = "GPS reading cleared.";
        NS.clearLocation();
      };
      var applySharingPolicyState = function (btnId, inputId, pol) {
        var btn = el(root, btnId);
        var inp = el(root, inputId);
        var enabled = Boolean(pol && pol.sharing_enabled);
        if (btn) {
          btn.disabled = !enabled;
          btn.title = enabled ? "Create expiring voluntary sharing session" : "Disabled by administrator policy (LOCATION_SHARING_ENABLED=false)";
        }
        if (inp) {
          inp.disabled = !enabled;
        }
        return enabled;
      };
      var loadMobileState = async function () {
        try {
          var st = await api("/api/map/mobile-geo/status");
          var pol = st.policy || {};
          var sharingEnabled = applySharingPolicyState("#v45ShareCreate", "#v45ShareLabel", pol);
          setHtml(root, "#v45SharePolicy",
            'Sharing: <b>' + (sharingEnabled ? "ENABLED" : "DISABLED") + "</b> · " +
            'Consent required: <b>' + (pol.consent_required ? "YES" : "NO") + "</b> · " +
            'TTL: <b>' + esc(pol.session_ttl_minutes) + " min</b> · " +
            'Background tracking: <b>OFF</b>' +
            (sharingEnabled ? "" : '<br><span style="color:#f59e0b">Administrator opt-in required: set LOCATION_SHARING_ENABLED=true to create sharing sessions.</span>') +
            (pol.https_note ? '<br><span style="opacity:.8">' + esc(pol.https_note) + "</span>" : "")
          );
        } catch (e) {
          applySharingPolicyState("#v45ShareCreate", "#v45ShareLabel", null);
          setHtml(root, "#v45SharePolicy", '<div class="v4-note">Sharing policy unavailable. Session creation disabled until status recovers.</div>');
        }
        try {
          var devs = await api("/api/map/mobile-geo/devices");
          var rows = devs.devices || [];
          setHtml(root, "#v45DevList", rows.length
            ? rows.map(function (d) {
              return '<div class="v45-device-item"><div><b>' + esc(d.label) + '</b> <span class="v45-fresh-pill ' + esc(d.online_state) + '">' + esc(d.online_state) + '</span><br><span class="v4-note">' + esc(d.platform) + ' · freshness: ' + esc(d.freshness) + (d.last_accuracy_m ? " · ±" + Math.round(d.last_accuracy_m) + "m" : "") + '</span></div>' +
                (!d.revoked ? '<button type="button" class="v4-btn ghost" data-revoke-dev="' + esc(d.device_id) + '">Revoke</button>' : "") + "</div>";
            }).join("")
            : '<div class="v4-note">No enrolled devices yet.</div>');
          el(root, "#v45DevList").querySelectorAll("[data-revoke-dev]").forEach(function (btn) {
            btn.onclick = async function () {
              try {
                await api("/api/map/mobile-geo/devices/" + encodeURIComponent(btn.dataset.revokeDev) + "/revoke", { method: "POST", body: {} });
                NS.toast("Device location permission revoked.");
                loadMobileState();
              } catch (err) { NS.toast(err.message || "Revoke failed"); }
            };
          });
        } catch (e) { setHtml(root, "#v45DevList", '<div class="v4-note">Unable to load devices.</div>'); }
        try {
          var ses = await api("/api/map/mobile-geo/sessions");
          var srows = ses.sessions || [];
          setHtml(root, "#v45ShareList", srows.length
            ? srows.map(function (s) {
              return '<div class="v45-device-item"><div><b>' + esc(s.label) + '</b> <span class="v45-fresh-pill ' + (s.active ? "reported" : "revoked") + '">' + (s.active ? "active" : "ended") + '</span><br><span class="v4-note">Expires ' + esc(String(s.expires_at).slice(0, 19).replace("T", " ")) + '</span></div>' +
                (s.active ? '<button type="button" class="v4-btn ghost" data-revoke-ses="' + esc(s.session_id) + '">Revoke</button>' : "") + "</div>";
            }).join("")
            : '<div class="v4-note">No sharing sessions.</div>');
          el(root, "#v45ShareList").querySelectorAll("[data-revoke-ses]").forEach(function (btn) {
            btn.onclick = async function () {
              try {
                await api("/api/map/mobile-geo/sessions/" + encodeURIComponent(btn.dataset.revokeSes) + "/revoke", { method: "POST", body: {} });
                NS.toast("Sharing session revoked.");
                loadMobileState();
              } catch (err) { NS.toast(err.message || "Revoke failed"); }
            };
          });
        } catch (e) { /* ignore */ }
      };
      var addBtn = el(root, "#v45DevAdd");
      if (addBtn) addBtn.onclick = async function () {
        var label = (el(root, "#v45DevLabel").value || "").trim();
        var plat = el(root, "#v45DevPlat").value || "unknown";
        var consent = !!el(root, "#v45DevConsent").checked;
        if (!label) { NS.toast("Enter a device label."); return; }
        try {
          await api("/api/map/mobile-geo/devices", { body: { label: label, platform: plat, consent_granted: consent, case_id: S.caseId || "" } });
          el(root, "#v45DevLabel").value = "";
          el(root, "#v45DevConsent").checked = false;
          NS.toast("Device enrolled with explicit consent.");
          loadMobileState();
        } catch (err) { NS.toast(err.message || "Enroll failed"); }
      };
      var refBtn = el(root, "#v45DevRefresh");
      if (refBtn) refBtn.onclick = loadMobileState;
      var shBtn = el(root, "#v45ShareCreate");
      if (shBtn) shBtn.onclick = async function () {
        if (shBtn.disabled) {
          NS.toast("Voluntary location sharing is disabled by administrator policy.");
          return;
        }
        var label = (el(root, "#v45ShareLabel").value || "").trim() || "Voluntary share";
        try {
          await api("/api/map/mobile-geo/sessions", { body: { label: label } });
          el(root, "#v45ShareLabel").value = "";
          NS.toast("Expiring sharing session created.");
          loadMobileState();
        } catch (err) {
          var msg = String((err && err.message) || "");
          if (msg.indexOf("SHARING_DISABLED") !== -1 || msg.indexOf("503") !== -1) {
            NS.toast("Voluntary location sharing is disabled. Administrator must enable LOCATION_SHARING_ENABLED=true.");
          } else {
            NS.toast(msg || "Unable to create sharing session.");
          }
        }
      };
      root._loadMobileState = loadMobileState;
    },
    shown: function () {
      var host = document.getElementById("v4Panel-mobile_geo");
      if (host && typeof host._loadMobileState === "function") host._loadMobileState();
    },
  };

  PANELS.phone = {
    title: "Mobile Number",
    footer: "Numbering metadata, explicit device GPS, and voluntary Shared GPS are kept separate.",
    render: function () {
      return (
        '<h2>Mobile Intelligence</h2>' +
        '<div class="v6-3d-card-banner" style="padding:8px 10px;margin-bottom:10px">' +
        '<img src="/static/assets/v6/map/smartphone-sim-3d.webp" alt="3D Smartphone and SIM Hardware" style="width:92px;height:66px">' +
        '<div style="font-size:11.5px;line-height:1.4;color:var(--v4-text-2,#A8BCD5)">' +
        '<strong style="color:#F2F6FF;display:block;margin-bottom:2px">Mobile Number &amp; SIM Metadata</strong>' +
        'Numbering-plan region &amp; carrier analysis. Device GPS remains strictly consent-gated.' +
        '</div></div>' +
        '<div class="v45-subtabs" role="tablist" aria-label="Mobile intelligence modes">' +
        '<button type="button" class="v45-subtab is-active" role="tab" aria-selected="true" data-mob-sub="number">Number Intelligence</button>' +
        '<button type="button" class="v45-subtab" role="tab" aria-selected="false" data-mob-sub="profile">Authorized Profile</button>' +
        '<button type="button" class="v45-subtab" role="tab" aria-selected="false" data-mob-sub="gps">My Device GPS</button>' +
        '<button type="button" class="v45-subtab" role="tab" aria-selected="false" data-mob-sub="shared">Shared Mobile GPS</button>' +
        '</div>' +
        '<div data-mob-pane="number">' +
        '<p class="v4-lead">Select a country for local numbers or enter an international number with +.</p>' +
        '<div class="v4-field"><label for="v4PhoneRegion">Country</label><select id="v4PhoneRegion"><option value="IN">India (+91)</option></select></div>' +
        '<div class="v4-field"><label for="v4PhoneNumber">Number</label><input id="v4PhoneNumber" type="tel" inputmode="tel" maxlength="40" autocomplete="off" placeholder="+91 98765 43210 or local number" /></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4PhoneGo">Analyze number</button><button type="button" class="v4-btn" id="v4PhoneCopy">Copy result</button><button type="button" class="v4-btn" id="v4PhoneClear">Clear</button></div>' +
        '<div id="v4PhoneOut" aria-live="polite"></div>' +
        '<div class="v4-note">Device and Wi-Fi markers are separate map layers. This check does not locate a phone or identify its owner.</div>' +
        '<div class="v4-card" style="margin-top:8px;padding:10px 12px">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px">' +
        '<b style="font-size:12px">Quick GPS Access</b>' +
        '<span class="v4-badge" style="font-size:10.5px">Consent Required</span>' +
        '</div>' +
        '<div class="v4-row" style="gap:6px;flex-wrap:wrap">' +
        '<button type="button" class="v4-btn ghost" data-mob-jump="gps" style="font-size:11.5px;padding:4px 10px">My Device GPS</button>' +
        '<button type="button" class="v4-btn ghost" data-mob-jump="shared" style="font-size:11.5px;padding:4px 10px">Shared Mobile GPS</button>' +
        '<button type="button" class="v4-btn ghost" data-mgps-keys style="font-size:11.5px;padding:4px 10px;color:#00daff">API Keys</button>' +
        '</div>' +
        '</div>' +
        '<details class="v4-details" open style="margin-top:8px">' +
        '<summary>Provider availability &amp; supported metadata</summary>' +
        '<div class="v4-details-body" style="font-size:11.5px;line-height:1.45;color:var(--v4-muted,#94a3b8)">' +
        '<div>• <b>Local</b>: Google libphonenumber (E.164, international/national format, country, number type, region, timezone)</div>' +
        '<div>• <b>Optional APIs</b>: Twilio Lookup, Numverify, AbstractAPI (configure in API Keys)</div>' +
        '</div>' +
        '</details>' +
        '<details class="v4-details" style="margin-top:6px">' +
        '<summary>Send GPS Request (SMS Consent Invitation)</summary>' +
        '<div class="v4-details-body" style="font-size:11.5px;line-height:1.45">' +
        '<div class="v4-field"><label for="v45SmsPurpose">Purpose (shown to recipient)</label><input id="v45SmsPurpose" maxlength="200" placeholder="Authorized asset / field verification" /></div>' +
        '<div class="v4-field"><label for="v45SmsOrg">Organization</label><input id="v45SmsOrg" maxlength="100" value="SNMK Security" /></div>' +
        '<label style="display:flex;gap:6px;align-items:flex-start;margin:6px 0"><input type="checkbox" id="v45SmsConfirm" /> I confirm explicit authorization to send a 15-minute single-use consent request.</label>' +
        '<div class="v4-row" style="gap:6px;flex-wrap:wrap">' +
        '<button type="button" class="v4-btn primary" id="v45SmsSendBtn">Send GPS Request (SMS)</button>' +
        '<button type="button" class="v4-btn" id="v45QrOnlyBtn">Generate QR Invite</button>' +
        '</div>' +
        '<div id="v45SmsOut" style="margin-top:8px" aria-live="polite"></div>' +
        '</details>' +
        '<details class="v4-details" style="margin-top:6px">' +
        '<summary>Authorized OSINT (official numbering-plan sources)</summary>' +
        '<div class="v4-details-body" style="font-size:11.5px;line-height:1.45">' +
        '<div class="v4-field" style="margin-bottom:6px"><label>Source attribution</label><div class="v4-note" style="margin:2px 0">Google libphonenumber numbering plan (local, offline) &bull; official country calling codes, region and timezone metadata.</div></div>' +
        '<div class="v4-row" style="gap:6px;flex-wrap:wrap"><button type="button" class="v4-btn ghost" id="v45OsintRefresh" style="font-size:11px;padding:3px 8px">Refresh metadata</button><span class="v4-badge" id="v45OsintBadge" style="font-size:10px">Local numbering plan</span></div>' +
        '<div id="v45OsintOut" style="margin-top:6px;font-size:11.5px;color:var(--v4-text-2)"></div>' +
        '<div class="v4-note" style="margin-top:6px;font-size:11px">Legitimate OSINT sources: official numbering-plan data, published carrier metadata, and user-supplied business records. No private subscriber, address, social-profile or leaked-database lookups.</div>' +
        '</details>' +
        '<details class="v4-details" style="margin-top:6px">' +
        '<summary>Location accuracy &amp; privacy notice</summary>' +
        '<div class="v4-details-body" style="font-size:11.5px;line-height:1.45;color:var(--v4-muted,#94a3b8)">' +
        'Phone numbers only expose numbering-plan region and carrier metadata—never subscriber identity or live GPS. Use My Device GPS or Shared Mobile GPS for measured coordinates.' +
        '</div>' +
        '</details>' +
        '</div>' +
        '<div data-mob-pane="profile" class="m5-profile" aria-live="polite" hidden></div>' +
        '<div data-mob-pane="gps" hidden>' +
        '<p class="v4-lead">Actual device-reported GPS coordinates with explicit browser permission — never derived from a phone number.</p>' +
        '<div class="v4-card">' +
        '<dl class="v4-kv">' +
        '<dt>Location source</dt><dd>Device GPS / OS location</dd>' +
        '<dt>Latitude / Longitude</dt><dd id="v45MGpsCoords">Awaiting location</dd>' +
        '<dt>Accuracy</dt><dd id="v45MGpsAcc">Awaiting measurement</dd>' +
        '<dt>Permission</dt><dd id="v45MGpsPerm">Required</dd>' +
        '<dt>Map layer</dt><dd><div class="v4-row" style="gap:4px;flex-wrap:wrap">' +
        '<button type="button" class="v4-btn ghost" data-mgps-layer="street" style="padding:2px 7px;font-size:11px">Street</button>' +
        '<button type="button" class="v4-btn ghost" data-mgps-layer="satellite" style="padding:2px 7px;font-size:11px">Satellite</button>' +
        '<button type="button" class="v4-btn ghost" data-mgps-layer="hybrid" style="padding:2px 7px;font-size:11px">Hybrid</button>' +
        '<button type="button" class="v4-btn ghost" data-mgps-keys style="padding:2px 7px;font-size:11px;color:#00daff">API Keys</button>' +
        '</div></dd>' +
        '</dl>' +
        '<div class="v4-row" style="margin-top:8px;flex-wrap:wrap;gap:6px">' +
        '<button type="button" class="v4-btn primary" id="v45MGpsGet">Get Current GPS</button>' +
        '<button type="button" class="v4-btn" id="v45MGpsImprove" aria-pressed="false" title="Watch GPS until accuracy reaches ≤50m, timeout (30s), or cancel">Improve Accuracy</button>' +
        '<button type="button" class="v4-btn" id="v45MGpsCenter" disabled>Recenter</button>' +
        '<button type="button" class="v4-btn" id="v45MGpsCopy" disabled>Copy</button>' +
        '<button type="button" class="v4-btn" id="v45MGpsSave" disabled>Save to Case</button>' +
        '<button type="button" class="v4-btn ghost" id="v45MGpsClear">Clear</button>' +
        '</div>' +
        '<div id="v45MGpsLowAcc" class="v45-low-acc-banner" role="alert" hidden></div>' +
        '<div id="v45MGpsHttps" class="v4-note" style="margin-top:6px" hidden></div>' +
        '<div id="v45MGpsDetail" style="margin-top:8px"></div>' +
        '</div>' +
        '</div>' +
        '<div data-mob-pane="shared" hidden>' +
        '<details class="v4-gps" id="v4Gps"><summary>QR code · share or import a snapshot</summary><div id="v4GpsBody"></div></details>' +
        '<p class="v4-lead">Voluntary location shared from another authorized mobile device with explicit consent, expiry, and revocation.</p>' +
        '<div class="v4-card"><b>Authorized Enrolled Devices</b>' +
        '<div class="v4-field" style="margin-top:8px"><label for="v45SDevLabel">Device label</label><input id="v45SDevLabel" placeholder="e.g. Authorized Field Phone" /></div>' +
        '<div class="v4-field"><label for="v45SDevPlat">Platform</label><select id="v45SDevPlat"><option value="android">Android</option><option value="ios">iOS</option><option value="tablet">Tablet</option><option value="other">Other</option></select></div>' +
        '<label class="v4-row" style="font-size:12px;gap:6px;margin:6px 0"><input type="checkbox" id="v45SDevConsent" /> Device owner gave explicit consent</label>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v45SDevAdd">Enroll Device</button><button type="button" class="v4-btn" id="v45SDevRefresh">Refresh</button></div>' +
        '<div id="v45SDevList" style="margin-top:8px"></div></div>' +
        '<div class="v4-card" style="margin-top:10px"><b>Request GPS Location (Consent Link)</b>' +
        '<div id="v45SSharePolicy" class="v4-note" style="margin-top:6px">Checking policy…</div>' +
        '<div class="v4-row" style="margin-top:8px;gap:6px"><input id="v45SShareLabel" placeholder="Session label (e.g. Field Phone)" style="flex:1" /><button type="button" class="v4-btn primary" id="v45SShareCreate">Request GPS Location</button></div>' +
        '<div id="v45SShareList" style="margin-top:8px"></div></div>' +
        '</div>'
      );
    },
    bind: function (root) {
      var loadShared = async function () {
        try {
          var st = await api("/api/map/mobile-geo/status");
          var pol = st.policy || {};
          var sharingEnabled = Boolean(pol.sharing_enabled);
          var sBtn = el(root, "#v45SShareCreate");
          var sInp = el(root, "#v45SShareLabel");
          if (sBtn) { sBtn.disabled = !sharingEnabled; sBtn.title = sharingEnabled ? "Request GPS location with consent link" : "Disabled by administrator policy (LOCATION_SHARING_ENABLED=false)"; }
          if (sInp) sInp.disabled = !sharingEnabled;
          setHtml(root, "#v45SSharePolicy",
            'Sharing: <b>' + (sharingEnabled ? "ENABLED" : "DISABLED") + "</b> · " +
            'Consent required: <b>' + (pol.consent_required ? "YES" : "NO") + "</b> · " +
            'TTL: <b>' + esc(pol.session_ttl_minutes) + " min</b> · Background tracking: <b>OFF</b>" +
            (sharingEnabled ? "" : '<br><span style="color:#f59e0b">Administrator opt-in required: set LOCATION_SHARING_ENABLED=true to create sharing links.</span>')
          );
        } catch (e) {
          var sBtn2 = el(root, "#v45SShareCreate");
          if (sBtn2) { sBtn2.disabled = true; sBtn2.title = "Sharing policy unavailable"; }
          setHtml(root, "#v45SSharePolicy", '<div class="v4-note">Sharing policy unavailable. Session creation disabled until status recovers.</div>');
        }
        try {
          var devs = await api("/api/map/mobile-geo/devices");
          var rows = devs.devices || [];
          setHtml(root, "#v45SDevList", rows.length
            ? rows.map(function (d) {
              return '<div class="v45-device-item"><div><b>' + esc(d.label) + '</b> <span class="v45-fresh-pill ' + esc(d.online_state) + '">' + esc(d.online_state) + '</span><br><span class="v4-note">' + esc(d.platform) + ' · freshness: ' + esc(d.freshness) + '</span></div>' +
                (!d.revoked ? '<button type="button" class="v4-btn ghost" data-s-revoke-dev="' + esc(d.device_id) + '">Revoke</button>' : "") + "</div>";
            }).join("")
            : '<div class="v4-note">No enrolled devices yet.</div>');
          el(root, "#v45SDevList").querySelectorAll("[data-s-revoke-dev]").forEach(function (btn) {
            btn.onclick = async function () {
              try {
                await api("/api/map/mobile-geo/devices/" + encodeURIComponent(btn.dataset.sRevokeDev) + "/revoke", { method: "POST", body: {} });
                NS.toast("Device location permission revoked.");
                loadShared();
              } catch (err) { NS.toast(err.message || "Revoke failed"); }
            };
          });
        } catch (e) { setHtml(root, "#v45SDevList", '<div class="v4-note">Unable to load devices.</div>'); }
        try {
          var ses = await api("/api/map/mobile-geo/sessions");
          var srows = ses.sessions || [];
          setHtml(root, "#v45SShareList", srows.length
            ? srows.map(function (s) {
              var hasLoc = s.last_lat !== null && s.last_lat !== undefined && s.last_lon !== null && s.last_lon !== undefined;
              return '<div class="v45-device-item"><div><b>' + esc(s.label) + '</b> <span class="v45-fresh-pill ' + (hasLoc ? "reported" : s.active ? "" : "revoked") + '">' + (hasLoc ? "shared" : s.active ? "awaiting" : "ended") + '</span><br>' +
                '<span class="v4-note">' + (hasLoc ? (Number(s.last_lat).toFixed(5) + ", " + Number(s.last_lon).toFixed(5) + (s.last_accuracy_m ? " (±" + Math.round(s.last_accuracy_m) + "m)" : "")) : ("Expires " + esc(String(s.expires_at).slice(0, 19).replace("T", " ")))) + '</span></div>' +
                '<div class="v4-row" style="gap:4px">' +
                (hasLoc ? '<button type="button" class="v4-btn primary" data-s-plot-ses="' + esc(s.session_id) + '" style="padding:2px 7px;font-size:11px">Plot</button>' : "") +
                (s.active ? '<button type="button" class="v4-btn ghost" data-s-revoke-ses="' + esc(s.session_id) + '">Revoke</button>' : "") + "</div></div>";
            }).join("")
            : '<div class="v4-note">No active sharing sessions.</div>');
          el(root, "#v45SShareList").querySelectorAll("[data-s-plot-ses]").forEach(function (btn) {
            btn.onclick = function () {
              var match = srows.find(function (x) { return x.session_id === btn.dataset.sPlotSes; });
              if (!match) return;
              var lat = Number(match.last_lat);
              var lon = Number(match.last_lon);
              var acc = match.last_accuracy_m ? Number(match.last_accuracy_m) : null;
              NS.addMarker("unverified", [lat, lon], "Shared Mobile GPS · " + match.label, acc, {
                replace_key: "shared_" + match.session_id,
                source_type: "shared_mobile_gps",
                source_provider: "Consent-based mobile sharing",
                geographic_precision: acc ? "device-reported (±" + Math.round(acc) + " m)" : "device-reported",
                verification_status: "Voluntarily shared (explicit consent)",
                observed_at: match.last_reported_at || new Date().toISOString(),
                inspector_tab: "phone",
                layer_key: "shared",
              });
              if (typeof NS.fitMapToAccuracy === "function") NS.fitMapToAccuracy([lat, lon], acc);
            };
          });
          el(root, "#v45SShareList").querySelectorAll("[data-s-revoke-ses]").forEach(function (btn) {
            btn.onclick = async function () {
              try {
                await api("/api/map/mobile-geo/sessions/" + encodeURIComponent(btn.dataset.sRevokeSes) + "/revoke", { method: "POST", body: {} });
                NS.toast("Sharing session revoked.");
                loadShared();
              } catch (err) { NS.toast(err.message || "Revoke failed"); }
            };
          });
        } catch (e) { /* ignore */ }
      };

      // Sub-tab switcher inside Mobile Number
      if (NS.bindProfiles) NS.bindProfiles(root);
      root.querySelectorAll("[data-mob-sub]").forEach(function (btn) {
        btn.onclick = function () {
          var target = btn.getAttribute("data-mob-sub");
          root.querySelectorAll("[data-mob-sub]").forEach(function (b) {
            var on = b.getAttribute("data-mob-sub") === target;
            b.classList.toggle("is-active", on);
            b.setAttribute("aria-selected", on ? "true" : "false");
          });
          root.querySelectorAll("[data-mob-pane]").forEach(function (pane) {
            pane.hidden = pane.getAttribute("data-mob-pane") !== target;
          });
          if (target !== "shared" && NS.stopMobileGPS) NS.stopMobileGPS();
          if (target !== "gps") stopMWatch();
          if (target === "shared") loadShared();
        };
      });

      root.querySelectorAll("[data-mob-jump]").forEach(function (btn) {
        btn.onclick = function () {
          var target = btn.getAttribute("data-mob-jump");
          var tabBtn = root.querySelector('[data-mob-sub="' + target + '"]');
          if (tabBtn) tabBtn.click();
        };
      });

      // Layer quick switchers inside Mobile GPS
      root.querySelectorAll("[data-mgps-layer]").forEach(function (btn) {
        btn.onclick = function () {
          var lk = btn.getAttribute("data-mgps-layer");
          if (typeof NS.applyLayer === "function") NS.applyLayer(lk);
          var sel = document.getElementById("v4LayerSelect");
          if (sel && sel.querySelector('option[value="' + lk + '"]')) sel.value = lk;
        };
      });

      root.querySelectorAll("[data-mgps-keys]").forEach(function (btn) {
        btn.onclick = function () {
          if (typeof window.navToView === "function") window.navToView("api_keys");
          else if (typeof NS.selectTab === "function") NS.selectTab("more");
        };
      });

      // Mobile GPS controls
      var mCoords = el(root, "#v45MGpsCoords");
      var mAcc = el(root, "#v45MGpsAcc");
      var mPerm = el(root, "#v45MGpsPerm");
      var mDetail = el(root, "#v45MGpsDetail");
      var mLowAcc = el(root, "#v45MGpsLowAcc");
      var mHttps = el(root, "#v45MGpsHttps");
      var mGet = el(root, "#v45MGpsGet");
      var mImprove = el(root, "#v45MGpsImprove");
      var mCenter = el(root, "#v45MGpsCenter");
      var mCopy = el(root, "#v45MGpsCopy");
      var mSave = el(root, "#v45MGpsSave");
      var mClear = el(root, "#v45MGpsClear");
      var lastMGps = null;
      var mWatchId = null;
      var mImproveTimer = null;

      if (mHttps && location.protocol !== "https:" && location.hostname !== "localhost" && location.hostname !== "127.0.0.1") {
        mHttps.hidden = false;
        mHttps.textContent = "HTTPS required on Android/iOS browsers for precise device GPS permissions.";
      }

      var stopMWatch = function (reason) {
        if (NS.geo) NS.geo.stopWatch();
        if (mGet && mGet.disabled) busy(mGet, false);
        if (mImproveTimer !== null) {
          clearTimeout(mImproveTimer);
          mImproveTimer = null;
        }
        if (mWatchId !== null && navigator.geolocation) {
          navigator.geolocation.clearWatch(mWatchId);
          mWatchId = null;
        }
        if (mImprove) {
          mImprove.textContent = "Improve Accuracy";
          mImprove.setAttribute("aria-pressed", "false");
        }
        if (reason) NS.toast(reason);
      };

      NS.stopPhoneWatch = stopMWatch;
      var renderCleanReading = function (clean, recenter, modeLabel) {
        var q = clean.quality || (NS.geo && NS.geo.classifyAccuracy ? NS.geo.classifyAccuracy(clean.accuracy) : { label: "Accuracy unavailable", low: false });
        var isLowAcc = !!q.low;
        lastMGps = clean;
        if (mCoords) mCoords.textContent = clean.latitude.toFixed(6) + ", " + clean.longitude.toFixed(6);
        if (mAcc) mAcc.textContent = clean.accuracy !== null ? "±" + Math.round(clean.accuracy) + " m (" + q.label + ")" : "Accuracy unavailable";
        if (mPerm) mPerm.textContent = isLowAcc ? "Granted (low accuracy estimate)" : "Granted (Browser Device Geolocation)";
        if (mLowAcc) {
          if (isLowAcc) {
            mLowAcc.hidden = false;
            mLowAcc.innerHTML = '<b>LOW ACCURACY — EXACT POSITION UNAVAILABLE</b><br>Measured radius: ±' + Math.round(clean.accuracy) +
              ' m. ' + esc(NS.geo ? NS.geo.platformGuidance() : "Desktop devices may lack GPS hardware.") +
              ' Never substituted with IP geolocation.';
          } else {
            mLowAcc.hidden = true;
            mLowAcc.innerHTML = "";
          }
        }
        if (mCenter) mCenter.disabled = isLowAcc || !clean.accuracy;
        if (mCopy) mCopy.disabled = false;
        if (mSave) mSave.disabled = false;
        if (mDetail) {
          var ageSec = Math.max(0, Math.round((Date.now() - clean.rawTimestamp) / 1000));
          mDetail.innerHTML = kv([
            ["Source", "Browser Device Geolocation"],
            ["Quality", q.label],
            ["Timestamp", clean.timestamp + " (" + ageSec + "s ago)"],
            ["Acquisition", clean.elapsedMs ? (clean.elapsedMs / 1000).toFixed(1) + "s" : "—"],
            ["Altitude", clean.altitude !== null ? Math.round(clean.altitude) + " m" : "Unavailable"],
            ["Altitude acc.", clean.altitudeAccuracy !== null ? "±" + Math.round(clean.altitudeAccuracy) + " m" : "Unavailable"],
            ["Heading", clean.heading !== null ? Math.round(clean.heading) + "°" : "Unavailable"],
            ["Speed", clean.speed !== null ? clean.speed.toFixed(1) + " m/s" : "Unavailable"],
            ["Mode", modeLabel || "One-shot reading"],
          ]);
        }
        NS.clearLocation();
        if (isLowAcc || !clean.accuracy) return;
        NS.addMarker("my_location", [clean.latitude, clean.longitude], "Browser Device Geolocation", clean.accuracy, {
          replace_key: "browser_device_location",
          source_type: "browser_geolocation",
          source_provider: "Browser Device Geolocation",
          geographic_precision: q.label + (clean.accuracy !== null ? " (±" + Math.round(clean.accuracy) + " m)" : ""),
          verification_status: "Device-reported (explicit permission)",
          confidence_description: clean.accuracy !== null ? "Reported uncertainty radius ±" + Math.round(clean.accuracy) + " m" : "Accuracy unavailable",
          observed_at: clean.timestamp,
          inspector_tab: "phone",
          layer_key: "my_location",
          limitations: "Reported by browser geolocation API only — never inferred from a phone number or substituted with IP geolocation.",
        });
        if (recenter && typeof NS.fitMapToAccuracy === "function") {
          NS.fitMapToAccuracy([clean.latitude, clean.longitude], clean.accuracy);
        }
      };

      var showMGpsErr = function (err) {
        var msg = err && err.code === 1 ? "Permission denied." : err && err.code === 2 ? "Position unavailable." : err && err.code === 3 ? "Request timed out (30s)." : (err && err.message) || "GPS failed.";
        if (mPerm) mPerm.textContent = msg;
        if (mDetail) mDetail.innerHTML = '<div class="v4-error">' + esc(msg) + " Device geolocation was NOT replaced with IP geolocation.</div>";
      };

      if (NS.geo && typeof NS.geo.queryPermission === "function") {
        NS.geo.queryPermission().then(function (st) {
          if (mPerm && !lastMGps && st) mPerm.textContent = st === "granted" ? "Granted (click to read)" : st === "denied" ? "Denied" : "Required";
        });
      }

      if (mGet) mGet.onclick = function () {
        if (!NS.geo) { showMGpsErr({ code: 0 }); return; }
        if (mImprove) { mImprove.textContent = "Improve Accuracy"; mImprove.setAttribute("aria-pressed", "false"); }
        if (mClear) mClear.click();
        busy(mGet, true);
        NS.geo.acquireOnce(
          function (clean) { busy(mGet, false); renderCleanReading(clean, true, "One-shot reading"); },
          function (err) { busy(mGet, false); showMGpsErr(err); }
        );
      };
      if (mImprove) mImprove.onclick = function () {
        if (!NS.geo) { showMGpsErr({ code: 0 }); return; }
        if (NS.geo.isWatching()) {
          NS.geo.stopWatch();
          mImprove.textContent = "Improve Accuracy";
          mImprove.setAttribute("aria-pressed", "false");
          NS.toast("Improve Accuracy cancelled.");
          return;
        }
        if (mClear) mClear.click();
        mImprove.textContent = "Cancel Improve (60s)";
        mImprove.setAttribute("aria-pressed", "true");
        NS.geo.improveAccuracy(
          function (best) { renderCleanReading(best, true, "Improving accuracy (stops ≤20 m or 60s)"); },
          function (best, reason) {
            mImprove.textContent = "Improve Accuracy";
            mImprove.setAttribute("aria-pressed", "false");
            if (reason === "target_reached" && best) {
              NS.toast("High accuracy reached (±" + Math.round(best.accuracy) + " m). Watch stopped.");
            } else if (reason === "timeout_60s") {
              NS.toast(best ? "60s limit reached. Keeping best reading (±" + Math.round(best.accuracy) + " m)." : "60s limit reached without a valid reading.");
            }
          },
          function (err) {
            mImprove.textContent = "Improve Accuracy";
            mImprove.setAttribute("aria-pressed", "false");
            showMGpsErr(err);
          }
        );
      };
      document.addEventListener("visibilitychange", function () { if (document.hidden) stopMWatch(); });
      if (mCenter) mCenter.onclick = function () {
        if (lastMGps && typeof NS.fitMapToAccuracy === "function") {
          NS.fitMapToAccuracy([lastMGps.latitude, lastMGps.longitude], lastMGps.accuracy);
        }
      };
      if (mCopy) mCopy.onclick = function () {
        if (!lastMGps) return;
        var text = lastMGps.latitude.toFixed(6) + ", " + lastMGps.longitude.toFixed(6);
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Copied " + text); }, function () { NS.toast(text); });
      };
      if (mSave) mSave.onclick = async function () {
        if (!lastMGps) return;
        busy(mSave, true);
        try {
          await api("/api/map/observations", {
            body: {
              observation_id: "gps_" + Date.now(),
              marker_id: "rk_browser_device_location",
              marker_type: "my_location",
              source_type: "browser_geolocation",
              source_provider: "Device GPS / OS location",
              latitude: lastMGps.latitude,
              longitude: lastMGps.longitude,
              accuracy_meters: lastMGps.accuracy && lastMGps.accuracy > 0 ? lastMGps.accuracy : null,
              geographic_precision: "device-reported GPS",
              verification_status: "device-reported (explicit permission)",
              observed_at: lastMGps.timestamp,
              case_id: S.caseId || "",
              display_label: "Mobile GPS reading",
              limitations: "Actual device-reported coordinates only; never derived from a phone number.",
            },
          });
          NS.toast("Mobile GPS observation saved.");
        } catch (err) { NS.toast(err.message || "Save failed"); } finally { busy(mSave, false); }
      };
      if (mClear) mClear.onclick = function () {
        stopMWatch();
        lastMGps = null;
        if (mCoords) mCoords.textContent = "Awaiting location";
        if (mAcc) mAcc.textContent = "Awaiting measurement";
        if (mPerm) mPerm.textContent = "Required";
        if (mDetail) mDetail.innerHTML = "";
        if (mLowAcc) { mLowAcc.hidden = true; mLowAcc.innerHTML = ""; }
        if (mCenter) mCenter.disabled = true;
        if (mCopy) mCopy.disabled = true;
        if (mSave) mSave.disabled = true;
        NS.clearLocation();
      };

      // Shared GPS controls
      var sAdd = el(root, "#v45SDevAdd");
      if (sAdd) sAdd.onclick = async function () {
        var label = (el(root, "#v45SDevLabel").value || "").trim();
        var plat = el(root, "#v45SDevPlat").value || "unknown";
        var consent = !!el(root, "#v45SDevConsent").checked;
        if (!label) { NS.toast("Enter a device label."); return; }
        try {
          await api("/api/map/mobile-geo/devices", { body: { label: label, platform: plat, consent_granted: consent, case_id: S.caseId || "" } });
          el(root, "#v45SDevLabel").value = "";
          el(root, "#v45SDevConsent").checked = false;
          NS.toast("Authorized device enrolled.");
          loadShared();
        } catch (err) { NS.toast(err.message || "Enroll failed"); }
      };
      var sRef = el(root, "#v45SDevRefresh");
      if (sRef) sRef.onclick = loadShared;
      var sCreate = el(root, "#v45SShareCreate");
      if (sCreate) sCreate.onclick = async function () {
        if (sCreate.disabled) {
          NS.toast("Voluntary location sharing is disabled by administrator policy.");
          return;
        }
        var label = (el(root, "#v45SShareLabel").value || "").trim() || "Voluntary Shared GPS";
        try {
          await api("/api/map/mobile-geo/sessions", { body: { label: label } });
          el(root, "#v45SShareLabel").value = "";
          NS.toast("Expiring sharing session created.");
          loadShared();
        } catch (err) {
          var smsg = String((err && err.message) || "");
          if (smsg.indexOf("SHARING_DISABLED") !== -1 || smsg.indexOf("503") !== -1) {
            NS.toast("Voluntary location sharing is disabled. Administrator must enable LOCATION_SHARING_ENABLED=true.");
          } else {
            NS.toast(smsg || "Unable to create sharing session.");
          }
        }
      };

      var gps = el(root, "#v4Gps");
      var host = el(root, "#v4GpsBody");
      gps.ontoggle = async function () {
        if (!gps.open) {
          if (NS.stopMobileGPS) NS.stopMobileGPS();
          return;
        }
        if (host.dataset.loaded) return;
        host.dataset.loaded = "1";
        host.textContent = "Loading location controls…";
        try {
          var module = await import("./mobile-location.js");
          module.mountGPS(host, NS);
        } catch (error) {
          delete host.dataset.loaded;
          host.textContent = "Location controls unavailable. Close and reopen to retry.";
        }
      };
      var input = el(root, "#v4PhoneNumber");
      var region = el(root, "#v4PhoneRegion");
      var copy = el(root, "#v4PhoneCopy");
      var go = el(root, "#v4PhoneGo");
      var revision = 0;
      function resetResult() {
        revision++;
        if (S.lastResult && S.lastResult.module === "phone") S.lastResult = null;
        setHtml(root, "#v4PhoneOut", "");
        copy.disabled = true;
        if (go.disabled) busy(go, false);
      }
      copy.disabled = true;
      input.oninput = region.onchange = resetResult;
      input.onkeydown = function (event) {
        if (event.key === "Enter" && !event.isComposing) {
          event.preventDefault();
          go.click();
        }
      };
      go.onclick = async function () {
        resetResult();
        var request = revision;
        var number = input.value.trim();
        if (!number) {
          setText(root, "#v4PhoneOut", "Enter a number to check its format.");
          input.focus();
          return;
        }
        busy(go, true);
        try {
          var env = await api("/api/map/phone/validate", { body: { number: number, region: region.value } });
          if (request !== revision) return;
          var d = env.data || {};
          var status = d.valid === true ? "Valid format" : d.valid === false ? "Invalid format" : d.status || "Unknown format";
          var country = [d.country || d.region, d.calling_code].filter(Boolean).join(" · ");
          var zones = Array.isArray(d.zones) ? d.zones.join(", ") : d.zones;
          var info = kv([
            ["Region code", d.region], ["Numbering area", d.area],
            ["Possible length", d.possible === true ? "Yes" : d.possible === false ? "No" : null],
            ["International", d.international], ["National", d.national],
            ["Method", env.confidence_basis], ["Source", env.source],
            ["Metadata version", d.version], ["Checked", env.collected_at_utc || d.checked],
            ["Scope", env.precision], ["Privacy", env.privacy_class]
          ]);
          var warnings = (env.warnings || []).filter(function (w) {
            return w !== "A number cannot establish a person's identity, home or current location.";
          }).map(function (w) { return '<div class="v4-warning">' + esc(w) + '</div>'; }).join("");
          setHtml(root, "#v4PhoneOut",
            '<section class="v4-card v4-phone-summary" aria-label="Number format result">' +
            '<div class="v4-row"><strong>' + esc(d.masked || "Number format") + '</strong>' +
            '<span class="v4-phone-status" data-valid="' + String(d.valid === true) + '">' + esc(status) + '</span><small>Ownership unverified</small></div>' +
            kv([["Country", country || "Unknown"], ["Number type", d.kind || "Unknown"],
                ["Original carrier", d.carrier || "Unavailable"], ["Possible time zones", zones || "Unavailable"]]) +
            (d.carrier ? '<small>Carrier may have changed since the number was issued.</small>' : '') +
            warnings + '<details><summary>Technical details</summary>' + info + '</details></section>');
          remember(env);
          copy.disabled = false;
        } catch (error) {
          if (request === revision) showError(root, "#v4PhoneOut", error);
        } finally {
          if (request === revision) busy(go, false);
        }
      };
      el(root, "#v4PhoneCopy").onclick = function () {
        var env = S.lastResult;
        if (!env || env.module !== "phone") { NS.toast("Analyze a number first"); return; }
        var text = JSON.stringify(env.data || {}, null, 2);
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Masked result copied"); }, function () { NS.toast("Clipboard unavailable"); });
      };
      el(root, "#v4PhoneClear").onclick = function () {
        input.value = "";
        resetResult();
        input.focus();
      };
      api("/api/phone/workspace/regions").then(function (regions) {
        var select = el(root, "#v4PhoneRegion");
        if (!select || !regions) return;
        var names = null;
        try { names = new Intl.DisplayNames(["en"], { type: "region" }); } catch (e) { names = null; }
        var label = function (code) {
          try { return (names && names.of(code)) || code; } catch (e) { return code; }
        };
        select.innerHTML = Object.keys(regions)
          .sort(function (a, b) { return label(a).localeCompare(label(b)); })
          .map(function (code) {
            return '<option value="' + esc(code) + '"' + (code === "IN" ? " selected" : "") + ">" + esc(label(code)) + " (+" + esc(regions[code]) + ")</option>";
          }).join("");
        select.value = "IN";
      }).catch(function () { /* keep the India default */ });
    },
  };

  // -------------------------------------------------------------------------
  // 3. Email
  // -------------------------------------------------------------------------
  PANELS.email = {
    title: "Email",
    footer: "Email addresses are never treated as location evidence. HIBP requires explicit consent & key.",
    render: function () {
      return (
        '<div class="v4-row" style="justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px">' +
        '<h2 style="margin:0">Email Security &amp; Breach Monitor</h2>' +
        '<span id="v45EmailModePill" class="v45-fresh-pill reported">FREE MODE</span>' +
        '</div>' +
        '<p class="v4-lead">Local syntax validation, smart typo suggestions (e.g. gamail.com), HIBP v3 breach checks, header/EML &amp; phishing review, and account protection checklist.</p>' +
        '<div class="v4-field"><label for="v4EmailAddress">Email Address</label><input id="v4EmailAddress" type="email" maxlength="320" autocomplete="off" placeholder="user@example.com" /></div>' +
        '<div id="v45EmailTypoBox" class="v45-low-acc-banner" hidden></div>' +
        '<div class="v4-row" style="flex-wrap:wrap;gap:6px;margin:6px 0">' +
        '<button type="button" class="v4-btn primary" id="v4EmailGo">Analyze Email</button>' +
        '<button type="button" class="v4-btn" id="v45EmailBreachBtn">Check Breaches</button>' +
        '<button type="button" class="v4-btn" id="v45EmailRptBtn" disabled>Export JSON</button>' +
        '<button type="button" class="v4-btn ghost" id="v4EmailClear">Clear</button>' +
        '</div>' +
        '<div class="v4-card" style="margin:6px 0;font-size:11.5px">' +
        '<label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;line-height:1.35"><input type="checkbox" id="v45EmailConsent" style="width:auto;flex:0 0 auto;margin-top:2px" /><span>Consent to send email to Have I Been Pwned (when API key is configured)</span></label>' +
        '<label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;line-height:1.35;margin-top:6px"><input type="checkbox" id="v45EmailOwner" style="width:auto;flex:0 0 auto;margin-top:2px" /><span>I am authorized / own this email address</span></label>' +
        '</div>' +
        '<div id="v4EmailOut" aria-live="polite"></div>' +
        '<div id="v45EmailBreachOut" style="margin-top:8px" aria-live="polite"></div>' +
        '<details class="v4-card" style="margin-top:8px"><summary style="cursor:pointer;font-weight:600">Header &amp; Phishing Awareness Analyzer</summary>' +
        '<textarea id="v45EmailHdrInput" rows="3" placeholder="Paste raw email headers or message text (read-only local check)…" style="width:100%;box-sizing:border-box;margin-top:6px;background:#06112b;color:#f4f8ff;border:1px solid #2a5682;border-radius:6px;padding:6px"></textarea>' +
        '<div class="v4-row" style="margin-top:6px;gap:6px;flex-wrap:wrap">' +
        '<button type="button" class="v4-btn" id="v45EmailHdrBtn">Analyze Headers</button>' +
        '<button type="button" class="v4-btn" id="v45EmailPhishBtn">Check Phishing Signs</button>' +
        '<label class="v4-btn ghost" style="cursor:pointer">Upload .eml<input type="file" id="v45EmailEmlInput" accept=".eml,message/rfc822" hidden /></label>' +
        '</div><div id="v45EmailHdrOut" style="margin-top:6px"></div></details>' +
        '<details class="v4-card" style="margin-top:8px"><summary style="cursor:pointer;font-weight:600">Account Protection Checklist <span id="v45ChkPct" class="v4-note">(0%)</span></summary>' +
        '<div id="v45EmailChecklist" style="margin-top:6px"></div></details>' +
        '<div class="v4-note" style="margin-top:8px">Official breach portal (no email sent in URL): <a href="https://haveibeenpwned.com/" target="_blank" rel="noopener noreferrer" style="color:#00daff">Have I Been Pwned</a> · <button type="button" class="v4-btn ghost" id="v45EmailKeysBtn" style="padding:2px 6px;font-size:11px">Configure API Key</button></div>'
      );
    },
    bind: function (root) {
      var lastReport = null;
      var typoBox = el(root, "#v45EmailTypoBox");
      var addrInput = el(root, "#v4EmailAddress");
      var rptBtn = el(root, "#v45EmailRptBtn");
      var chkBox = el(root, "#v45EmailChecklist");
      var chkPct = el(root, "#v45ChkPct");

      var keysBtn = el(root, "#v45EmailKeysBtn");
      if (keysBtn) keysBtn.onclick = function () {
        if (typeof window.navToView === "function") window.navToView("api_keys");
      };

      var loadEmailMode = async function () {
        var pill = el(root, "#v45EmailModePill");
        if (!pill) return;
        try {
          var st = await api("/api/email-security/status");
          var apiOn = st.hibp_status === "CONFIGURED";
          pill.textContent = apiOn ? "API MODE" : "FREE MODE";
          pill.className = "v45-fresh-pill " + (apiOn ? "reported" : "");
          pill.title = apiOn ? "HIBP API key configured" : "Free local mode active — no API key required";
        } catch (e) { /* keep FREE MODE */ }
      };
      loadEmailMode();

      var emlInput = el(root, "#v45EmailEmlInput");
      if (emlInput) emlInput.onchange = async function () {
        var f = emlInput.files && emlInput.files[0];
        if (!f) return;
        setHtml(root, "#v45EmailHdrOut", '<div class="v4-note">Inspecting .eml locally (read-only)…</div>');
        try {
          var fd = new FormData();
          fd.append("file", f);
          var res = await api("/api/email-security/eml/analyze", { method: "POST", body: fd });
          var h = res.headers || {};
          var att = (res.attachments || []).map(function (a) { return a.filename + " (" + a.size_bytes + " B)"; }).join(", ");
          setHtml(root, "#v45EmailHdrOut", kv([
            ["EML file", res.source_filename],
            ["From", h.from],
            ["Reply-To", h.reply_to],
            ["SPF / DKIM / DMARC", (res.spf || "?") + " / " + (res.dkim || "?") + " / " + (res.dmarc || "?")],
            ["Attachments", att || "None"],
          ]) + ((res.warnings || []).length ? '<div class="v4-warning" style="margin-top:4px">' + esc(res.warnings.join(" · ")) + "</div>" : "") +
            '<div class="v4-note" style="margin-top:4px">' + esc(res.note || "") + "</div>");
        } catch (err) {
          showError(root, "#v45EmailHdrOut", err);
        } finally {
          emlInput.value = "";
        }
      };

      var loadChecklist = async function () {
        if (!chkBox) return;
        try {
          var data = await api("/api/email-security/checklist");
          var items = data.items || [];
          var renderPct = function () {
            var checked = chkBox.querySelectorAll("input:checked").length;
            if (chkPct) chkPct.textContent = "(" + (items.length ? Math.round((checked / items.length) * 100) : 0) + "% · " + checked + "/" + items.length + ")";
          };
          chkBox.innerHTML = items.map(function (it) {
            return '<label style="display:flex;align-items:flex-start;gap:8px;font-size:11.5px;margin:4px 0;cursor:pointer;line-height:1.35"><input type="checkbox" data-chk-id="' + esc(it.id) + '" style="width:auto;flex:0 0 auto;margin-top:2px" /><span>' + esc(it.label) + "</span></label>";
          }).join("");
          chkBox.addEventListener("change", renderPct);
          renderPct();
        } catch (e) { chkBox.textContent = "Checklist unavailable."; }
      };
      loadChecklist();

      el(root, "#v4EmailGo").onclick = async function () {
        var address = addrInput.value.trim();
        if (!address) return;
        busy(el(root, "#v4EmailGo"), true);
        if (typoBox) { typoBox.hidden = true; typoBox.innerHTML = ""; }
        try {
          var v = await api("/api/email-security/validate", { body: { email: address } });
          lastReport = { email: address, status: v.status, breaches: [], recommendations: [] };
          if (rptBtn) rptBtn.disabled = false;
          if (v.typo_suggestion && typoBox) {
            var sugg = v.typo_suggestion.suggested_domain;
            var localPart = address.split("@")[0] || "";
            typoBox.hidden = false;
            typoBox.innerHTML = '<b>' + esc(v.typo_suggestion.message) + '</b><br>' +
              '<span style="font-size:11px">' + esc(v.typo_suggestion.note) + '</span>' +
              '<div class="v4-row" style="margin-top:6px;gap:6px">' +
              '<button type="button" class="v4-btn primary" id="v45TypoUse" style="padding:2px 8px;font-size:11px">Use ' + esc(sugg) + '</button>' +
              '<button type="button" class="v4-btn ghost" id="v45TypoKeep" style="padding:2px 8px;font-size:11px">Keep original</button></div>';
            var useBtn = el(typoBox, "#v45TypoUse");
            if (useBtn) useBtn.onclick = function () { addrInput.value = localPart + "@" + sugg; typoBox.hidden = true; el(root, "#v4EmailGo").click(); };
            var keepBtn = el(typoBox, "#v45TypoKeep");
            if (keepBtn) keepBtn.onclick = function () { typoBox.hidden = true; };
          }
          var html = '<div class="v4-card"><b>Validation Overview</b>' + kv([
            ["Status", v.status],
            ["Masked email", v.masked_email || "—"],
            ["Domain", v.domain || "—"],
            ["ASCII domain", v.normalized_domain || "—"],
            ["Provider", v.recognized_provider || "Unknown"],
            ["Domain security", v.domain_status || "DOMAIN_NOT_CHECKED"],
            ["Ownership", v.ownership_status || "OWNERSHIP_UNVERIFIED"],
            ["Breach lookup", v.breach_status || "NOT_CHECKED"],
            ["Source", v.source || "local"],
          ]) + (v.reason ? '<div class="v4-error" style="margin-top:6px">' + esc(v.reason) + "</div>" : "") +
            '<div class="v4-note" style="margin-top:6px">' + esc(v.limitations || "") + "</div></div>";
          setHtml(root, "#v4EmailOut", html);
        } catch (err) {
          showError(root, "#v4EmailOut", err);
        } finally {
          busy(el(root, "#v4EmailGo"), false);
        }
      };

      el(root, "#v45EmailBreachBtn").onclick = async function () {
        var address = addrInput.value.trim();
        if (!address) { NS.toast("Enter an email address first."); return; }
        var consent = !!el(root, "#v45EmailConsent").checked;
        var owner = !!el(root, "#v45EmailOwner").checked;
        busy(el(root, "#v45EmailBreachBtn"), true);
        try {
          var res = await api("/api/email-security/check-breaches", {
            body: { email: address, consent: consent, ownership_verified: owner },
          });
          lastReport = Object.assign({ email: address }, res);
          if (rptBtn) rptBtn.disabled = false;
          if (res.status === "NOT_CONFIGURED") {
            setHtml(root, "#v45EmailBreachOut", '<div class="v4-card"><b>Have I Been Pwned</b> ' + badge("unavailable") +
              '<p class="v4-note" style="margin:6px 0">' + esc(res.message) + '</p>' +
              '<div class="v4-row" style="gap:6px;flex-wrap:wrap">' +
              '<a class="v4-btn primary" href="https://haveibeenpwned.com/" target="_blank" rel="noopener noreferrer">Check on Have I Been Pwned</a>' +
              '<button type="button" class="v4-btn" data-open-keys>Configure API Key</button></div></div>');
            var okBtn = el(root, "[data-open-keys]");
            if (okBtn) okBtn.onclick = function () { if (typeof window.navToView === "function") window.navToView("api_keys"); };
            return;
          }
          var bList = res.breaches || [];
          var pr = res.priority || {};
          var html = '<div class="v4-card"><b>Breach Check: ' + esc(res.status) + '</b>' +
            (res.masked_email ? '<div class="v4-note" style="margin-top:4px">Email: ' + esc(res.masked_email) + "</div>" : "") +
            (res.message ? '<div class="v4-note" style="margin-top:4px">' + esc(res.message) + "</div>" : "") +
            (pr.priority ? '<div style="margin-top:6px">Priority: <span class="v45-fresh-pill ' + (pr.priority === "URGENT" || pr.priority === "HIGH" ? "revoked" : "") + '">' + esc(pr.priority) + "</span></div>" : "") +
            (bList.length ? bList.map(function (b) {
              return '<div class="v45-device-item" style="display:block;margin-top:6px"><b>' + esc(b.name || b.title || "Unknown breach") + '</b><br>' +
                '<span class="v4-note">Breach date: ' + esc(b.breach_date || "unknown") + ' · Added: ' + esc(b.added_date || "unknown") + ' · Modified: ' + esc(b.modified_date || "unknown") + '</span><br>' +
                '<span class="v4-note">Exposed data: ' + esc((b.data_classes || []).join(", ") || "not reported") + '</span></div>';
            }).join("") : "") + "</div>";
          setHtml(root, "#v45EmailBreachOut", html);
        } catch (err) {
          showError(root, "#v45EmailBreachOut", err);
        } finally {
          busy(el(root, "#v45EmailBreachBtn"), false);
        }
      };

      el(root, "#v45EmailHdrBtn").onclick = async function () {
        var text = (el(root, "#v45EmailHdrInput").value || "").trim();
        if (!text) return;
        try {
          var res = await api("/api/email-security/analyze-headers", { body: { headers: text } });
          var h = res.headers || {};
          setHtml(root, "#v45EmailHdrOut", kv([
            ["From", h.from], ["Reply-To", h.reply_to], ["SPF", res.spf], ["DKIM", res.dkim], ["DMARC", res.dmarc],
          ]) + ((res.warnings || []).length ? '<div class="v4-warning" style="margin-top:4px">' + esc(res.warnings.join(" · ")) + "</div>" : ""));
        } catch (err) { showError(root, "#v45EmailHdrOut", err); }
      };

      el(root, "#v45EmailPhishBtn").onclick = async function () {
        var text = (el(root, "#v45EmailHdrInput").value || "").trim();
        if (!text) return;
        try {
          var res = await api("/api/email-security/phishing-check", { body: { message: text } });
          var inds = res.indicators || [];
          setHtml(root, "#v45EmailHdrOut", inds.length
            ? inds.map(function (i) { return '<div class="v4-warning" style="margin-top:4px"><b>' + esc(i.code) + ":</b> " + esc(i.description) + "</div>"; }).join("")
            : '<div class="v4-note">No common phishing cues detected (not a guarantee of safety).</div>');
        } catch (err) { showError(root, "#v45EmailHdrOut", err); }
      };

      if (rptBtn) rptBtn.onclick = async function () {
        if (!lastReport) return;
        try {
          var r = await api("/api/email-security/report", { body: { format: "json", payload: lastReport } });
          var blob = new Blob([JSON.stringify(r.content, null, 2)], { type: "application/json" });
          var url = URL.createObjectURL(blob);
          var a = document.createElement("a");
          a.href = url;
          a.download = (r.report_id || "snmk-email-report") + ".json";
          a.click();
          URL.revokeObjectURL(url);
          NS.toast("Privacy-safe report exported.");
        } catch (err) { NS.toast(err.message || "Export failed"); }
      };

      el(root, "#v4EmailClear").onclick = function () {
        addrInput.value = "";
        lastReport = null;
        if (rptBtn) rptBtn.disabled = true;
        if (typoBox) { typoBox.hidden = true; typoBox.innerHTML = ""; }
        setHtml(root, "#v4EmailOut", "");
        setHtml(root, "#v45EmailBreachOut", "");
        setHtml(root, "#v45EmailHdrOut", "");
      };
    },
  };

  // -------------------------------------------------------------------------
  // 4. Website
  // -------------------------------------------------------------------------
  PANELS.website = {
    title: "Website",
    footer: "Authorized inventory only. No arbitrary URL is fetched.",
    render: function () {
      return (
        '<h2>Website</h2><p class="v4-lead">Read an authorized asset record. No URL is fetched from this panel.</p>' +
        '<div class="v4-field"><label for="v4AssetId">Authorized asset id or hostname</label><input id="v4AssetId" maxlength="120" placeholder="asset id or subdomain from inventory" /></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4WebsiteGo">Load asset summary</button><button type="button" class="v4-btn" id="v4WebsiteClear">Clear</button></div>' +
        '<div id="v4WebsiteOut" aria-live="polite"></div>' +
        '<div class="v4-note">Certificate, CDN edge and origin details appear only when supplied records exist.</div>'
      );
    },
    bind: function (root) {
      el(root, "#v4WebsiteGo").onclick = async function () {
        var id = el(root, "#v4AssetId").value.trim();
        if (!id) return;
        busy(el(root, "#v4WebsiteGo"), true);
        try {
          var env = await api("/api/map/assets/summary", { body: { asset_id: id, kind: "website" } });
          remember(env);
          var d = env.data || {};
          var asset = d.asset || {};
          var https = d.https || {};
          var cert = d.certificate || {};
          var html =
            '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>Domain summary</b>' + badge(d.state) + "</div>" +
            kv([["Hostname", asset.subdomain], ["Parent domain", asset.parent_domain], ["IP addresses", asset.ip_addresses], ["AAAA", asset.aaaa_records], ["CNAME", asset.cname], ["Observed HTTP", https.observed_status], ["HTTPS", https.state]]) +
            "</div>" +
            '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>Certificate</b>' + badge(cert.state) + "</div>" +
            (cert.state === "UNAVAILABLE" ? '<div class="v4-note">' + esc(cert.reason) + "</div>" : kv([["Subject", cert.subject], ["Issuer", cert.issuer], ["Valid from", cert.not_before], ["Valid to", cert.not_after]])) +
            "</div>" +
            '<div class="v4-card"><b>Hosting</b><div class="v4-note">CDN edge versus origin: ' + esc(d.origin_vs_edge) + ". No active resolution was performed.</div></div>";
          setHtml(root, "#v4WebsiteOut", resultCard(env, html));
        } catch (error) {
          showError(root, "#v4WebsiteOut", error);
        } finally {
          busy(el(root, "#v4WebsiteGo"), false);
        }
      };
      el(root, "#v4WebsiteClear").onclick = function () {
        el(root, "#v4AssetId").value = "";
        setHtml(root, "#v4WebsiteOut", "");
      };
    },
  };

  // -------------------------------------------------------------------------
  // 5. IP Address
  // -------------------------------------------------------------------------
  PANELS.ip = {
    title: "IP Address",
    footer: "Special-use addresses are never pinned to a place.",
    render: function () {
      return (
        '<h2>IP Address</h2><p class="v4-lead">Local IPv4 and IPv6 classification.</p>' +
        '<div class="v4-field"><label for="v4IpAddress">Address</label><input id="v4IpAddress" maxlength="64" placeholder="192.168.1.10, 8.8.8.8 or 2001:db8::1" /></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4IpGo">Inspect address</button><button type="button" class="v4-btn" id="v4IpCopy">Copy</button><button type="button" class="v4-btn" id="v4IpCompare">Compare</button></div>' +
        '<div id="v4IpOut" aria-live="polite"></div>'
      );
    },
    bind: function (root) {
      el(root, "#v4IpGo").onclick = async function () {
        var address = el(root, "#v4IpAddress").value.trim();
        if (!address) return;
        busy(el(root, "#v4IpGo"), true);
        try {
          var env = await api("/api/map/ip/inspect", { body: { address: address } });
          remember(env);
          var d = env.data || {};
          var geo = d.geo || {};
          var html =
            '<div class="v4-card"><b>Address range</b>' +
            '<div class="v4-mono" style="margin:6px 0">' + esc(d.range_start) + " → " + esc(d.range_end) + "</div>" +
            '<div style="height:8px;border-radius:99px;border:1px solid var(--v4-border);background:linear-gradient(90deg,var(--v4-cobalt),var(--v4-cyan));opacity:.8"></div>' +
            '<div class="v4-mono" style="margin-top:5px">IPv' + esc(d.version) + " · " + esc(d.network) + "</div></div>" +
            '<div class="v4-card"><b>Classification</b>' + kv([["Address", d.address], ["Type", d.classification], ["Global", d.is_global ? "yes" : "no"], ["Geolocatable", d.geolocatable ? "yes" : "no"]]) + "</div>" +
            '<div class="v4-card"><b>Geographic information</b>' + badge(geo.state) +
            (geo.state === "AVAILABLE"
              ? kv([["Country", geo.country], ["Region", geo.region], ["City", geo.city], ["Timezone", geo.timezone], ["Accuracy radius", geo.accuracy_radius_km ? "± " + geo.accuracy_radius_km + " km" : ""], ["Precision", geo.precision], ["Source", geo.source]])
              : '<div class="v4-note">' + esc(geo.reason || "") + "</div>") +
            "</div>";
          setHtml(root, "#v4IpOut", resultCard(env, html));
          var geoLat = geo.latitude !== undefined ? geo.latitude : geo.approx_latitude;
          var geoLon = geo.longitude !== undefined ? geo.longitude : geo.approx_longitude;
          if (d.geolocatable && geoLat !== undefined && geoLon !== undefined) {
            var ipRadiusM = geo.accuracy_radius_km ? Number(geo.accuracy_radius_km) * 1000 : null;
            NS.addMarker("approximate", [geoLat, geoLon], "IP region · " + (d.address || "network"), ipRadiusM, {
              replace_key: "ip_" + String(d.address || "lookup"),
              source_type: "ip_geolocation",
              source_provider: geo.source || "IP Geolocation dataset",
              geographic_precision: geo.precision || "city / region (approximate)",
              verification_status: "Approximate network metadata",
              confidence_description: geo.accuracy_radius_km ? "Provider-supplied radius ±" + geo.accuracy_radius_km + " km" : "No accuracy radius supplied",
              inspector_tab: "network",
              layer_key: "network",
              limitations: "Network infrastructure region only — never a building or person location.",
            });
          }
        } catch (error) {
          showError(root, "#v4IpOut", error);
        } finally {
          busy(el(root, "#v4IpGo"), false);
        }
      };
      el(root, "#v4IpCopy").onclick = function () {
        var text = el(root, "#v4IpAddress").value.trim();
        if (!text) return;
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Copied"); }, function () { NS.toast(text); });
      };
      el(root, "#v4IpCompare").onclick = function () { document.getElementById("v4Compare").click(); };
    },
  };

  // -------------------------------------------------------------------------
  // 6. File Forensics
  // -------------------------------------------------------------------------
  PANELS.file = {
    title: "File Forensics",
    footer: "Originals preserved. Parsers never execute the file.",
    render: function () {
      return (
        '<h2>File Forensics</h2><p class="v4-lead">One intake for images, media, documents, archives, email, logs, APK, executables and other files.</p>' +
        '<div class="v4-row" style="flex-wrap:wrap;gap:6px;margin-bottom:8px">' +
        '<button type="button" class="v4-btn" id="v45ForenPluginsBtn">Plugins Status</button>' +
        '<button type="button" class="v4-btn ghost" id="v45ForenJimplBtn" title="Open Jimpl manually; SNMK never uploads evidence automatically">Open in Jimpl (manual)</button>' +
        '<button type="button" class="v4-btn" id="v45ForenDeepBtn" disabled title="Runs read-only hashes, signature, entropy, damaged check, secret-masked strings, archive/doc checks, and ExifTool">Deep Scan (V4.5)</button>' +
        '<button type="button" class="v4-btn ghost" id="v45ForenFullBtn">Open Full Workspace</button>' +
        '</div>' +
        '<div id="v45ForenPluginsOut" hidden></div>' +
        '<div id="v45ForenDeepOut"></div>' +
        '<div class="v4-field v4-case-field"><label for="v4FileCase">Case (shared context)</label><select id="v4FileCase" class="v4-case-select"><option value="">No case selected</option></select></div>' +
        '<div class="v4-drop" id="v4Drop" role="button" tabindex="0" aria-label="Choose or drop a file"><b>Drop a file here</b><br>or click to browse · max <span id="v4MaxMb">25</span> MB</div>' +
        '<input type="file" id="v4FileInput" class="v4-sr-only" />' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4FileGo" disabled>Analyze file</button><button type="button" class="v4-btn danger" id="v4FileCancel" disabled>Cancel</button><span class="v4-mono" id="v4FilePick"></span></div>' +
        '<div class="v4-progress" aria-hidden="true"><i id="v4FileBar"></i></div>' +
        '<div id="v4FileStatus" role="status" aria-live="polite"></div>' +
        '<div id="v4FileOut"></div>' +
        '<h3>History in this session</h3><ul class="v4-list" id="v4FileHistory"><li>No analyzed files yet.</li></ul>'
      );
    },
    bind: function (root) {
      var picked = null;
      var objectUrl = null;
      var controller = null;
      var pollTimer = null;
      var currentJob = null;
      var results = {};
      var deepBtn = el(root, "#v45ForenDeepBtn");
      var jimplBtn = el(root, "#v45ForenJimplBtn");

      if (jimplBtn) jimplBtn.onclick = function () {
        var message = "Jimpl is an external/manual EXIF viewer. SNMK will not upload the selected evidence automatically. Continue to Jimpl?";
        if (!window.confirm(message)) return;
        window.open("https://jimpl.com/", "_blank", "noopener,noreferrer");
      };

      if (deepBtn) deepBtn.onclick = async function () {
        if (!picked) return;
        busy(deepBtn, true);
        setHtml(root, "#v45ForenDeepOut", '<div class="v4-note">Running read-only V4.5 deep forensic analysis…</div>');
        try {
          var fd = new FormData();
          fd.append("file", picked);
          var resp = await api("/api/forensics/analyze/upload", { method: "POST", body: fd });
          var a = resp.analysis || {};
          var h = a.hashes || {};
          var dmg = a.damaged_analysis || {};
          var rows = [
            ["File", a.original_filename],
            ["Size", (a.size_bytes || 0) + " bytes"],
            ["Detected type", (a.signature && a.signature.description) || "unknown"],
            ["MIME", (a.signature && a.signature.detected_mime) || "unknown"],
            ["Extension mismatch", a.signature && a.signature.extension_mismatch ? "YES (suspect)" : "No"],
            ["Entropy (head)", a.entropy_sample],
            ["Integrity", dmg.status || "OK"],
            ["SHA-256", h.sha256],
            ["SHA-512", h.sha512 ? h.sha512.slice(0, 32) + "…" : ""],
            ["SHA-3-256", h.sha3_256 ? h.sha3_256.slice(0, 32) + "…" : ""],
            ["Strings (masked)", a.strings_summary ? a.strings_summary.count + " extracted" : "0"],
            ["Duration", (a.duration_ms || 0) + " ms"],
          ];
          var extra = "";
          if (dmg.issues && dmg.issues.length) extra += '<div class="v4-warning" style="margin-top:6px">' + esc(dmg.issues.join(" · ")) + "</div>";
          if (a.archive) extra += '<div class="v4-note" style="margin-top:6px">Archive: ' + esc(a.archive.format) + ' · ' + esc(a.archive.member_count) + ' member(s) · traversal: ' + esc((a.archive.path_traversal_entries || []).length) + (a.archive.bomb_warning ? " · BOMB WARNING" : "") + "</div>";
          if (a.document && a.document.active_content_detected) extra += '<div class="v4-warning" style="margin-top:6px">Active document markers detected (not executed): ' + esc((a.document.active_content_markers || []).join(", ")) + "</div>";
          if (a.embedded_gps && a.embedded_gps.latitude !== undefined) {
            extra += '<div class="v4-note" style="margin-top:6px">Embedded EXIF GPS: ' + esc(a.embedded_gps.latitude) + ", " + esc(a.embedded_gps.longitude) + "</div>";
            NS.addMarker("evidence", [Number(a.embedded_gps.latitude), Number(a.embedded_gps.longitude)], "Embedded EXIF GPS · " + a.original_filename, null, {
              replace_key: "ev_" + (h.sha256 || a.original_filename),
              source_type: "file_embedded_gps",
              source_provider: "ExifTool",
              geographic_precision: "embedded EXIF metadata",
              verification_status: "Embedded metadata (not current person location)",
              inspector_tab: "file",
              layer_key: "evidence",
            });
          }
          setHtml(root, "#v45ForenDeepOut", '<div class="v4-card" style="margin-bottom:8px"><b>V4.5 Deep Analysis</b>' + kv(rows) + extra + '<div class="v4-note" style="margin-top:6px">' + esc(a.safety_note || "") + "</div></div>");
        } catch (err) {
          showError(root, "#v45ForenDeepOut", err);
        } finally {
          busy(deepBtn, false);
        }
      };

      function maxBytes() {
        var mb = (S.capabilities && S.capabilities.max_upload_mb) || 25;
        setText(root, "#v4MaxMb", mb);
        return mb * 1024 * 1024;
      }
      maxBytes();

      var pluginsBtn = el(root, "#v45ForenPluginsBtn");
      var pluginsOut = el(root, "#v45ForenPluginsOut");
      var fullBtn = el(root, "#v45ForenFullBtn");

      if (fullBtn) fullBtn.onclick = function () {
        if (typeof window.navToView === "function") window.navToView("digital_forensics");
        else NS.toast("Open Digital Forensics from the left sidebar.");
      };
      if (pluginsBtn && pluginsOut) pluginsBtn.onclick = async function () {
        if (!pluginsOut.hidden) { pluginsOut.hidden = true; return; }
        pluginsOut.hidden = false;
        pluginsOut.innerHTML = '<div class="v4-note">Checking installed forensic plugins…</div>';
        try {
          var pd = await api("/api/forensics/plugins");
          var items = pd.plugins || [];
          pluginsOut.innerHTML = '<div class="v4-card" style="margin-bottom:8px"><b>Forensic Plugins (' + items.filter(function (i) { return i.status === "READY"; }).length + '/' + items.length + ' ready)</b>' +
            items.map(function (p) {
              var cls = p.status === "READY" ? "reported" : p.status === "NOT_INSTALLED" ? "revoked" : "";
              return '<div class="v45-device-item"><div><b>' + esc(p.display_name) + '</b> <span class="v45-fresh-pill ' + cls + '">' + esc(p.status) + '</span>' +
                '<br><span class="v4-note">' + esc(p.category) + (p.install_hint ? " · " + esc(p.install_hint) : "") + '</span></div></div>';
            }).join("") + '</div>';
        } catch (err) {
          pluginsOut.innerHTML = '<div class="v4-error">Unable to load forensic plugins.</div>';
        }
      };

      function pick(file) {
        if (!file) return;
        if (file.size > maxBytes()) {
          setHtml(root, "#v4FileStatus", '<div class="v4-error">That file is larger than the configured limit.</div>');
          return;
        }
        if (deepBtn) deepBtn.disabled = false;
        picked = file;
        setText(root, "#v4FilePick", file.name + " · " + file.size + " bytes");
        el(root, "#v4FileGo").disabled = false;
        if (objectUrl) URL.revokeObjectURL(objectUrl);
        objectUrl = null;
        if (file.type && file.type.indexOf("image/") === 0) {
          objectUrl = URL.createObjectURL(file);
          setHtml(root, "#v4FileStatus", '<img class="v4-preview" alt="Local preview of the selected image" src="' + objectUrl + '" /><div class="v4-note">Preview is rendered locally from your file. Nothing was uploaded yet.</div>');
        } else {
          setHtml(root, "#v4FileStatus", '<div class="v4-note">No safe inline preview for this type.</div>');
        }
      }

      var drop = el(root, "#v4Drop");
      var input = el(root, "#v4FileInput");
      drop.onclick = function () { input.click(); };
      drop.onkeydown = function (event) { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); input.click(); } };
      drop.ondragover = function (event) { event.preventDefault(); drop.classList.add("dragover"); };
      drop.ondragleave = function () { drop.classList.remove("dragover"); };
      drop.ondrop = function (event) {
        event.preventDefault();
        drop.classList.remove("dragover");
        pick(event.dataTransfer.files[0]);
      };
      input.onchange = function () { pick(input.files[0]); };

      function setProgress(value) {
        var bar = el(root, "#v4FileBar");
        if (bar) bar.style.width = Math.max(0, Math.min(100, value)) + "%";
      }

      async function poll(jobId) {
        if (!jobId || jobId !== currentJob) return;
        try {
          var job = await api("/api/map/jobs/" + encodeURIComponent(jobId), { signal: controller ? controller.signal : undefined });
          if (jobId !== currentJob) return;
          setProgress(job.progress || 0);
          setHtml(root, "#v4FileStatus", '<div class="v4-note">Job ' + esc(jobId) + " · " + esc(job.status) + " · " + (job.progress || 0) + "%</div>");
          if (job.status === "completed") {
            renderResult(job.result);
            el(root, "#v4FileCancel").disabled = true;
            return;
          }
          if (job.status === "failed" || job.status === "cancelled") {
            setHtml(root, "#v4FileStatus", '<div class="v4-error">' + esc(job.error ? job.error.code + ": " + job.error.message : job.status) + "</div>");
            el(root, "#v4FileCancel").disabled = true;
            return;
          }
          pollTimer = setTimeout(function () { poll(jobId); }, 700);
        } catch (error) {
          if (error && error.name === "AbortError") return;
          setHtml(root, "#v4FileStatus", '<div class="v4-error">' + esc(error.message || "Polling failed") + "</div>");
        }
      }

      function renderResult(env) {
        if (!env) return;
        remember(env);
        var d = env.data || {};
        results[d.job_id] = env;
        var meta = d.metadata || {};
        var sections = {
          overview:
            '<div class="v4-card">' + kv([["Filename", d.filename], ["Detected type", d.detected_type], ["MIME", d.mime], ["Size", d.size], ["SHA-256", d.sha256], ["State", d.state], ["Ingested", d.ingested_at_utc]]) + "</div>",
          metadata: metaTable(meta),
          integrity:
            '<div class="v4-card">' + badge(env.verification) + kv([["SHA-256", d.sha256], ["Original preserved", d.preserved_original ? "yes" : "no"], ["Verification", env.verification], ["Basis", env.confidence_basis]]) + '<div class="v4-note">The hash was recomputed from the preserved copy and compared with the intake hash.</div></div>',
          threat:
            '<p>Reputation is looked up by the exact SHA-256. Nothing is uploaded.</p><div class="v4-mono">' + esc(d.sha256) + '</div><button type="button" class="v4-btn primary" data-threat-hash="' + esc(d.sha256) + '">Open in Threat Intel</button>',
          location: d.gps
            ? '<div class="v4-card">' + badge("evidence") + kv([["Latitude", d.gps.latitude], ["Longitude", d.gps.longitude], ["Source", d.gps.source], ["Precision", d.gps.precision]]) + '<button type="button" class="v4-btn" data-plot-gps="' + esc(d.gps.latitude) + "," + esc(d.gps.longitude) + '">Preview on map</button><div class="v4-note">Embedded coordinates are evidence metadata, not a person\'s live location.</div></div>'
            : '<div class="v4-empty">No embedded GPS metadata was found. This does not prove there is none.</div>',
          timeline:
            '<ul class="v4-timeline">' +
            '<li><b>Embedded time</b>' + esc(meta.datetime || meta["exif.0x9003"] || meta["exif.0x0132"] || "Unavailable") + "</li>" +
            "<li><b>Filesystem modified</b>" + (picked ? esc(new Date(picked.lastModified).toISOString()) : "Unavailable") + "</li>" +
            "<li><b>Ingested (UTC)</b>" + esc(d.ingested_at_utc) + "</li>" +
            "</ul><div class=\"v4-note\">Embedded, filesystem and ingestion times are different clocks and may disagree; metadata can be edited.</div>",
          privacy: privacyFindings(meta, d.gps),
          compare:
            '<div class="v4-field"><label for="v4CompareJob">Compare with another analyzed file</label><select id="v4CompareJob"><option value="">Select…</option>' +
            Object.keys(results).filter(function (id) { return id !== d.job_id; }).map(function (id) { return '<option value="' + esc(id) + '">' + esc(results[id].data.filename + " · " + id.slice(0, 12)) + "</option>"; }).join("") +
            '</select></div><button type="button" class="v4-btn" id="v4CompareGo">Compare metadata</button><div id="v4CompareOut"></div>',
          preservation:
            '<div class="v4-card">' + kv([["Original stored", d.preserved_original ? "isolated evidence root" : "no"], ["Evidence link", d.job_id], ["Case", S.caseId || "none selected"], ["Hash verified", env.verification]]) + "</div>" +
            '<button type="button" class="v4-btn primary" id="v4SaveEvidence"' + (S.caseId ? "" : " disabled") + ">Save to evidence</button>" +
            '<div class="v4-note">' + (S.caseId ? "A custody event records the save." : "Select a case first; evidence is never saved twice.") + "</div>" +
            '<div id="v4SaveOut"></div>',
          report:
            '<div class="v4-card"><b>Draft analyst summary</b><p style="margin-top:6px">File ' + esc(d.filename) + " was identified as " + esc(d.detected_type) + " (" + esc(d.mime) + "), " + esc(d.size) + " bytes. SHA-256 <span class=\"v4-hash\">" + esc(d.sha256) + "</span>. Integrity: " + esc(env.verification) + ". Embedded location: " + (d.gps ? "present, analyst preview required" : "not found") + ". Reputation: not implied.</p></div>" +
            '<button type="button" class="v4-btn" id="v4CopyReport">Copy draft</button>',
        };
        var nav = ['overview', 'metadata', 'integrity', 'threat', 'location', 'timeline', 'privacy', 'compare', 'preservation', 'report'];
        var html =
          '<div class="v4-card" style="margin-top:10px"><div class="v4-row" style="justify-content:space-between"><b>' + esc(d.filename) + "</b>" + badge(d.state || "available") + "</div>" +
          '<div class="v4-mono" style="margin-top:4px">' + esc(d.sha256) + "</div></div>" +
          '<div class="v4-seg" role="tablist" aria-label="File result sections">' + nav.map(function (key, index) {
            return '<button type="button" role="tab" aria-selected="' + (index === 0 ? "true" : "false") + '" data-fsection="' + key + '">' + key + "</button>";
          }).join("") + "</div>" +
          nav.map(function (key) {
            return '<section data-fpanel="' + key + '"' + (key === "overview" ? "" : " hidden") + ">" + sections[key] + "</section>";
          }).join("");
        setHtml(root, "#v4FileOut", html);
        el(root, "#v4FileOut").querySelectorAll("[data-fsection]").forEach(function (button) {
          button.onclick = function () {
            el(root, "#v4FileOut").querySelectorAll("[data-fsection]").forEach(function (b) { b.setAttribute("aria-selected", b === button ? "true" : "false"); });
            el(root, "#v4FileOut").querySelectorAll("[data-fpanel]").forEach(function (panel) { panel.hidden = panel.dataset.fpanel !== button.dataset.fsection; });
          };
        });
        el(root, "#v4FileOut").querySelectorAll("[data-threat-hash]").forEach(function (button) {
          button.onclick = function () {
            if (typeof NS.openMoreTool === "function") NS.openMoreTool("threat_intel");
            else NS.selectTab("more");
            var input = document.getElementById("v4ThreatHash");
            if (input) input.value = button.dataset.threatHash;
          };
        });
        el(root, "#v4FileOut").querySelectorAll("[data-plot-gps]").forEach(function (button) {
          button.onclick = function () {
            var parts = button.dataset.plotGps.split(",").map(Number);
            NS.addMarker("evidence", [parts[0], parts[1]], "Embedded evidence GPS" + (d.filename ? " · " + d.filename : ""), null, {
              replace_key: "evidence_" + String(d.sha256 || d.job_id || parts.join("_")),
              source_type: "file_embedded_gps",
              source_provider: "Local file metadata parser",
              geographic_precision: "embedded EXIF/metadata coordinates",
              verification_status: "Embedded metadata (not verified current location)",
              evidence_id: d.job_id || "",
              inspector_tab: "file",
              layer_key: "evidence",
              limitations: "Coordinates were extracted from file metadata. They do not establish a person's current location.",
            });
            S.map.setView([parts[0], parts[1]], 13);
          };
        });
        var save = el(root, "#v4SaveEvidence");
        if (save) save.onclick = async function () {
          if (!S.caseId) return;
          busy(save, true);
          try {
            var saved = await api("/api/cases/" + encodeURIComponent(S.caseId) + "/evidence", { body: { job_id: d.job_id, note: "" } });
            setHtml(root, "#v4SaveOut", '<div class="v4-card">' + badge("verified") + " Evidence " + esc(saved.evidence_id) + (saved.duplicate ? " already existed (no duplicate saved)." : " saved with a custody event.") + "</div>");
          } catch (error) {
            showError(root, "#v4SaveOut", error);
          } finally {
            busy(save, false);
          }
        };
        var compareGo = el(root, "#v4CompareGo");
        if (compareGo) compareGo.onclick = function () {
          var otherId = el(root, "#v4CompareJob").value;
          if (!otherId || !results[otherId]) return;
          var other = results[otherId].data.metadata || {};
          var mine = d.metadata || {};
          var flatA = Object.fromEntries(flatten(mine));
          var flatB = Object.fromEntries(flatten(other));
          var keys = Array.from(new Set(Object.keys(flatA).concat(Object.keys(flatB)))).sort();
          var changed = keys.filter(function (key) { return String(flatA[key]) !== String(flatB[key]); });
          var missing = keys.filter(function (key) { return !(key in flatA) || !(key in flatB); });
          setHtml(root, "#v4CompareOut",
            '<div class="v4-card">' + kv([["Compared", d.job_id.slice(0, 12) + " ↔ " + otherId.slice(0, 12)], ["Changed fields", changed.length], ["Missing on one side", missing.length]]) +
            (changed.length ? '<dl class="v4-kv">' + changed.slice(0, 40).map(function (key) { return "<dt>" + esc(key) + "</dt><dd>" + esc(flatA[key]) + " → " + esc(flatB[key]) + "</dd>"; }).join("") + "</dl>" : '<div class="v4-note">No shared metadata field differs.</div>') + "</div>");
        };
        var copyReport = el(root, "#v4CopyReport");
        if (copyReport) copyReport.onclick = function () {
          var text = "File " + d.filename + " (" + d.detected_type + ") sha256=" + d.sha256 + " verified=" + env.verification;
          (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Draft copied"); }, function () { NS.toast(text); });
        };
        var history = el(root, "#v4FileHistory");
        if (history) {
          history.innerHTML = Object.keys(results).map(function (id) {
            return "<li>" + esc(results[id].data.filename) + " · " + esc(id.slice(0, 14)) + " · " + badge(results[id].verification) + "</li>";
          }).join("") || "<li>No analyzed files yet.</li>";
        }
      }

      el(root, "#v4FileGo").onclick = async function () {
        if (!picked) return;
        if (controller) controller.abort();
        if (pollTimer) clearTimeout(pollTimer);
        controller = new AbortController();
        currentJob = null;
        setProgress(2);
        el(root, "#v4FileCancel").disabled = false;
        setHtml(root, "#v4FileStatus", '<div class="v4-note">Uploading to the isolated intake…</div>');
        var form = new FormData();
        form.append("file", picked, picked.name);
        form.append("case_id", S.caseId || "");
        try {
          var started = await api("/api/map/files", {
            method: "POST",
            body: form,
            headers: { "Idempotency-Key": "ui-" + picked.name + "-" + picked.size + "-" + picked.lastModified + "-" + (S.caseId || "nocase") },
            signal: controller.signal,
          });
          currentJob = started.job_id;
          setProgress(8);
          setHtml(root, "#v4FileStatus", '<div class="v4-note">Job ' + esc(started.job_id) + " queued. The original is preserved before parsing.</div>");
          poll(started.job_id);
        } catch (error) {
          if (!(error && error.name === "AbortError")) showError(root, "#v4FileStatus", error);
          el(root, "#v4FileCancel").disabled = true;
        }
      };
      el(root, "#v4FileCancel").onclick = async function () {
        if (controller) controller.abort();
        if (pollTimer) clearTimeout(pollTimer);
        if (!currentJob) return;
        try {
          var out = await api("/api/map/jobs/" + encodeURIComponent(currentJob) + "/cancel", { body: {} });
          setHtml(root, "#v4FileStatus", '<div class="v4-note">Cancellation ' + esc(out.status) + ".</div>");
        } catch (error) {
          showError(root, "#v4FileStatus", error);
        }
      };
      document.addEventListener("snmk:case-changed", function (event) {
        var select = el(root, "#v4FileCase");
        if (select) select.value = event.detail.caseId;
        var save = el(root, "#v4SaveEvidence");
        if (save) save.disabled = !event.detail.caseId;
      });
    },
  };

  function privacyFindings(meta, gps) {
    var found = [];
    if (gps) found.push("Embedded GPS coordinates");
    if (meta.exif && Object.keys(meta.exif).length) found.push("Camera or software EXIF tags");
    if (meta.document_info && Object.keys(meta.document_info).length) found.push("Document author or producer fields");
    if (meta.path_traversal_entries && meta.path_traversal_entries.length) found.push("Archive entries that escape the extraction directory");
    if (!found.length) {
      return '<div class="v4-empty">No obvious privacy fields were extracted. Absence is not proof of a clean file.</div>';
    }
    return '<ul class="v4-list">' + found.map(function (item) { return "<li>" + esc(item) + " · review before sharing</li>"; }).join("") + "</ul>" +
      '<div class="v4-note">Redaction creates a derivative; the original evidence is never modified.</div>';
  }

  // -------------------------------------------------------------------------
  // 7. Threat Intel
  // -------------------------------------------------------------------------
  PANELS.threat_intel = {
    title: "Threat Intel",
    footer: "Existing hash reports only. No file is ever uploaded.",
    render: function () {
      return (
        '<h2>Threat Intel</h2><p class="v4-lead">Look up an existing defensive reputation report by SHA-256.</p>' +
        '<div class="v4-field"><label for="v4ThreatHash">SHA-256 (reused from File Forensics)</label><input id="v4ThreatHash" class="v4-mono" maxlength="64" placeholder="64 lowercase hex characters" /></div>' +
        '<label style="display:flex;gap:7px;align-items:flex-start;font-size:11.5px;color:var(--v4-text-2);margin-bottom:9px"><input type="checkbox" id="v4ThreatConsent" /> I confirm this hash may be sent to the configured provider. No file content is shared.</label>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4ThreatGo">Check existing report</button><button type="button" class="v4-btn" id="v4ThreatClear">Clear</button></div>' +
        '<div id="v4ThreatOut" aria-live="polite"></div>' +
        '<div class="v4-field"><label for="v4AnalystNote">Analyst conclusion (separate from provider flags)</label><textarea id="v4AnalystNote" maxlength="1000" placeholder="Your conclusion, not a provider score"></textarea></div>' +
        '<div class="v4-note">Zero detections do not prove safety. A provider flag never automatically confirms a threat.</div>'
      );
    },
    bind: function (root) {
      var history = [];
      el(root, "#v4ThreatGo").onclick = async function () {
        var hash = el(root, "#v4ThreatHash").value.trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(hash)) {
          setHtml(root, "#v4ThreatOut", '<div class="v4-error">Enter the complete 64-character SHA-256 hash.</div>');
          return;
        }
        busy(el(root, "#v4ThreatGo"), true);
        try {
          var env = await api("/api/map/reputation/hash", { body: { sha256: hash, consent: el(root, "#v4ThreatConsent").checked } });
          remember(env);
          var d = env.data || {};
          history.unshift(env);
          var stats = d.stats || {};
          var total = Object.keys(stats).reduce(function (sum, key) { return sum + Number(stats[key] || 0); }, 0);
          var ring = "";
          if (total > 0) {
            var stops = [];
            var colors = { malicious: "#FF5364", suspicious: "#FFB000", harmless: "#25D6A2", undetected: "#3C6C9E", timeout: "#8A97A8", "type-unsupported": "#5C6B80" };
            var cursor = 0;
            Object.keys(stats).forEach(function (key) {
              var fraction = (Number(stats[key]) / total) * 100;
              stops.push(colors[key] + " " + cursor + "% " + (cursor + fraction) + "%");
              cursor += fraction;
            });
            ring = '<div style="display:flex;gap:12px;align-items:center;margin:8px 0"><div role="img" aria-label="Detection breakdown" style="width:92px;height:92px;border-radius:50%;background:conic-gradient(' + stops.join(",") + ');display:grid;place-items:center;flex:none"><div style="width:64px;height:64px;border-radius:50%;background:var(--v4-panel);display:grid;place-items:center;font-weight:800;font-size:16px">' + esc(stats.malicious || 0) + "</div></div><div style='font-size:11.5px'>" + Object.keys(stats).map(function (key) { return '<div><span class="v4-marker-dot" style="background:' + (colors[key] || "#888") + '"></span>' + esc(key) + ": <b>" + esc(stats[key]) + "</b></div>"; }).join("") + "</div></div>";
          }
          var html =
            '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>Provider report</b>' + badge(d.state) + "</div>" +
            kv([["Provider", d.provider], ["SHA-256", d.sha256], ["Last analysis", d.last_analysis_date ? new Date(d.last_analysis_date * 1000).toISOString() : "Unavailable"], ["Report age", d.last_analysis_date ? Math.round((Date.now() / 1000 - d.last_analysis_date) / 86400) + " days" : "Unknown"], ["Reputation", d.reputation]]) +
            ring + "</div>" +
            '<div class="v4-card"><b>Analyst layer</b><div class="v4-note">Provider flags are not a confirmed threat. Record your own conclusion above.</div></div>' +
            (history.length > 1 ? '<button type="button" class="v4-btn" id="v4ThreatCompare">Compare with previous report</button><div id="v4ThreatCompareOut"></div>' : "");
          setHtml(root, "#v4ThreatOut", resultCard(env, html));
          var compare = el(root, "#v4ThreatCompare");
          if (compare) compare.onclick = function () {
            var a = (history[0].data || {}).stats || {};
            var b = (history[1].data || {}).stats || {};
            var keys = Array.from(new Set(Object.keys(a).concat(Object.keys(b))));
            setHtml(root, "#v4ThreatCompareOut", '<div class="v4-card">' + kv(keys.map(function (key) { return [key, (b[key] || 0) + " → " + (a[key] || 0)]; })) + "</div>");
          };
        } catch (error) {
          showError(root, "#v4ThreatOut", error);
        } finally {
          busy(el(root, "#v4ThreatGo"), false);
        }
      };
      el(root, "#v4ThreatClear").onclick = function () {
        el(root, "#v4ThreatHash").value = "";
        setHtml(root, "#v4ThreatOut", "");
      };
    },
  };

  // -------------------------------------------------------------------------
  // 8. Evidence
  // -------------------------------------------------------------------------
  PANELS.evidence = {
    title: "Evidence",
    footer: "Immutable originals, hash-chained custody, redacted exports.",
    render: function () {
      return (
        '<h2>Evidence</h2><p class="v4-lead">Case-scoped evidence, custody timeline, integrity checks and redacted exports.</p>' +
        '<div class="v4-field"><label for="v4EvCase">Case id</label><div class="v4-row"><input id="v4EvCase" class="v4-mono" maxlength="120" placeholder="Select a case in the header or type its id" /><button type="button" class="v4-btn primary" id="v4EvLoad">Load</button></div></div>' +
        '<div class="v4-field"><label for="v4EvFilter">Filter type</label><input id="v4EvFilter" maxlength="40" placeholder="image, pdf, zip…" /></div>' +
        '<div id="v4EvList"><div class="v4-empty">No case loaded.</div></div>' +
        '<div id="v4EvDetail"></div>' +
        '<div class="v4-row" style="margin-top:10px"><button type="button" class="v4-btn" id="v4EvCompare" disabled>Compare selected two</button><button type="button" class="v4-btn" id="v4EvVerify" disabled>Verify integrity</button></div>' +
        '<div class="v4-field" style="margin-top:10px"><label for="v4EvFormat">Export (redacted)</label><div class="v4-row"><select id="v4EvFormat" style="flex:1"><option value="json">JSON</option><option value="csv">CSV</option><option value="pdf">PDF</option></select><button type="button" class="v4-btn primary" id="v4EvExport" disabled>Create export</button></div></div>' +
        '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>Ask about this case</b><button type="button" class="v4-btn" id="v4AiOpen" aria-controls="v4AiDrawer" aria-expanded="false" disabled>Open assistant</button></div><div class="v4-note">Optional, read-only. Nothing is shared until you approve it.</div></div>' +
        '<section class="v4-card" id="v4AiDrawer" hidden aria-label="Ask about this case">' +
        '<div class="v4-row" style="justify-content:space-between"><b>Ask about this case</b><button type="button" class="v4-btn ghost" id="v4AiClose">Close</button></div>' +
        '<div class="v4-field"><label for="v4AiTask">Task</label><select id="v4AiTask"><option value="summarize">Summarize selected evidence</option><option value="compare">Compare two saved results</option><option value="report_draft">Draft a report section</option></select></div>' +
        '<div id="v4AiShare"></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4AiRun" disabled>Run assistant</button><button type="button" class="v4-btn danger" id="v4AiCancel" disabled>Cancel</button></div>' +
        '<div id="v4AiOut" aria-live="polite"></div>' +
        '</section>' +
        '<div id="v4EvOut" aria-live="polite"></div>'
      );
    },
    bind: function (root) {
      var items = [];
      var selected = [];
      var caseId = "";
      function updateButtons() {
        el(root, "#v4EvCompare").disabled = selected.length !== 2;
        el(root, "#v4EvVerify").disabled = selected.length !== 1;
        el(root, "#v4EvExport").disabled = !items.length;
        var aiOpen = el(root, "#v4AiOpen");
        if (aiOpen) aiOpen.disabled = !(caseId && items.length);
        var drawer = el(root, "#v4AiDrawer");
        if (drawer && !drawer.hidden) renderAiShare();
      }
      async function load() {
        caseId = (el(root, "#v4EvCase").value || S.caseId || "").trim();
        if (!caseId) { setHtml(root, "#v4EvList", '<div class="v4-empty">Enter a case id first.</div>'); return; }
        try {
          var out = await api("/api/cases/" + encodeURIComponent(caseId) + "/evidence?limit=100");
          items = out.evidence || [];
          selected = [];
          var filter = el(root, "#v4EvFilter").value.trim().toLowerCase();
          var shown = filter ? items.filter(function (item) { return String(item.detected_type).toLowerCase().indexOf(filter) >= 0; }) : items;
          setHtml(root, "#v4EvList", shown.length
            ? '<ul class="v4-list">' + shown.map(function (item) {
                return '<li data-evidence="' + esc(item.id) + '"><div class="v4-li-head"><b>' + esc(item.filename) + "</b>" + badge(item.verification === "hash verified" ? "verified" : "unverified") + '</div><div class="v4-mono">' + esc(item.detected_type) + " · " + esc(item.acquired_at_utc) + "</div></li>";
              }).join("") + "</ul>"
            : '<div class="v4-empty">No evidence in this case yet.</div>');
          el(root, "#v4EvList").querySelectorAll("[data-evidence]").forEach(function (node) {
            node.onclick = function () {
              var id = node.dataset.evidence;
              var index = selected.indexOf(id);
              if (index >= 0) selected.splice(index, 1);
              else { selected.push(id); if (selected.length > 2) selected.shift(); }
              el(root, "#v4EvList").querySelectorAll("[data-evidence]").forEach(function (n) { n.classList.toggle("selected", selected.indexOf(n.dataset.evidence) >= 0); });
              updateButtons();
              showDetail(id);
            };
          });
          updateButtons();
          setHtml(root, "#v4EvOut", "");
        } catch (error) {
          showError(root, "#v4EvOut", error);
        }
      }
      async function showDetail(id) {
        var item = items.find(function (i) { return i.id === id; });
        if (!item) return;
        var html = '<div class="v4-card"><b>' + esc(item.filename) + "</b>" + kv([["Evidence id", item.id], ["Case", item.case_id], ["SHA-256", item.sha256], ["Type", item.detected_type], ["MIME", item.mime], ["Source", item.source], ["Collector", item.collector], ["Acquired", item.acquired_at_utc], ["Verification", item.verification], ["Privacy", item.privacy_class], ["Original link", item.original_id]]) + "</div>";
        setHtml(root, "#v4EvDetail", html + '<h3>Chain of custody</h3><div id="v4Custody">Loading…</div>');
        try {
          var custody = await api("/api/cases/" + encodeURIComponent(caseId) + "/custody/" + encodeURIComponent(id));
          setHtml(root, "#v4Custody", '<div class="v4-row" style="margin-bottom:6px">Chain ' + badge(custody.chain_verified ? "verified" : "failed") + "</div><ul class=\"v4-timeline\">" + custody.events.map(function (event) {
            return "<li><b>" + esc(event.action) + "</b>" + esc(event.at_utc) + " · " + esc(event.actor) + " · " + esc(event.source) + "</li>";
          }).join("") + "</ul>");
        } catch (error) {
          setHtml(root, "#v4Custody", '<div class="v4-error">' + esc(error.message) + "</div>");
        }
      }
      el(root, "#v4EvLoad").onclick = load;
      el(root, "#v4EvFilter").onchange = load;
      el(root, "#v4EvCompare").onclick = async function () {
        try {
          var out = await api("/api/cases/" + encodeURIComponent(caseId) + "/compare", { body: { evidence_ids: selected } });
          setHtml(root, "#v4EvOut", '<div class="v4-card"><b>Comparison</b>' + kv([["Left", out.left], ["Right", out.right], ["Changed", Object.keys(out.changed).join(", ") || "none"], ["Matching", out.matching.join(", ")], ["Missing fields", out.missing_fields.join(", ") || "none"]]) + '<div class="v4-note">Original links: ' + esc(out.original_links.join(", ")) + "</div></div>");
        } catch (error) {
          showError(root, "#v4EvOut", error);
        }
      };
      el(root, "#v4EvVerify").onclick = async function () {
        busy(el(root, "#v4EvVerify"), true);
        try {
          var out = await api("/api/cases/" + encodeURIComponent(caseId) + "/verify", { body: { evidence_id: selected[0] } });
          setHtml(root, "#v4EvOut", '<div class="v4-card">' + badge(out.state === "VERIFIED" ? "verified" : "failed") + kv([["Expected", out.expected_sha256], ["Actual", out.actual_sha256], ["Checked", out.checked_at_utc]]) + "</div>");
        } catch (error) {
          showError(root, "#v4EvOut", error);
        } finally {
          busy(el(root, "#v4EvVerify"), false);
        }
      };
      el(root, "#v4EvExport").onclick = async function () {
        busy(el(root, "#v4EvExport"), true);
        try {
          var out = await api("/api/cases/" + encodeURIComponent(caseId) + "/exports", { body: { format: el(root, "#v4EvFormat").value, evidence_ids: items.map(function (i) { return i.id; }) } });
          setHtml(root, "#v4EvOut", '<div class="v4-card">' + badge("verified") + kv([["Export", out.filename], ["SHA-256", out.sha256]]) + '<a class="v4-btn" href="' + esc(out.download_path) + '" data-download-export="' + esc(out.download_path) + '">Download redacted export</a></div>');
          var link = el(root, "#v4EvOut").querySelector("[data-download-export]");
          if (link) link.onclick = async function (event) {
            event.preventDefault();
            var res = await window.apiFetch(link.dataset.downloadExport, { cache: "no-store" });
            if (!res.ok) { NS.toast("Download failed"); return; }
            var blob = await res.blob();
            var url = URL.createObjectURL(blob);
            var a = document.createElement("a");
            a.href = url;
            a.download = out.filename;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
          };
        } catch (error) {
          showError(root, "#v4EvOut", error);
        } finally {
          busy(el(root, "#v4EvExport"), false);
        }
      };
      // ---- Optional AI assistant drawer -----------------------------------
      var aiController = null;
      function aiEvidenceIds() {
        return selected.length ? selected.slice() : items.slice(0, 5).map(function (item) { return item.id; });
      }
      function aiConfig() {
        return (S.capabilities && S.capabilities.ai) || {};
      }
      function renderAiShare() {
        var ids = aiEvidenceIds();
        var chosen = items.filter(function (item) { return ids.indexOf(item.id) >= 0; });
        var ai = aiConfig();
        var providerLine = ai.configured
          ? kv([["Provider", ai.provider], ["Model", ai.model], ["Mode", ai.external_data ? "External provider - data leaves this server" : "Local / no external-data flag"], ["Max output", ai.max_output_tokens + " tokens"], ["Timeout", ai.timeout_seconds + " s"], ["Tool calls", ai.max_tool_calls]])
          : '<div class="v4-warning">The assistant is not configured. Set SNMK_AI_ENABLED, SNMK_AI_PROVIDER, SNMK_AI_MODEL and a server-side key.</div>' +
            '<div class="v4-row"><button type="button" class="v4-btn" id="v4AiGoModels">AI models settings</button><button type="button" class="v4-btn" id="v4AiGoKeys">API keys</button></div>';
        setHtml(root, "#v4AiShare",
          "<h3>What will be shared</h3>" +
          (chosen.length
            ? '<ul class="v4-list">' + chosen.map(function (item) {
                return "<li><b>" + esc(item.filename) + '</b><div class="v4-mono">' + esc(item.id) + " · " + esc(item.detected_type) + " · " + esc(String(item.sha256).slice(0, 16)) + "…</div></li>";
              }).join("") + "</ul>"
            : '<div class="v4-empty">Select evidence in the list first.</div>') +
          '<div class="v4-note">Only these redacted fields are sent: evidence id, filename, detected type, SHA-256, size, verification, acquisition time and a short metadata summary. No raw file, coordinates, contact details or tokens.</div>' +
          providerLine);
        var run = el(root, "#v4AiRun");
        if (run) run.disabled = !ai.configured || !chosen.length || !caseId;
        var goModels = el(root, "#v4AiGoModels");
        if (goModels) goModels.onclick = function () { window.navToView("ai_models"); };
        var goKeys = el(root, "#v4AiGoKeys");
        if (goKeys) goKeys.onclick = function () { window.navToView("api_keys"); };
      }
      function renderAiDraft(out, ids) {
        var draft = out.draft || {};
        var allowed = new Set(ids);
        var observations = (draft.observations || []).map(function (observation) {
          var unsupported = (observation.evidence_ids || []).filter(function (id) { return !allowed.has(id); });
          return "<li>" + esc(observation.statement) +
            '<div class="v4-mono">' + esc((observation.evidence_ids || []).join(", ")) + " · " + esc((observation.source_fields || []).join(", ")) + " · " + esc(observation.basis || "") + "</div>" +
            (unsupported.length ? '<div class="v4-error">Unsupported citation removed from display: ' + esc(unsupported.join(", ")) + "</div>" : "") +
            "</li>";
        }).join("");
        setHtml(root, "#v4AiOut",
          '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>Draft - not approved</b>' + badge("pending") + "</div>" +
          "<p>" + esc(draft.summary || "") + "</p>" +
          (observations ? "<h3>Observations</h3><ul class=\"v4-list\">" + observations + "</ul>" : "") +
          (draft.uncertainties && draft.uncertainties.length ? "<h3>Uncertainties</h3><ul class=\"v4-list\">" + draft.uncertainties.map(function (u) { return "<li>" + esc(u) + "</li>"; }).join("") + "</ul>" : "") +
          (draft.recommended_actions && draft.recommended_actions.length ? "<h3>Recommended actions</h3><ul class=\"v4-list\">" + draft.recommended_actions.map(function (a) { return "<li>" + esc(a) + "</li>"; }).join("") + "</ul>" : "") +
          '<div class="v4-row"><button type="button" class="v4-btn" id="v4AiApprove">Approve draft</button><button type="button" class="v4-btn danger" id="v4AiReject">Reject</button></div>' +
          '<div class="v4-note" id="v4AiDecision">Model ' + esc(out.model || "") + " · prompt " + esc(out.prompt_version || "") + " · requires analyst review.</div></div>");
        var approve = el(root, "#v4AiApprove");
        if (approve) approve.onclick = function () {
          approve.disabled = true;
          setText(root, "#v4AiDecision", "Draft approved by the analyst. It is still a draft; no evidence was modified.");
        };
        var reject = el(root, "#v4AiReject");
        if (reject) reject.onclick = function () {
          reject.disabled = true;
          setText(root, "#v4AiDecision", "Draft rejected. Nothing was saved or changed.");
        };
      }
      el(root, "#v4AiOpen").onclick = function () {
        el(root, "#v4AiDrawer").hidden = false;
        el(root, "#v4AiOpen").setAttribute("aria-expanded", "true");
        renderAiShare();
      };
      el(root, "#v4AiClose").onclick = function () {
        if (aiController) aiController.abort();
        el(root, "#v4AiDrawer").hidden = true;
        el(root, "#v4AiOpen").setAttribute("aria-expanded", "false");
      };
      el(root, "#v4AiCancel").onclick = function () {
        if (aiController) aiController.abort();
      };
      el(root, "#v4AiRun").onclick = async function () {
        var ids = aiEvidenceIds();
        if (!caseId || !ids.length) return;
        aiController = new AbortController();
        el(root, "#v4AiCancel").disabled = false;
        busy(el(root, "#v4AiRun"), true);
        setHtml(root, "#v4AiOut", '<div class="v4-note">Requesting a draft…</div>');
        try {
          var out = await api("/api/cases/" + encodeURIComponent(caseId) + "/ai/summary", {
            body: { evidence_ids: ids, task: el(root, "#v4AiTask").value },
            signal: aiController.signal,
          });
          if (out.state === "DISABLED" || out.state === "FAILED") {
            setHtml(root, "#v4AiOut", '<div class="v4-warning">' + esc(out.reason_code || out.state) + " · " + esc(out.message || "") + "</div>");
          } else {
            renderAiDraft(out, ids);
          }
        } catch (error) {
          if (error && error.name === "AbortError") setHtml(root, "#v4AiOut", '<div class="v4-note">Cancelled. No draft was saved.</div>');
          else showError(root, "#v4AiOut", error);
        } finally {
          busy(el(root, "#v4AiRun"), false);
          el(root, "#v4AiCancel").disabled = true;
          aiController = null;
        }
      };
      document.addEventListener("snmk:case-changed", function (event) {
        el(root, "#v4EvCase").value = event.detail.caseId;
        caseId = event.detail.caseId;
        renderAiShare();
      });
    },
  };

  // -------------------------------------------------------------------------
  // 9. Wi-Fi & ISP
  // -------------------------------------------------------------------------
  PANELS.wifi = {
    title: "Wi-Fi & ISP",
    footer: "Device, server, ISP and infrastructure regions are different sources and are labelled separately.",
    render: function () {
      return (
        '<h2>Wi-Fi &amp; ISP</h2><p class="v4-lead">Connection information for this device and the authorized network it uses.</p>' +
        '<div class="v4-row" style="flex-wrap:wrap;gap:6px"><button type="button" class="v4-btn primary" id="v4WifiGo">Collect connection information</button><button type="button" class="v4-btn" id="v45TopoGo">Discover Topology</button><button type="button" class="v4-btn" id="v4WifiCopy">Copy</button></div>' +
        '<div id="v4WifiOut" aria-live="polite"><div class="v4-empty">Nothing collected yet. Information is read once, only when you ask.</div></div>' +
        '<div id="v45TopoOut" style="margin-top:10px"></div>' +
        '<div class="v4-note">No Wi-Fi password is read, no neighbouring device is tracked, and an ISP region is never presented as a person\'s location.</div>'
      );
    },
    bind: function (root) {
      var last = null;
      var activeWifiCtrl = null;
      var wifiReqSeq = 0;
      function section(title, source, state, rows) {
        return '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>' + esc(title) + "</b>" + badge(state) + "</div>" +
          '<div class="v4-mono" style="color:var(--v4-text-2);margin:4px 0">' + esc(source) + "</div>" + kv(rows) + "</div>";
      }
      function rowsOf(obj) {
        return flatten(obj).filter(function (row) { return row[1] !== "" && row[1] !== null && row[1] !== undefined; }).slice(0, 40);
      }
      window.addEventListener("online", function () {
        var st = el(root, "#v4WifiFreshness");
        if (st) st.textContent = "Network changed (online) — click Collect connection information to refresh.";
      });
      window.addEventListener("offline", function () {
        var st = el(root, "#v4WifiFreshness");
        if (st) st.textContent = "Stale · Browser offline";
      });
      el(root, "#v4WifiGo").onclick = async function () {
        if (activeWifiCtrl) activeWifiCtrl.abort();
        activeWifiCtrl = new AbortController();
        var mySeq = ++wifiReqSeq;
        var sig = activeWifiCtrl.signal;
        busy(el(root, "#v4WifiGo"), true);
        try {
        setHtml(root, "#v4WifiOut", '<div class="v4-note" id="v4WifiFreshness">Refreshing · Reading active routing, public IP, and ISP metadata…</div>');
        var settled = await Promise.allSettled([
          api("/api/network/local-info?refresh=true", { signal: sig }),
          api("/api/network/public-ip?refresh=true", { signal: sig }),
          api("/api/network/wifi", { signal: sig }),
        ]);
        if (mySeq !== wifiReqSeq) return;
        var local = settled[0].status === "fulfilled" ? settled[0].value : null;
        var pub = settled[1].status === "fulfilled" ? settled[1].value : null;
        var wifi = settled[2].status === "fulfilled" ? settled[2].value : null;
        var publicIp = pub && (pub.ip || pub.public_ip || (pub.data && pub.data.ip));
        var intel = null;
        if (publicIp) {
          var timer = setTimeout(function () { if (activeWifiCtrl) activeWifiCtrl.abort(); }, 10000);
          try { intel = await api("/api/network/ip-intelligence?ip=" + encodeURIComponent(publicIp) + "&refresh=true", { signal: sig }); }
          catch (error) { intel = { error: error && error.name === "AbortError" ? "timed out after 10 seconds" : (error && error.message ? error.message : "Unavailable") }; }
          finally { clearTimeout(timer); }
        }
        if (mySeq !== wifiReqSeq) return;
        last = { local: local, public: pub, wifi: wifi, intelligence: intel, at: new Date().toISOString() };
        var freshness = pub && pub.cached ? "Cached" : "Live";
        var html = '<div class="v4-note" id="v4WifiFreshness">Status: <b>' + freshness + '</b> · Measured: ' + esc(last.at) + ' · Origin: ' + esc((pub && pub.measurement_origin) || "backend_host") + '</div>';
        html += local && local.posture
          ? section("Active interface & local network", "fastapi server host · active routing table", "available", rowsOf(local.posture))
          : '<div class="v4-warning">Local posture unavailable' + (settled[0].status === "rejected" ? ": " + esc(settled[0].reason && settled[0].reason.message) : "") + "</div>";
        html += wifi && wifi.success && wifi.wifi
          ? section("Wi-Fi link", "host wireless interface", "available", rowsOf(wifi.wifi))
          : '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>Wi-Fi link</b>' + badge("unavailable") + '</div><div class="v4-note">' + esc((wifi && (wifi.message || wifi.detail)) || "No active Wi-Fi interface was detected on the server host.") + "</div></div>";
        html += pub
          ? section("Public address", "internet egress · " + ((pub.providers_checked || []).join(", ") || pub.source || "provider"), pub.success ? "available" : "unavailable", rowsOf(pub))
          : '<div class="v4-warning">Public address unavailable' + (settled[1].status === "rejected" ? ": " + esc(settled[1].reason && settled[1].reason.message) : "") + "</div>";
        if (intel && !intel.error) {
          var ispData = intel.isp || {};
          var geoData = intel.geolocation || {};
          html += section("ISP, ASN and approximate network location", "network metadata provider (" + (ispData.provider_agreement || "approximate") + ")", "approximate", [].concat(rowsOf(ispData), rowsOf(intel.bgp || {}), rowsOf(geoData)));
          if (geoData.latitude !== undefined && geoData.latitude !== null && geoData.longitude !== undefined && geoData.longitude !== null && Number.isFinite(Number(geoData.latitude)) && Number.isFinite(Number(geoData.longitude))) {
            var ispRadiusM = geoData.accuracy_radius_km ? Number(geoData.accuracy_radius_km) * 1000 : null;
            var ispName = ispData.retail_isp || ispData.isp || ispData.org || "Network infrastructure";
            NS.addMarker("approximate", [Number(geoData.latitude), Number(geoData.longitude)], "Approximate network location · " + ispName, ispRadiusM, {
              replace_key: "wifi_isp_region",
              source_type: "PUBLIC_IP_GEOLOCATION",
              source_provider: geoData.source_provider || ispName,
              geographic_precision: geoData.approximate_label || "Approximate network location",
              verification_status: "Approximate network location (ISP/IP)",
              confidence_description: geoData.accuracy_radius_km ? "Provider-supplied radius ±" + geoData.accuracy_radius_km + " km" : "No accuracy radius supplied by provider",
              inspector_tab: "wifi",
              layer_key: "isp",
              limitations: "Approximate network location only — shows ISP/IP allocation region, NOT physical device GPS.",
            });
          }
        } else if (intel && intel.error) {
          html += '<div class="v4-warning">ISP metadata unavailable: ' + esc(intel.error) + "</div>";
        }
        html += '<div class="v4-note">Collected ' + esc(last.at) + ". Values describe the server's network path, not the location of any person.</div>";
        setHtml(root, "#v4WifiOut", html);
        } finally {
          if (mySeq === wifiReqSeq) busy(el(root, "#v4WifiGo"), false);
        }
      };
      var topoBtn = el(root, "#v45TopoGo");
      if (topoBtn) topoBtn.onclick = async function () {
        busy(topoBtn, true);
        try {
          var t = await api("/api/map/network/topology");
          var r = t.router || {};
          var ap = t.access_point || {};
          var devs = t.devices || [];
          var devIcons = { android: "📱", iphone: "📱", tablet: "📟", laptop: "💻", desktop: "🖥️", printer: "🖨️", server: "🗄️", iot: "📷", unknown: "🔌" };
          var html = '<div class="v4-card"><b>Authorized Network Topology</b>' +
            '<div class="v45-topo-tree">' +
            '<div class="v45-topo-node router">🌐 ' + esc(r.label || "Gateway") + ' <span class="v4-mono">' + esc(r.ip || "") + '</span></div>' +
            '<div class="v45-topo-node ap">↳ 📶 ' + esc(ap.label || "Access Point") + (ap.band ? ' <span class="v4-note">' + esc(ap.band) + '</span>' : "") + '</div>' +
            (devs.length ? devs.map(function (d) {
              return '<div class="v45-topo-node dev">　↳ ' + (devIcons[d.device_type] || "🔌") + ' <b>' + esc(d.name) + '</b> <span class="v4-mono">' + esc(d.ip) + '</span> <span class="v4-note">' + esc(d.manufacturer) + ' · ' + esc(d.device_type) + '</span></div>';
            }).join("") : '<div class="v4-note" style="margin:6px 0 0 18px">No local devices returned (client isolation or firewall may hide devices).</div>') +
            '</div>' +
            (t.limitations ? '<div class="v4-note" style="margin-top:6px">' + esc(t.limitations.join(" ")) + '</div>' : "") +
            '</div>';
          setHtml(root, "#v45TopoOut", html);
        } catch (err) {
          showError(root, "#v45TopoOut", err);
        } finally {
          busy(topoBtn, false);
        }
      };
      el(root, "#v4WifiCopy").onclick = function () {
        if (!last) { NS.toast("Nothing to copy yet"); return; }
        var text = JSON.stringify(last, null, 2);
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Connection information copied"); }, function () { NS.toast("Clipboard unavailable"); });
      };
    },
  };

  // -------------------------------------------------------------------------
  // 10. Shared Location
  // -------------------------------------------------------------------------
  PANELS.shared = {
    title: "Shared Location",
    footer: "User-supplied coordinates stay unverified until an authorized comparison supports them.",
    render: function () {
      return (
        '<h2>Shared Location</h2><p class="v4-lead">Paste or type coordinates you are authorized to use, plot them and record a case note.</p>' +
        '<div class="v4-field"><label for="v4ShCombined">Coordinates (decimal or DMS)</label><input id="v4ShCombined" placeholder="12.9716, 77.5946 or 12°58\'17.8&quot;N 77°35\'40.6&quot;E" /></div>' +
        '<div class="v4-row"><div class="v4-field" style="flex:1"><label for="v4ShLat">Latitude</label><input id="v4ShLat" inputmode="decimal" placeholder="-90 … 90" /></div>' +
        '<div class="v4-field" style="flex:1"><label for="v4ShLon">Longitude</label><input id="v4ShLon" inputmode="decimal" placeholder="-180 … 180" /></div></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4ShPreview">Parse &amp; preview</button>' +
        '<button type="button" class="v4-btn" id="v4ShPlot">Plot point</button>' +
        '<button type="button" class="v4-btn" id="v4ShCopy">Copy</button>' +
        '<button type="button" class="v4-btn" id="v4ShMeasure">Measure</button>' +
        '<button type="button" class="v4-btn" id="v4ShCompare">Compare</button></div>' +
        '<details class="v4-card"><summary>Distance rings</summary>' +
        '<p class="v4-note">Draw reference distances around the entered point. These are not GPS accuracy estimates. Use Offline to avoid external tiles.</p>' +
        '<div class="v4-row"><label>Spacing <select class="v4-tool" id="v46Spacing"><option value="100">100 m</option><option value="500">500 m</option><option value="1000" selected>1 km</option><option value="5000">5 km</option></select></label>' +
        '<button type="button" class="v4-btn" id="v46Draw">Draw three rings</button>' +
        '<button type="button" class="v4-btn" id="v46Erase">Clear rings</button></div></details>' +
        '<div id="v4ShOut" aria-live="polite"></div>' +
        '<div class="v4-field"><label for="v4ShNote">Case note (kept in this browser until saved)</label><textarea id="v4ShNote" maxlength="2000"></textarea></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn" id="v4ShSaveNote">Add note</button><span class="v4-note" id="v4ShNoteOut" style="margin:0;border:0;padding:0"></span></div>' +
        '<div class="v4-note">Shared coordinates are not live tracking. No invitation is sent and nothing is collected without explicit permission.</div>'
      );
    },
    bind: function (root) {
      var combined = el(root, "#v4ShCombined");
      var lat = el(root, "#v4ShLat");
      var lon = el(root, "#v4ShLon");
      var out = el(root, "#v4ShOut");
      function refresh() {
        out.textContent = "";
        setText(root, "#v4ShNoteOut", "");
        var empty = !combined.value.trim() && !lat.value.trim() && !lon.value.trim();
        if (empty) out.textContent = "Enter a coordinate pair above or fill both fields. The example is a placeholder.";
        ["Preview", "Plot", "Copy"].forEach(function (action) {
          el(root, "#v4Sh" + action).disabled = empty;
        });
      }
      [combined, lat, lon].forEach(function (field) {
        field.oninput = refresh;
      });
      refresh();
      function read() {
        var pair = combined.value.trim();
        var a = lat.value.trim();
        var b = lon.value.trim();
        if (pair && (a || b)) {
          out.textContent = "Use either the combined entry or the separate fields. Clear the other input first.";
          return null;
        }
        if (!pair && (!a || !b)) {
          out.textContent = "Enter both latitude and longitude.";
          return null;
        }
        var parsed = U.parseCoordinates(pair || (a + ", " + b));
        if (!parsed) out.textContent = "Invalid coordinates. Use latitude −90 to 90 and longitude −180 to 180. DMS minutes and seconds must be below 60.";
        return parsed;
      }
      el(root, "#v46Erase").onclick = function () {
        if (S.layerGroups.ranges) S.layerGroups.ranges.clearLayers();
        out.textContent = "Distance rings cleared.";
      };
      el(root, "#v46Draw").onclick = function () {
        var point = read();
        if (!point) return;
        var group = S.layerGroups.ranges;
        if (!S.map || !group || !window.L) { out.textContent = "Map unavailable."; return; }
        if (!S.map.hasLayer(group)) { out.textContent = "Enable Distance rings in Layers first."; return; }
        if (Math.abs(point.lat) > 85) { out.textContent = "Outside the supported map latitude range."; return; }
        var spacing = Number(el(root, "#v46Spacing").value);
        if (![100, 500, 1000, 5000].includes(spacing)) return;
        group.clearLayers();
        var outer;
        var labels = [1, 2, 3].map(function (factor) {
          var radius = spacing * factor;
          outer = window.L.circle([point.lat, point.lng], {
            radius: radius, color: "#14B8A6", weight: 2, dashArray: "6 5", fill: false
          }).addTo(group);
          outer.bindTooltip("Reference distance · " + U.formatDistance(radius));
          return U.formatDistance(radius);
        });
        S.map.fitBounds(outer.getBounds(), { padding: [24, 24], maxZoom: 17 });
        out.textContent = "Reference rings at " + labels.join(", ") + " around " + point.lat + ", " + point.lng;
      };
      el(root, "#v4ShPreview").onclick = function () {
        var parsed = read();
        if (!parsed) return;
        setHtml(root, "#v4ShOut", '<div class="v4-card">' + badge("available") + kv([["Latitude", parsed.lat], ["Longitude", parsed.lng], ["CRS", "WGS84 (EPSG:4326)"], ["Source", "user-supplied"], ["Verification", "unverified"]]) + "</div>");
      };
      el(root, "#v4ShPlot").onclick = function () {
        var parsed = read();
        if (!parsed) return;
        var marker = NS.addMarker("unverified", [parsed.lat, parsed.lng], "Shared coordinates (user-supplied)", null, {
          replace_key: "shared_" + parsed.lat.toFixed(5) + "_" + parsed.lng.toFixed(5),
          source_type: "user_shared",
          source_provider: "Manual / authorized input",
          geographic_precision: "user-supplied coordinates",
          verification_status: "Unverified supplied coordinates",
          inspector_tab: "shared",
          layer_key: "shared",
          limitations: "Manually entered or shared coordinates require independent verification before treating as evidence.",
        });
        if (!marker || !S.map) {
          out.textContent = "Map unavailable. Retry when the map is ready.";
          return;
        }
        S.map.setView([parsed.lat, parsed.lng], 14);
        setHtml(root, "#v4ShOut", '<div class="v4-card">' + badge("unverified") + kv([["Latitude", parsed.lat], ["Longitude", parsed.lng], ["Plotted", new Date().toISOString()], ["Note", "marker colour means unverified, not untrusted"]]) + "</div>");
      };
      el(root, "#v4ShCopy").onclick = function () {
        var parsed = read();
        if (!parsed) return;
        var text = parsed.lat + ", " + parsed.lng;
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Copied " + text); }, function () { NS.toast(text); });
      };
      el(root, "#v4ShMeasure").onclick = function () { document.getElementById("v4Measure").click(); };
      el(root, "#v4ShCompare").onclick = function () { document.getElementById("v4Compare").click(); };
      el(root, "#v4ShSaveNote").onclick = function () {
        var parsed = read();
        var note = el(root, "#v4ShNote").value.trim();
        if (!parsed) { setText(root, "#v4ShNoteOut", "Add valid coordinates first."); return; }
        if (!note) { setText(root, "#v4ShNoteOut", "Write a note first."); return; }
        var total = saveSessionNote(parsed, note);
        setText(root, "#v4ShNoteOut", "Note kept in this session · " + total + " total.");
      };
    },
  };

  // -------------------------------------------------------------------------
  // 11. Traffic Flows (authorized live capture / PCAP conversations)
  // -------------------------------------------------------------------------
  PANELS.flows = {
    title: "Traffic Flows",
    footer: "Authorized capture conversations only. No synthetic rows are displayed.",
    render: function () {
      return (
        '<div class="v4-flow-panel">' +
        '<div class="v4-row" style="justify-content:space-between;align-items:flex-start;gap:8px">' +
        '<div><h2>Traffic Flows</h2><p class="v4-lead">Observed conversations from the authorized packet-capture service or imported PCAP.</p></div>' +
        '<button type="button" class="v4-btn" id="v4FlowsRefresh">Refresh</button></div>' +
        '<div class="v4-note" id="v4FlowsStatus" role="status" aria-live="polite">No capture queried yet.</div>' +
        '<div class="v4-flow-table-wrap"><table class="v4-flow-table"><thead><tr>' +
        '<th scope="col">Source Endpoint</th><th scope="col">Destination Endpoint</th><th scope="col">Protocol</th>' +
        '<th scope="col">Packets (Tx/Rx)</th><th scope="col">Volume (Tx/Rx)</th><th scope="col">First Seen</th>' +
        '<th scope="col">Last Seen</th><th scope="col">State</th></tr></thead>' +
        '<tbody id="v4FlowsTableBody"><tr><td colspan="8" class="v4-flow-empty">No active conversations recorded. Start an authorized capture or import a PCAP.</td></tr></tbody>' +
        '</table></div>' +
        '<p class="v4-note">Endpoints and timestamps are shown exactly as returned by the capture service. This view does not infer device identity or physical location.</p>' +
        '</div>'
      );
    },
    bind: function (root) {
      var tbody = el(root, "#v4FlowsTableBody");
      var status = el(root, "#v4FlowsStatus");
      var refresh = el(root, "#v4FlowsRefresh");
      function bytes(value) {
        var n = Number(value);
        if (!isFinite(n) || n < 0) return "—";
        if (n < 1024) return Math.round(n) + " B";
        if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
        if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + " MB";
        return (n / (1024 * 1024 * 1024)).toFixed(1) + " GB";
      }
      function endpoint(ip, port) {
        var address = ip === undefined || ip === null || ip === "" ? "—" : String(ip);
        return port === undefined || port === null || port === "" ? address : address + ":" + port;
      }
      function draw(flows) {
        if (!Array.isArray(flows) || !flows.length) {
          tbody.innerHTML = '<tr><td colspan="8" class="v4-flow-empty">No active conversations recorded. Start an authorized capture or import a PCAP.</td></tr>';
          return;
        }
        tbody.innerHTML = flows.map(function (flow) {
          var state = String(flow.state || "unknown").toLowerCase();
          return '<tr>' +
            '<td class="v4-mono">' + esc(endpoint(flow.source_ip, flow.source_port)) + '</td>' +
            '<td class="v4-mono">' + esc(endpoint(flow.destination_ip, flow.destination_port)) + '</td>' +
            '<td>' + esc(flow.protocol || "—") + '</td>' +
            '<td>' + esc((flow.packets_sent ?? 0) + " / " + (flow.packets_received ?? 0)) + '</td>' +
            '<td>' + esc(bytes(flow.bytes_sent) + " / " + bytes(flow.bytes_received)) + '</td>' +
            '<td class="v4-mono">' + esc(flow.first_seen || "—") + '</td>' +
            '<td class="v4-mono">' + esc(flow.last_seen || "—") + '</td>' +
            '<td>' + badge(state) + '</td></tr>';
        }).join("");
      }
      async function load() {
        busy(refresh, true);
        status.textContent = "Reading authorized capture flows…";
        try {
          var data = await api("/api/network/flows");
          var flows = Array.isArray(data.flows) ? data.flows : [];
          draw(flows);
          status.textContent = flows.length ? (flows.length + " observed conversation" + (flows.length === 1 ? "" : "s") + " returned.") : "Capture service returned no conversations.";
        } catch (error) {
          tbody.innerHTML = '<tr><td colspan="8" class="v4-flow-empty">Traffic flow data is unavailable. Start an authorized capture or import a PCAP, then refresh.</td></tr>';
          showError(root, "#v4FlowsStatus", error);
        } finally {
          busy(refresh, false);
        }
      }
      refresh.onclick = load;
      load();
    },
  };

  // -------------------------------------------------------------------------
  // 12. Network Geolocation (website record + IP classification)
  // -------------------------------------------------------------------------
  PANELS.network = {
    title: "Network Geolocation",
    footer: "Approximate infrastructure location only. No URL is fetched and no external host is probed.",
    render: function () {
      return (
        '<h2>Network Geolocation</h2><p class="v4-lead">Authorized asset record or local IP classification.</p>' +
        '<div class="v4-seg" role="group" aria-label="Network input type">' +
        '<button type="button" data-netmode="website" aria-pressed="true">Domain / authorized asset</button>' +
        '<button type="button" data-netmode="ip" aria-pressed="false">IP address</button></div>' +
        '<div data-netsection="website">' + PANELS.website.render() + "</div>" +
        '<div data-netsection="ip" hidden>' + PANELS.ip.render() + "</div>"
      );
    },
    bind: function (root) {
      PANELS.website.bind(root);
      PANELS.ip.bind(root);
      all(root, "[data-netmode]").forEach(function (button) {
        button.onclick = function () {
          all(root, "[data-netmode]").forEach(function (b) { b.setAttribute("aria-pressed", b === button ? "true" : "false"); });
          all(root, "[data-netsection]").forEach(function (section) { section.hidden = section.dataset.netsection !== button.dataset.netmode; });
        };
      });
    },
  };

  // -------------------------------------------------------------------------
  // 12. More Tools (Threat Intel, Evidence and platform launchers)
  // -------------------------------------------------------------------------
  PANELS.more = {
    title: "More Tools",
    footer: "Existing modules remain available. Nothing is hidden, only grouped.",
    render: function () {
      return (
        '<h2>More Tools</h2><p class="v4-lead">Threat intelligence, digital evidence and the rest of the platform.</p>' +
        '<div class="v4-row" style="flex-wrap:wrap;gap:8px">' +
        '<button type="button" class="v4-tool" data-more="threat_intel" style="flex:1;min-width:170px">Threat Intelligence<br><span style="font-weight:400;font-size:10.5px">Existing hash reports only</span></button>' +
        '<button type="button" class="v4-tool" data-more="evidence" style="flex:1;min-width:170px">Digital Evidence<br><span style="font-weight:400;font-size:10.5px">Evidence, custody and exports</span></button>' +
        "</div>" +
        '<h3>Open in the platform</h3><div class="v4-row" style="flex-wrap:wrap;gap:8px" id="v4MoreViews">' +
        '<button type="button" class="v4-btn" data-view="evidence">Evidence explorer</button>' +
        '<button type="button" class="v4-btn" data-view="reports">Reports</button>' +
        '<button type="button" class="v4-btn" data-view="api_keys">API keys</button>' +
        '<button type="button" class="v4-btn" data-view="integrations">Integrations</button>' +
        '<button type="button" class="v4-btn" data-view="settings">Settings</button>' +
        '<button type="button" class="v4-btn" data-view="map_legacy">Legacy network MAP</button>' +
        "</div>" +
        '<h3>API Keys &amp; Map Providers</h3>' +
        '<div class="v4-card"><div id="v45ProviderStatusList" class="v4-note">Checking provider status…</div>' +
        '<div class="v4-note" style="margin-top:8px">Env templates (keep secrets server-side; never commit keys):<br>' +
        '<span class="v4-mono">SNMK_SATELLITE_TILES_URL=https://api.maptiler.com/tiles/satellite-v2/{z}/{x}/{y}.jpg?key=YOUR_KEY</span><br>' +
        '<span class="v4-mono">SNMK_TERRAIN_TILES_URL=</span> · <span class="v4-mono">SNMK_GEOCODER_URL=</span> · <span class="v4-mono">IP2LOCATION_API_KEY=</span></div>' +
        '<div class="v4-row" style="margin-top:8px;gap:6px">' +
        '<button type="button" class="v4-btn primary" id="v45ProvRefresh">Refresh Status</button>' +
        '<button type="button" class="v4-btn" data-view="api_keys">Manage API Keys</button>' +
        '<button type="button" class="v4-btn" data-view="integrations">Integrations Vault</button>' +
        '</div></div>' +
        '<div id="v4MoreHost"></div>'
      );
    },
    bind: function (root) {
      var host = el(root, "#v4MoreHost");
      function open(key) {
        var panel = PANELS[key];
        if (!panel || !host) return;
        host.innerHTML = '<div class="v4-row" style="justify-content:space-between"><h3 style="margin:0">' + esc(panel.title) + '</h3><button type="button" class="v4-btn" id="v4MoreBack">Back to tools</button></div><div id="v4MoreInner"></div>';
        var inner = el(host, "#v4MoreInner");
        inner.innerHTML = panel.render();
        if (panel.bind) panel.bind(inner);
        el(host, "#v4MoreBack").onclick = function () { host.innerHTML = ""; };
        host.scrollIntoView({ block: "start" });
      }
      NS.openMoreTool = open;
      all(root, "[data-more]").forEach(function (button) { button.onclick = function () { open(button.dataset.more); }; });
      var loadProvStatus = async function () {
        var box = el(root, "#v45ProviderStatusList");
        if (!box) return;
        try {
          var data = await api("/api/map/providers");
          var list = data.providers || [];
          box.innerHTML = list.map(function (p) {
            var st = String(p.state || "DISABLED").toUpperCase();
            var cls = st === "CONFIGURED" || st === "CONNECTED" ? "reported" : st === "AUTHENTICATION_FAILED" ? "revoked" : "";
            return '<div class="v45-device-item"><div><b>' + esc(p.name) + '</b> <span class="v45-fresh-pill ' + cls + '">' + esc(st) + '</span>' +
              (p.reason ? '<br><span class="v4-note">' + esc(p.reason) + "</span>" : "") + "</div></div>";
          }).join("") || '<div class="v4-note">No providers returned.</div>';
        } catch (err) {
          box.textContent = "Provider status unavailable.";
        }
      };
      var provRef = el(root, "#v45ProvRefresh");
      if (provRef) provRef.onclick = loadProvStatus;
      root._loadProvStatus = loadProvStatus;
      all(root, "[data-view]").forEach(function (button) {
        button.onclick = function () { if (typeof window.navToView === "function") window.navToView(button.dataset.view); };
      });
    },
    shown: function () {
      var host = document.getElementById("v4Panel-more");
      if (host && typeof host._loadProvStatus === "function") host._loadProvStatus();
    },
  };

  NS.copyResult = function () {
    if (!S.lastResult) { NS.toast("No result to copy yet"); return; }
    var text = JSON.stringify(S.lastResult, null, 2);
    (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Latest result copied as JSON"); }, function () { NS.toast("Clipboard unavailable"); });
  };
})(window.SNMKV4);

// Mount on the normal dashboard only. Standalone inspectors do not need this module.
(function () {
  function setup() {
    var grid = document.querySelector("#viewDashboard .swa-soc-kpi-grid");
    if (!grid || document.getElementById("snmk46")) return;
    var panel = document.createElement("details");
    panel.id = "snmk46";
    panel.innerHTML = '<summary>Integration dashboard <span>Provider status · MAP health · Offline tools</span></summary><div class="ops-body">Open to load local status.</div>';
    grid.after(panel);
    panel.ontoggle = async function () {
      if (!panel.open || panel.dataset.loaded) return;
      panel.dataset.loaded = "1";
      var body = panel.querySelector(".ops-body");
      body.textContent = "Loading dashboard…";
      try {
        var dashboard = await import("./integration-dashboard.js");
        dashboard.mount(panel, body, window.SNMKV4.util);
      } catch (error) {
        delete panel.dataset.loaded;
        body.textContent = "Dashboard unavailable. Close and reopen to retry.";
      }
    };
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", setup, { once: true });
  else setup();
})();
