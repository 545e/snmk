/* SNMK V4 MAP inspectors. Primary navigation: Mobile Number, Email,
   My Location, Wi-Fi & ISP, Shared Location, Network Geolocation,
   File Forensics and More Tools (Threat Intel, Evidence and launchers). */
(function (NS) {
  "use strict";

  var U = NS.util;
  var S = NS.state;
  var esc = U.esc;
  var api = U.api;
  var badge = U.stateBadge;
  var kv = U.kv;
  var PANELS = (NS.panels = NS.panels || {});
  NS.panelOrder = ["phone", "email", "location", "wifi", "shared", "network", "file", "more"];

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
        '<button type="button" class="v4-btn primary" id="v4LocMine">Use My Location</button> ' +
        '<button type="button" class="v4-btn" id="v4LocClear">Clear location</button>' +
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
      var tokens = {
        color: "#FF8A3D",
        weight: 2,
        fillColor: "#FF8A3D",
        fillOpacity: 0.95,
        radius: 7,
      };
      var current = null;
      var accuracyCircle = null;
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
      function plot(latlng, label, accuracy, kind) {
        if (!S.map) return;
        if (current) S.map.removeLayer(current);
        if (accuracyCircle) S.map.removeLayer(accuracyCircle);
        var color = NS.util.MARKER_STYLES[kind || "unverified"].color;
        current = window.L.circleMarker(latlng, Object.assign({}, tokens, { color: color, fillColor: color })).addTo(S.markers);
        current.bindPopup(esc(label));
        if (accuracy) accuracyCircle = window.L.circle(latlng, { radius: accuracy, color: color, weight: 1, fillOpacity: 0.08 }).addTo(S.markers);
        S.map.setView(latlng, Math.max(S.map.getZoom(), 13));
      }
      el(root, "#v4LocMine").onclick = function () {
        var out = el(root, "#v4LocMineOut");
        if (!window.isSecureContext || !navigator.geolocation) {
          out.innerHTML = '<div class="v4-error">Device location requires HTTPS or localhost and a supported browser.</div>';
          return;
        }
        out.innerHTML = '<div class="v4-note">Waiting for a one-time reading…</div>';
        navigator.geolocation.getCurrentPosition(
          function (position) {
            var c = position.coords;
            var latlng = [c.latitude, c.longitude];
            plot(latlng, "My device location", c.accuracy, "my_location");
            summary([
              ["Latitude", c.latitude.toFixed(6)],
              ["Longitude", c.longitude.toFixed(6)],
              ["Accuracy", "± " + Math.round(c.accuracy) + " m"],
              ["Altitude", c.altitude === null ? "Unavailable" : c.altitude + " m"],
              ["Heading", c.heading === null ? "Unavailable" : c.heading + "°"],
              ["Acquired", new Date(position.timestamp).toISOString()],
              ["Source", "browser device location (one-shot)"],
              ["Status", c.accuracy > 1000 ? "low accuracy" : "available"],
              ["Verification", c.accuracy > 1000 ? "Low accuracy" : "Device-reported"],
            ]);
            out.innerHTML = '<div class="v4-card">' + badge(c.accuracy > 1000 ? "warning" : "available") + " Reading received. Accuracy ±" + Math.round(c.accuracy) + " m.</div>";
          },
          function (error) {
            var messages = { 1: "Permission denied. Allow location in site settings or use shared coordinates.", 2: "Location unavailable. Check Windows location settings.", 3: "Timed out. Try again or enter coordinates." };
            out.innerHTML = '<div class="v4-error">' + esc(messages[error.code] || "Location failed") + "</div>";
          },
          { enableHighAccuracy: true, timeout: 15000, maximumAge: 0 }
        );
      };
      el(root, "#v4LocClear").onclick = function () {
        if (current) { S.map.removeLayer(current); current = null; }
        if (accuracyCircle) { S.map.removeLayer(accuracyCircle); accuracyCircle = null; }
        setHtml(root, "#v4LocSummary", '<div class="v4-empty">No location selected.</div>');
        setHtml(root, "#v4LocMineOut", "");
      };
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
        plot([parsed.lat, parsed.lng], "Shared coordinates (user-supplied)", 0, "unverified");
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
        var rows = [];
        try { rows = JSON.parse(sessionStorage.getItem("snmk_v4_notes") || "[]"); } catch (e) { rows = []; }
        rows.unshift({ latitude: parsed.lat, longitude: parsed.lng, note: note, at: new Date().toISOString(), case_id: S.caseId || "" });
        try { sessionStorage.setItem("snmk_v4_notes", JSON.stringify(rows.slice(0, 40))); } catch (e) { /* storage may be full */ }
        setText(root, "#v4CoordNoteOut", "Note kept in this session · " + rows.length + " total.");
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
  PANELS.phone = {
    title: "Mobile Number",
    footer: "Numbering-plan metadata only. No subscriber, owner or current location.",
    render: function () {
      return (
        '<h2>Mobile Number</h2><p class="v4-lead">Validate an international number against numbering-plan metadata.</p>' +
        '<div class="v4-field"><label for="v4PhoneRegion">Country</label><select id="v4PhoneRegion"><option value="IN">India (+91)</option></select></div>' +
        '<div class="v4-field"><label for="v4PhoneNumber">Number</label><input id="v4PhoneNumber" type="tel" inputmode="tel" maxlength="40" autocomplete="off" placeholder="+91 98765 43210 or local number" /></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4PhoneGo">Check Number</button><button type="button" class="v4-btn" id="v4PhoneCopy">Copy Result</button><button type="button" class="v4-btn" id="v4PhoneClear">Clear</button></div>' +
        '<div id="v4PhoneOut" aria-live="polite"></div>' +
        '<div class="v4-note">A phone number alone cannot establish identity, home address, family or device location. Results are masked. Valid formatting does not prove ownership, active service, or current location.</div>' +
        '<div class="v4-details-wrap">' +
        '<details class="v4-details" id="v4PhoneDetails">' +
        '<summary>Technical Details</summary>' +
        '<div id="v4PhoneDetailsOut"></div>' +
        '</details>' +
        '</div>' +
        '<div class="v4-action-footer" id="v4PhoneFooter">' +
        '<div id="v4PhoneFooterEvidence"></div>' +
        '</div>'
      );
    },
    bind: function (root) {
      var regionsLoaded = false;
      el(root, "#v4PhoneGo").onclick = async function () {
        var number = el(root, "#v4PhoneNumber").value.trim();
        if (!number) return;
        busy(el(root, "#v4PhoneGo"), true);
        try {
          var env = await api("/api/map/phone/validate", { body: { number: number, region: el(root, "#v4PhoneRegion").value } });
          remember(env);
          var d = env.data || {};
          var rows = [
            ["Status", d.status],
            ["Validity", d.valid ? "valid number" : "not a valid number"],
            ["Possible", d.possible ? "yes" : "no"],
            ["Country", d.country],
            ["Region", d.region],
            ["Number type", d.kind],
            ["Original carrier", d.carrier || "Unavailable"],
            ["Numbering area", d.area || "Unavailable"],
            ["Possible time zones", d.zones || "Unavailable"],
            ["Calling code", d.calling_code],
            ["Metadata version", d.version],
            ["Source", "phonenumbers metadata"],
          ];
          var rowsHtml = rows.filter(function (r) { return r[1]; }).map(function (r) { return "<dt>" + esc(r[0]) + "</dt><dd>" + esc(r[1]) + "</dd>"; }).join("");
          // Compact summary head (input controls stay visible above)
          var head =
            '<div class="v4-result-head">' +
            '<span class="v4-result-label">Mobile Number / Results</span>' +
            '<b class="v4-result-value">' + esc(d.masked || "Masked") + "</b>" +
            "</div>";
          setHtml(root, "#v4PhoneOut", head + resultCard(env, '<dl class="v4-kv">' + rowsHtml + "</dl>"));
          // Expandable technical details (masked, raw metadata)
          var detailEl = el(root, "#v4PhoneDetailsOut");
          if (detailEl) {
            var metaRows = [
              ["International (masked)", d.international],
              ["National (masked)", d.national],
              ["Masked number", d.masked],
              ["Checked", d.checked],
            ];
            var metaHtml = metaRows.filter(function (r) { return r[1]; }).map(function (r) { return "<dt>" + esc(r[0]) + "</dt><dd>" + esc(r[1]) + "</dd>"; }).join("");
            detailEl.innerHTML = metaHtml ? '<dl class="v4-kv v4-kv-compact">' + metaHtml + "</dl>" : '<div class="v4-empty">No technical metadata available.</div>';
          }
          // Fixed action footer: evidence actions
          var footerEvidence = el(root, "#v4PhoneFooterEvidence");
          if (footerEvidence) {
            footerEvidence.innerHTML = '<button type="button" class="v4-btn" id="v4PhoneSaveEvidence">Save to Evidence</button>';
            el(root, "#v4PhoneSaveEvidence").onclick = function () {
              var env2 = S.lastResult;
              if (!env2 || env2.module !== "phone") { NS.toast("Analyze a number first"); return; }
              try {
                var drafts = JSON.parse(sessionStorage.getItem("snmk_v4_drafts") || "[]");
              } catch (e) { drafts = []; }
              drafts.unshift({ result: env2.data, module: "phone", at: new Date().toISOString() });
              try { sessionStorage.setItem("snmk_v4_drafts", JSON.stringify(drafts.slice(0, 40))); } catch (e) { /* storage may be full */ }
              NS.toast("Added to evidence drafts. Open Evidence to save to a case.");
            };
          }
        } catch (error) {
          showError(root, "#v4PhoneOut", error);
        } finally {
          busy(el(root, "#v4PhoneGo"), false);
        }
      };
      el(root, "#v4PhoneCopy").onclick = function () {
        var env = S.lastResult;
        if (!env || env.module !== "phone") { NS.toast("Analyze a number first"); return; }
        var text = JSON.stringify(env.data || {}, null, 2);
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Masked result copied"); }, function () { NS.toast("Clipboard unavailable"); });
      };
      el(root, "#v4PhoneClear").onclick = function () {
        el(root, "#v4PhoneNumber").value = "";
        setHtml(root, "#v4PhoneOut", "");
        var detailEl = el(root, "#v4PhoneDetailsOut");
        if (detailEl) detailEl.innerHTML = "";
        var footerEvidence = el(root, "#v4PhoneFooterEvidence");
        if (footerEvidence) footerEvidence.innerHTML = "";
      };
      if (!regionsLoaded) {
        regionsLoaded = true;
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
      }
    },
  };

  // -------------------------------------------------------------------------
  // 3. Email
  // -------------------------------------------------------------------------
  PANELS.email = {
    title: "Email",
    footer: "Syntax only. No test message is sent and no mailbox is contacted.",
    render: function () {
      return (
        '<h2>Email</h2><p class="v4-lead">Syntax, domain normalization and mail-routing status.</p>' +
        '<div class="v4-field"><label for="v4EmailAddress">Address</label><input id="v4EmailAddress" type="email" maxlength="320" autocomplete="off" placeholder="user@example.com" /></div>' +
        '<div class="v4-field"><label for="v4DkimSelector">DKIM selector (optional, checked only with approved DNS access)</label><input id="v4DkimSelector" maxlength="63" placeholder="selector" /></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4EmailGo">Analyze email</button><button type="button" class="v4-btn" id="v4EmailClear">Clear</button></div>' +
        '<div id="v4EmailOut" aria-live="polite"></div>' +
        '<div class="v4-note">Mailbox existence and ownership are never inferred from syntax.</div>'
      );
    },
    bind: function (root) {
      el(root, "#v4EmailGo").onclick = async function () {
        var address = el(root, "#v4EmailAddress").value.trim();
        if (!address) return;
        busy(el(root, "#v4EmailGo"), true);
        try {
          // Reuse the pre-existing compatibility route; wrap its payload in
          // the V4 display envelope on the client.
          var d = await api("/api/map/email/validate", { body: { address: address } });
          var env = {
            module: "email",
            source: "local syntax validation",
            collected_at_utc: new Date().toISOString(),
            verification: "syntax only",
            confidence_basis: "email-validator",
            precision: "domain",
            privacy_class: "personal-data",
            warnings: ["Mailbox existence and ownership are not checked."],
            data: d,
          };
          remember(env);
          var routing =
            '<div class="v4-card"><h3 style="margin-top:0">Mail routing</h3>' +
            '<div class="v4-timeline"><ul class="v4-timeline">' +
            "<li><b>Sender</b>local input, masked " + esc(d.masked || "") + "</li>" +
            "<li><b>Domain</b>" + esc(d.domain || "") + " · " + esc(d.ascii || "") + " · " + (d.international ? "SMTPUTF8 required" : "ASCII only") + "</li>" +
            "<li><b>MX records</b>" + badge("unavailable") + " not queried in this build</li>" +
            "<li><b>SPF / DMARC / DKIM</b>" + badge("unavailable") + " requires approved DNS access</li>" +
            "<li><b>Mailbox</b>" + badge("unavailable") + " existence and ownership unknown</li>" +
            "</ul></div></div>";
          setHtml(root, "#v4EmailOut", resultCard(env, routing));
        } catch (error) {
          showError(root, "#v4EmailOut", error);
        } finally {
          busy(el(root, "#v4EmailGo"), false);
        }
      };
      el(root, "#v4EmailClear").onclick = function () {
        el(root, "#v4EmailAddress").value = "";
        setHtml(root, "#v4EmailOut", "");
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

      function maxBytes() {
        var mb = (S.capabilities && S.capabilities.max_upload_mb) || 25;
        setText(root, "#v4MaxMb", mb);
        return mb * 1024 * 1024;
      }
      maxBytes();

      function pick(file) {
        if (!file) return;
        if (file.size > maxBytes()) {
          setHtml(root, "#v4FileStatus", '<div class="v4-error">That file is larger than the configured limit.</div>');
          return;
        }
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
        '<div class="v4-row"><button type="button" class="v4-btn primary" id="v4WifiGo">Collect connection information</button><button type="button" class="v4-btn" id="v4WifiCopy">Copy</button></div>' +
        '<div id="v4WifiOut" aria-live="polite"><div class="v4-empty">Nothing collected yet. Information is read once, only when you ask.</div></div>' +
        '<div class="v4-note">No Wi-Fi password is read, no neighbouring device is tracked, and an ISP region is never presented as a person\'s location.</div>'
      );
    },
    bind: function (root) {
      var last = null;
      function section(title, source, state, rows) {
        return '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>' + esc(title) + "</b>" + badge(state) + "</div>" +
          '<div class="v4-mono" style="color:var(--v4-text-2);margin:4px 0">' + esc(source) + "</div>" + kv(rows) + "</div>";
      }
      function rowsOf(obj) {
        return flatten(obj).filter(function (row) { return row[1] !== "" && row[1] !== null; }).slice(0, 40);
      }
      el(root, "#v4WifiGo").onclick = async function () {
        busy(el(root, "#v4WifiGo"), true);
        try {
        setHtml(root, "#v4WifiOut", '<div class="v4-note">Reading local posture and public network metadata…</div>');
        var settled = await Promise.allSettled([
          api("/api/network/local-info"),
          api("/api/network/public-ip"),
          api("/api/network/wifi"),
        ]);
        var local = settled[0].status === "fulfilled" ? settled[0].value : null;
        var pub = settled[1].status === "fulfilled" ? settled[1].value : null;
        var wifi = settled[2].status === "fulfilled" ? settled[2].value : null;
        var publicIp = pub && (pub.ip || pub.public_ip || (pub.data && pub.data.ip));
        var intel = null;
        if (publicIp) {
          // External ISP/ASN/GeoIP lookups can be slow; bound them so the panel
          // always finishes with partial, honest results instead of hanging.
          var controller = new AbortController();
          var timer = setTimeout(function () { controller.abort(); }, 8000);
          try { intel = await api("/api/network/ip-intelligence?ip=" + encodeURIComponent(publicIp), { signal: controller.signal }); }
          catch (error) { intel = { error: error && error.name === "AbortError" ? "timed out after 8 seconds" : (error && error.message ? error.message : "Unavailable") }; }
          finally { clearTimeout(timer); }
        }
        last = { local: local, public: pub, wifi: wifi, intelligence: intel, at: new Date().toISOString() };
        var html = "";
        html += local && local.posture
          ? section("Device and local network", "fastapi server host · local posture", "available", rowsOf(local.posture))
          : '<div class="v4-warning">Local posture unavailable' + (settled[0].status === "rejected" ? ": " + esc(settled[0].reason && settled[0].reason.message) : "") + "</div>";
        html += wifi && wifi.success && wifi.wifi
          ? section("Wi-Fi link", "host wireless interface", "available", rowsOf(wifi.wifi))
          : '<div class="v4-card"><div class="v4-row" style="justify-content:space-between"><b>Wi-Fi link</b>' + badge("unavailable") + '</div><div class="v4-note">' + esc((wifi && (wifi.message || wifi.detail)) || "No active Wi-Fi interface was detected on the server host.") + "</div></div>";
        html += pub
          ? section("Public address", "internet service provider vantage point", "available", rowsOf(pub))
          : '<div class="v4-warning">Public address unavailable' + (settled[1].status === "rejected" ? ": " + esc(settled[1].reason && settled[1].reason.message) : "") + "</div>";
        if (intel && !intel.error) {
          html += section("ISP, ASN and approximate region", "network metadata provider (approximate)", "approximate", [].concat(rowsOf(intel.isp || {}), rowsOf(intel.bgp || {}), rowsOf(intel.geolocation || {})));
          var geo = intel.geolocation || {};
          if (geo.latitude !== undefined && geo.longitude !== undefined) {
            var ispRadiusM = geo.accuracy_radius_km ? Number(geo.accuracy_radius_km) * 1000 : null;
            NS.addMarker("approximate", [Number(geo.latitude), Number(geo.longitude)], "ISP region · " + ((intel.isp && (intel.isp.org || intel.isp.isp)) || "Network infrastructure"), ispRadiusM, {
              replace_key: "wifi_isp_region",
              source_type: "isp_geolocation",
              source_provider: (intel.isp && (intel.isp.isp || intel.isp.org)) || "Network metadata provider",
              geographic_precision: "ISP / region (approximate)",
              verification_status: "Approximate network region",
              confidence_description: geo.accuracy_radius_km ? "Provider-supplied radius ±" + geo.accuracy_radius_km + " km" : "No accuracy radius supplied",
              inspector_tab: "wifi",
              layer_key: "isp",
              limitations: "Shows the ISP's registered/routed region — NOT the router's physical address or device GPS.",
            });
          }
        } else if (intel && intel.error) {
          html += '<div class="v4-warning">ISP metadata unavailable: ' + esc(intel.error) + "</div>";
        }
        html += '<div class="v4-note">Collected ' + esc(last.at) + ". Values describe the server\'s network path, not the location of any person.</div>";
        setHtml(root, "#v4WifiOut", html);
        } finally {
          busy(el(root, "#v4WifiGo"), false);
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
        '<div id="v4ShOut" aria-live="polite"></div>' +
        '<div class="v4-field"><label for="v4ShNote">Case note (kept in this browser until saved)</label><textarea id="v4ShNote" maxlength="2000"></textarea></div>' +
        '<div class="v4-row"><button type="button" class="v4-btn" id="v4ShSaveNote">Add note</button><span class="v4-note" id="v4ShNoteOut" style="margin:0;border:0;padding:0"></span></div>' +
        '<div class="v4-note">Shared coordinates are not live tracking. No invitation is sent and nothing is collected without explicit permission.</div>'
      );
    },
    bind: function (root) {
      function read() {
        var combined = el(root, "#v4ShCombined").value;
        if (combined.trim()) return U.parseCoordinates(combined);
        var lat = el(root, "#v4ShLat").value;
        var lon = el(root, "#v4ShLon").value;
        if (lat === "" || lon === "") return null;
        return U.parseCoordinates(lat + ", " + lon);
      }
      el(root, "#v4ShPreview").onclick = function () {
        var parsed = read();
        if (!parsed) { setHtml(root, "#v4ShOut", '<div class="v4-error">Invalid coordinates. Use decimal pairs or DMS; latitude −90…90, longitude −180…180.</div>'); return; }
        setHtml(root, "#v4ShOut", '<div class="v4-card">' + badge("available") + kv([["Latitude", parsed.lat], ["Longitude", parsed.lng], ["CRS", "WGS84 (EPSG:4326)"], ["Source", "user-supplied"], ["Verification", "unverified"]]) + "</div>");
      };
      el(root, "#v4ShPlot").onclick = function () {
        var parsed = read();
        if (!parsed) { setHtml(root, "#v4ShOut", '<div class="v4-error">Nothing to plot: coordinates are invalid.</div>'); return; }
        NS.addMarker("unverified", [parsed.lat, parsed.lng], "Shared coordinates (user-supplied)", null, {
          replace_key: "shared_" + parsed.lat.toFixed(5) + "_" + parsed.lng.toFixed(5),
          source_type: "user_shared",
          source_provider: "Manual / authorized input",
          geographic_precision: "user-supplied coordinates",
          verification_status: "Unverified supplied coordinates",
          inspector_tab: "shared",
          layer_key: "shared",
          limitations: "Manually entered or shared coordinates require independent verification before treating as evidence.",
        });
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
        var rows = [];
        try { rows = JSON.parse(sessionStorage.getItem("snmk_v4_notes") || "[]"); } catch (e) { rows = []; }
        rows.unshift({ latitude: parsed.lat, longitude: parsed.lng, note: note, at: new Date().toISOString(), case_id: S.caseId || "" });
        try { sessionStorage.setItem("snmk_v4_notes", JSON.stringify(rows.slice(0, 40))); } catch (e) { /* storage may be full */ }
        setText(root, "#v4ShNoteOut", "Note kept in this session · " + rows.length + " total.");
      };
    },
  };

  // -------------------------------------------------------------------------
  // 11. Network Geolocation (website record + IP classification)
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
      all(root, "[data-view]").forEach(function (button) {
        button.onclick = function () { if (typeof window.navToView === "function") window.navToView(button.dataset.view); };
      });
    },
  };

  NS.copyResult = function () {
    if (!S.lastResult) { NS.toast("No result to copy yet"); return; }
    var text = JSON.stringify(S.lastResult, null, 2);
    (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { NS.toast("Latest result copied as JSON"); }, function () { NS.toast("Clipboard unavailable"); });
  };
})(window.SNMKV4);
