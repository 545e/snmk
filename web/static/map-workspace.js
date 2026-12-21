const css = document.createElement("link");
css.rel = "stylesheet";
css.href = "/static/map-workspace.css?v=5";
document.head.append(css);
const paths = [
  "M3 4l4-1 3 6-3 2q2 4 6 6l2-3 6 3-1 4C11 22 2 13 3 4Z",
  "M2 4h20v16H2z M2 5l10 8L22 5",
  "M12 22S4 14 4 9a8 8 0 1 1 16 0q0 5-8 13 M15 9a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  "M2 10L22 2l-4 20-7-6-4 3v-6zm5 3L22 2",
  "M2 7l10-5 10 5-10 5z M2 12l10 5 10-5M2 17l10 5 10-5",
  "M3 6a9 4 0 1 0 18 0 9 4 0 1 0-18 0 M3 6v12a9 4 0 0 0 18 0V6M3 12a9 4 0 0 0 18 0",
  "M2 5l6-3 8 3 6-3v17l-6 3-8-3-6 3zM8 2v17M16 5v17",
  "M12 2l9 4v6q0 6-9 10-9-4-9-10V6z M8 12l3 3 5-6",
  "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6",
  "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3",
  "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0 M7 12l3 3 7-7",
  "M5 22V3q4-2 8 0t7 0v11q-3 2-7 0t-8 0",
  "M6 2h12v20H6zM11 19h2",
  "M7 3q-8 6 0 12M17 3q8 6 0 12M9 6q-4 3 0 6M15 6q4 3 0 6M8 22l4-13 4 13M10 17h4",
  "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 3",
];
const icon = (i) =>
  `<svg aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" fill="none"><path d="${paths[i]}"/></svg>`;
const tabs = [
  "Mobile Number",
  "Email",
  "GPS Location",
  "Telegram",
  "OSINT Information",
  "Breach Exposure",
  "Network Geolocation",
  "Coordinates",
  "Authorized Contacts",
  "Network Overview",
  "Reports & Export",
  "Settings",
];
const metrics = [
  "Pattern status",
  "Country",
  "Number type",
  "Original carrier",
  "Numbering area",
  "Possible time zone",
];
let dispose = () => {};
export function mount(view, legacy, network) {
  dispose();
  let root = document.createElement("section");
  root.id = "snmkMap";
  view.prepend(root);
  const $ = (s) => root.querySelector(s);
  const all = (s) => [...root.querySelectorAll(s)];
  const nav = (t, i) =>
    `<button data-mode="${i}" aria-pressed="false">${i < 6 ? icon(i) : ""}${t}</button>`;
  const navGroup = (label, indexes) =>
    '<section class="smNavGroup"><h2>' + label + '</h2>' + indexes.map((i) => nav(tabs[i], i)).join("") + '</section>';
  root.innerHTML = `<header>${icon(6)}<h1>SNMK MAP</h1><small>Local tools</small></header><nav aria-label="MAP tools">${tabs.map(nav).slice(0, 6).join("")}<details><summary>More</summary><div class="smMoreMenu">${navGroup("Location", [6, 7])}${navGroup("Authorized tools", [8])}${navGroup("Network and reports", [9, 10, 11])}</div></details></nav><div id="smPanel"></div><p role="status" aria-live="polite"></p>`;
  // Keep contact tools reachable below the network metrics on narrow screens.
  const shortcuts = document.createElement("div");
  shortcuts.setAttribute("role", "group");
  shortcuts.setAttribute("aria-label", "MAP shortcuts");
  shortcuts.style.display = "flex";
  shortcuts.style.flexWrap = "wrap";
  shortcuts.style.gap = "8px";
  shortcuts.style.margin = "8px 0";
  for (const [index, label] of [[0, "Phone"], [1, "Email"], [2, "My Location"], [7, "Shared Coordinates"]]) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-secondary";
    button.textContent = label;
    button.onclick = () => {
      change(index);
      panel.querySelector("input, button.primary")?.focus({ preventScroll: true });
      (integrated ? shortcuts : root).scrollIntoView({ block: "nearest" });
    };
    shortcuts.append(button);
  }
  const strip = legacy.querySelector(".map-tab-btn")?.parentElement;
  const networkMap = legacy.querySelector("#mapLeafletContainer");
  const overview = networkMap?.closest("#tabPane_overview");
  const grid = overview?.firstElementChild;
  const side = grid?.children[1];
  const integrated = !!side && typeof window.initMapLeaflet === "function";
  let pointLayer, home, clearButton;
  function clearPoint() {
    if (!pointLayer) return;
    pointLayer.remove();
    clearButton?.remove();
    pointLayer = null;
    networkMap.snmkLeaflet?.setView(home.center, home.zoom, { animate: false });
    home = null;
  }
  if (integrated) {
    shortcuts.className = "snmk-map-actions";
    grid.classList.add("snmk-map-layout");
    overview.prepend(shortcuts);
    for (const [i, button] of [...shortcuts.children].entries()) {
      button.insertAdjacentHTML("afterbegin", icon([0, 1, 2, 6][i]));
      button.dataset.tool = [0, 1, 2, 7][i];
    }
    const title = document.createElement("strong");
    title.textContent = "Location workspace";
    shortcuts.prepend(title);
  }
  else if (networkMap) networkMap.before(shortcuts);
  else if (strip && strip !== legacy) strip.before(shortcuts);
  else legacy.prepend(shortcuts);
  const panel = $("#smPanel");
  const status = (t) => ($("[role=status]").textContent = t);
  let mode = -1,
    generation = 0,
    abort,
    leaf,
    cleanup = () => {};
  const reset = () => {
    generation++;
    abort?.abort();
    abort = new AbortController();
    status("");
  };
  // Keep complete URL literals visible to core.api_dependency_map.
  const endpoints = {
    regions: (opts) => window.apiFetch("/api/phone/workspace/regions", opts),
    mobile: (opts) => window.apiFetch("/api/phone/workspace/mobile", opts),
    email: (opts) => window.apiFetch("/api/phone/workspace/email", opts),
    public: (opts) => window.apiFetch("/api/phone/workspace/public", opts),
    catalogue: (opts) =>
      window.apiFetch("/api/phone/workspace/catalogue", opts),
    status: (opts) => window.apiFetch("/api/phone/workspace/status", opts),
    "telegram/test": (opts) =>
      window.apiFetch("/api/phone/workspace/telegram/test", opts),
    "telegram/private/start": (opts) =>
      window.apiFetch("/api/phone/workspace/telegram/private/start", opts),
    "telegram/private/confirm": (opts) =>
      window.apiFetch("/api/phone/workspace/telegram/private/confirm", opts),
    "telegram/private/refresh": (opts) =>
      window.apiFetch("/api/phone/workspace/telegram/private/refresh", opts),
    "telegram/private/unlink": (opts) =>
      window.apiFetch("/api/phone/workspace/telegram/private/unlink", opts),
    "telegram/private/contact": (opts) =>
      window.apiFetch("/api/phone/workspace/telegram/private/contact", opts),
    "telegram/private/location": (opts) =>
      window.apiFetch("/api/phone/workspace/telegram/private/location", opts),
  };
  async function api(path, data) {
    const n = generation;
    status("Loading…");
    try {
      const res = await endpoints[path]({
        method: data ? "POST" : "GET",
        headers: { "Content-Type": "application/json", "X-SNMK-Map": "1" },
        body: data ? JSON.stringify(data) : undefined,
        signal: abort.signal,
        cache: "no-store",
        retries: 0,
      });
      const result = await res.json();
      if (n !== generation) return;
      status("");
      return result;
    } catch (e) {
      if (n !== generation) return;
      status(
        {
          401: "Sign in to continue.",
          403: "Access denied.",
          422: "Invalid or unsupported input. Check the format.",
          429: "Rate limited. Please try later.",
          503: "Provider disabled. Check Settings.",
        }[e.status] ||
          "Unable to complete request. Check the service and try again.",
      );
    }
  }
  const write = (sel, value) => ($(sel).textContent = value);
  const card = (title, description, content) =>
    `<article><h2>${title}</h2><p>${description}</p>${content}</article>`;
  function exportResult(target, fields) {
    const actions = document.createElement("div");
    actions.className = "smExport";
    for (const format of ["JSON", "Print / PDF"]) {
      const btn = document.createElement("button");
      btn.textContent = format;
      btn.onclick = () => {
        const result = JSON.stringify(fields, null, 2);
        if (format === "JSON") {
          const a = document.createElement("a");
          a.href = URL.createObjectURL(
            new Blob([result], { type: "application/json" }),
          );
          a.download = "snmk-format.json";
          a.click();
          setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        } else {
          const w = window.open("", "_blank");
          if (!w) return status("Allow popups for print preview.");
          w.opener = null;
          const pre = w.document.createElement("pre");
          pre.textContent = "SNMK • Redacted format check\n\n" + result;
          w.document.body.append(pre);
          w.print();
        }
      };
      actions.append(btn);
    }
    $(target).append(actions);
  }
  function contacts() {
    panel.innerHTML = card(
      "Authorized Contacts",
      "Temporary workspace. Only add contacts with permission. Leaving this tab clears all entries.",
      `<form autocomplete="off"><input placeholder="Display name" aria-label="Display name" maxlength="80" required><input type="tel" placeholder="Number" aria-label="Number" maxlength="32" required><label><input type="checkbox" required> Consent confirmed</label><button class="primary">Add contact</button></form><input type="search" aria-label="Filter contacts" placeholder="Filter by name"><section></section>`,
    );
    const [name, tel, consent, filter] = all("input");
    const entries = new Map();
    let editing;
    cleanup = () => entries.clear();
    function render() {
      $("#smPanel section").replaceChildren();
      for (const [key, value] of entries) {
        if (!value.name.toLowerCase().includes(filter.value.toLowerCase()))
          continue;
        const row = document.createElement("div");
        const masked = value.name + " · •••• " + value.tel.slice(-2);
        const label = document.createElement("span");
        label.textContent = masked;
        row.append(label);
        for (const action of ["Reveal", "Edit", "Revoke"]) {
          const button = document.createElement("button");
          button.textContent = action;
          button.onclick = () => {
            if (action === "Reveal") {
              const hide = button.textContent === "Hide";
              button.textContent = hide ? "Reveal" : "Hide";
              label.textContent = hide
                ? masked
                : value.name + " · " + value.tel;
              return;
            }
            if (action === "Edit") {
              name.value = value.name;
              tel.value = value.tel;
              consent.checked = false;
              editing = key;
              $(".primary").textContent = "Save changes";
              name.focus();
              return;
            }
            if (editing === key) {
              $("form").reset();
              editing = undefined;
              $(".primary").textContent = "Add contact";
            }
            entries.delete(key);
            render();
          };
          row.append(button);
        }
        $("#smPanel section").append(row);
      }
    }
    filter.oninput = render;
    $("form").onsubmit = (e) => {
      e.preventDefault();
      if (
        !/^\+?[0-9 ()-]+$/.test(tel.value) ||
        tel.value.replace(/\D/g, "").length < 5 ||
        !name.value.trim()
      )
        return status("Enter a name and number.");
      status("");
      entries.set(editing ?? Symbol(), {
        name: name.value.trim(),
        tel: tel.value,
      });
      editing = undefined;
      $(".primary").textContent = "Add contact";
      $("form").reset();
      filter.value = "";
      render();
    };
  }
  function mobile() {
    panel.innerHTML = `<article><strong>${icon(7)} Local validation</strong><h2>Mobile Number</h2><p id="smPhoneHint">Use the selected country for local numbers, or start with + and the country code.</p><form class="smPhoneForm"><select aria-label="Country"><option value="IN">🇮🇳 India +91</option></select><label class="smPhoneField">Mobile number<input type="tel" inputmode="tel" enterkeyhint="go" placeholder="Enter a mobile number in international format" maxlength="40" aria-label="Mobile number" aria-describedby="smPhoneHint" autocomplete="off" required></label><button class="primary">${icon(8)} Analyze Number</button><button type="reset">Clear</button></form><footer>${icon(9)} Processed on this SNMK server. No external lookup.</footer></article>
<div class="smGrid"><article><h2>Number details <small id="smState">Not checked</small></h2><div class="smMetrics">${metrics.map((m, i) => `<div><i>${icon([10, 11, 12, 13, 4, 14][i])}</i><div><label>${m}</label><b>—</b></div></div>`).join("")}</div><footer>Source: Local numbering metadata</footer><p id="smInfo"></p></article>
<article class="smPrivacy"><h2>Location privacy</h2><img src="/static/map-privacy.webp" alt=""><h2>Location unknown</h2><p>A phone number cannot reveal a device’s current location.</p><button data-mode="2">Open GPS Location　→</button></article></div>`;
    const country = $("select"),
      input = $("input"),
      form = $("form");
    const names = new Intl.DisplayNames(["en"], { type: "region" });
    api("regions").then((data) => {
      if (!data) return;
      const selected = country.value;
      country.replaceChildren(
        ...Object.entries(data)
          .sort(([a], [b]) => names.of(a).localeCompare(names.of(b)))
          .map(
            ([code, prefix]) =>
              new Option(
                [...code]
                  .map((c) => String.fromCodePoint(c.charCodeAt(0) + 127397))
                  .join("") +
                  " " +
                  names.of(code) +
                  " +" +
                  prefix,
                code,
              ),
          ),
      );
      country.value = selected;
      country.querySelector("[value=IN]").defaultSelected = true;
      country.value = selected;
    });
    function clear() {
      reset();
      $(".smExport")?.remove();
      all(".smMetrics b").forEach((b) => (b.textContent = "—"));
      write("#smState", "Not checked");
      write("#smInfo", "");
    }
    input.oninput = () => {
      input.setCustomValidity("");
      clear();
    };
    country.onchange = clear;
    form.onreset = () => {
      clear();
      input.setCustomValidity("");
      country.value = "IN";
      input.focus();
    };
    form.onsubmit = async (e) => {
      e.preventDefault();
      clear();
      const number = input.value.trim();
      if (!/\d/.test(number)) {
        input.setCustomValidity("Enter a mobile number containing digits.");
        input.reportValidity();
        input.focus();
        return;
      }
      const r = await api("mobile", {
        region: country.value,
        number,
      });
      if (!r) return;
      input.value = "";
      write("#smState", r.masked);
      exportResult(".smGrid article", {
        source: "Local numbering metadata",
        status: r.status,
        kind: r.kind,
        checked: r.checked,
      });
      ["status", "country", "kind", "carrier", "area", "zones"].forEach(
        (key, i) =>
          (all(".smMetrics b")[i].textContent = r[key] || "Unavailable"),
      );
      write(
        "#smInfo",
        "v" +
          r.version +
          " · " +
          new Date(r.checked).toLocaleString() +
          " · Original carrier may change with portability. Ownership and reachability not checked.",
      );
    };
  }
  function email() {
    panel.innerHTML =
      card(
        "Email",
        "Check one address on this SNMK server. No email sent.",
        `<form><input aria-label="Email" inputmode="email" required maxlength="320" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="user@example.com"><button class="primary">Analyze Email</button><button type="reset">Clear</button></form><output></output>`,
      ) +
      card(
        "My account email",
        "No verified mailbox is available from this sign-in. A syntax check cannot verify ownership.",
        '<button data-mode="5">Open Breach Exposure</button>',
      );
    const clear = () => {
      reset();
      write("output", "");
    };
    $("input").oninput = $("form").onreset = clear;
    $("form").onsubmit = async (e) => {
      e.preventDefault();
      clear();
      const r = await api("email", { address: $("input").value });
      if (!r) return;
      $("input").value = "";
      write(
        "output",
        `Valid syntax · ${r.masked}\nDomain: ${r.domain} · ASCII: ${r.ascii} · SMTPUTF8: ${r.international ? "Required" : "Not required"}\nMailbox existence, delivery and ownership: Not checked · ${r.checked}`,
      );
      exportResult("output", {
        source: "Local email syntax",
        status: "Valid syntax",
        checked: r.checked,
      });
    };
  }
  function coordinates(manual) {
    panel.innerHTML = card(
      tabs[mode],
      manual
        ? "Enter latitude and longitude shared with you in decimal degrees."
        : "Preview this device only. No location history or automatic sharing.",
      `<form>${manual ? '<input type="number" required min="-90" max="90" step="any" placeholder="Latitude" aria-label="Latitude"><input type="number" required min="-180" max="180" step="any" placeholder="Longitude" aria-label="Longitude">' : ""}<button class="primary">${manual ? "Preview" : "Use My Location"}</button><button type="reset">Clear</button></form><output></output><section><div id="smMap" aria-label="Map preview"></div><div class="smMapTools"><button id="smCopy" hidden>Copy coordinates</button><button id="smTiles">Load street tiles</button></div><p id="smMapNote" aria-live="polite"></p></section>`,
    );
    function renderMap(point, source, accuracy) {
      if (integrated) {
        clearPoint();
        const map = networkMap.snmkLeaflet;
        if (!point || !map) return;
        home = { center: map.getCenter(), zoom: map.getZoom() };
        pointLayer = L.layerGroup().addTo(map);
        const marker = L.circleMarker(point, { radius: 9, weight: 3, color: "#fff",
          fillColor: "#0284c7", fillOpacity: 1 }).bindPopup(source).addTo(pointLayer);
        if (accuracy > 0) L.circle(point, { radius: accuracy, weight: 1 }).addTo(pointLayer);
        map.setView(point, Math.min(13, map.getMaxZoom()), { animate: false });
        marker.openPopup();
        clearButton = document.createElement("button");
        clearButton.className = "btn btn-secondary";
        clearButton.textContent = "Clear marker";
        clearButton.type = "button";
        clearButton.onclick = () => {
          if (mode === 2 || mode === 7) $("form").reset();
          else clearPoint();
        };
        networkMap.before(clearButton);
        return;
      }
      leaf?.remove();
      leaf = null;
      const box = $("#smMap");
      box.replaceChildren();
      const tiles = $("#smTiles");
      tiles.textContent = "Load street tiles";
      if (!window.L || !window.snmkBaseMap) {
        tiles.hidden = true;
        box.classList.add("smWorldFallback");
        write("#smMapNote", "Offline overview only. Interactive controls unavailable.");
        return;
      }
      leaf = window.snmkBaseMap(box, tiles, $("#smMapNote"));
      if (point) {
        leaf.setView(point, 3, { animate: false });
        L.circleMarker(point, { radius: 8, color: "#fff", fillColor: "#008dea", fillOpacity: 1 })
          .bindPopup(source).addTo(leaf);
        if (accuracy > 0) L.circle(point, { radius: accuracy }).addTo(leaf);
      }
    }
    if (integrated) {
      $("#smMap").closest("section").replaceWith($("#smCopy"));
      const hint = document.createElement("p");
      hint.textContent = "Street view shares the viewed area with OpenStreetMap. Choose offline mode to keep the area private.";
      $("form").after(hint);
    }
    if (!integrated) renderMap();
    function empty() {
      reset();
      write("output", "");
      $("#smCopy").hidden = true;
      $("#smCopy").onclick = null;
      renderMap();
    }
    $("form").oninput = () => {
      if (!$("#smCopy").hidden) empty();
    };
    $("form").onreset = empty;
    $("form").onsubmit = (e) => {
      e.preventDefault();
      empty();
      const n = generation;
      function show(
        { latitude, longitude, accuracy, altitude, speed, heading },
        stamp,
      ) {
        if (n !== generation) return;
        status("");
        const point = [latitude, longitude];
        const source = manual
          ? "Manual coordinates"
          : "Browser device location";
        write(
          "output",
          [
            source,
            point.join(", "),
            new Date(stamp).toLocaleString(),
            accuracy != null
              ? "Accuracy ±" + accuracy + " m"
              : "Accuracy unknown",
            altitude != null ? "Altitude " + altitude + " m" : "",
            speed != null ? "Speed " + speed + " m/s" : "",
            heading != null ? "Heading " + heading + "°" : "",
          ]
            .filter(Boolean)
            .join(" · "),
        );
        $("#smCopy").hidden = false;
        renderMap(point, source, accuracy);
        $("#smCopy").onclick = async () => {
          try {
            await navigator.clipboard.writeText(point.join(", "));
            status("Coordinates copied");
          } catch {
            status("Copy unavailable. Select the coordinates manually.");
          }
        };
      }
      if (integrated && networkMap.snmkLeaflet?.getMaxZoom() > 6 &&
          !window.confirm("Display this location on the street map? OpenStreetMap will receive the viewed area. Cancel to keep it private.")) return;
      if (manual) {
        const [a, b] = all("input");
        show(
          { latitude: a.valueAsNumber, longitude: b.valueAsNumber },
          Date.now(),
        );
        return;
      }
      if (!isSecureContext || !navigator.geolocation)
        return status(
          "Device location requires HTTPS or localhost and a supported browser.",
        );
      status("Waiting for browser permission…");
      navigator.geolocation.getCurrentPosition(
        (p) => show(p.coords, p.timestamp),
        (err) => {
          if (n === generation)
            status(
              [
                "Location unavailable",
                "Location blocked. Allow location in site settings and Windows location settings, or enter shared coordinates.",
                "Location unavailable",
                "Location timed out",
              ][err.code],
            );
        },
        { enableHighAccuracy: true, timeout: 20000, maximumAge: 0 },
      );
    };
  }
  function publicSearch() {
    panel.innerHTML = card(
      "OSINT Information",
      "Search a public organization or place. Your query goes to the selected provider only when you submit.",
      `<form><select aria-label="Source"><option value="wikidata">Wikidata</option><option value="geonames">GeoNames</option></select><input required aria-label="Organization or place" placeholder="Organization or place" minlength="2" maxlength="90"><button class="primary">Search Public Sources</button></form><output></output>`,
    );
    $("form").oninput = () => {
      reset();
      write("output", "");
    };
    $("form").onsubmit = async (e) => {
      e.preventDefault();
      reset();
      write("output", "");
      const r = await api("public", {
        query: $("input").value,
        source: $("select").value,
      });
      if (!r) return;
      write(
        "output",
        r.source +
          " · " +
          r.checked +
          " · " +
          r.results.length +
          " public references · Unverified",
      );
      for (const item of r.results) {
        const a = document.createElement("a");
        a.href = item.url;
        a.rel = "noreferrer";
        a.target = "_blank";
        a.textContent = [item.title, item.description]
          .filter(Boolean)
          .join(" — ");
        $("output").append(document.createElement("br"), a);
      }
    };
  }
  function breaches() {
    panel.innerHTML =
      card(
        "Breach Exposure",
        "Public notices only. No account checked. A reported category does not confirm individual exposure.",
        `<a href="https://haveibeenpwned.com/" target="_blank" rel="noreferrer">Source: Have I Been Pwned</a> · Summaries under <a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a><form><button class="primary">Refresh public catalogue</button><input placeholder="Service, year or data category" aria-label="Filter notices"></form><output></output>`,
      ) +
      card(
        "My verified email",
        "This session provides no verified mailbox or domain grant. Use the official self-service page to check your own address.",
        '<a href="https://haveibeenpwned.com/" rel="noreferrer" target="_blank">Open Have I Been Pwned ↗</a>',
      );
    $("form").onsubmit = async (e) => {
      e.preventDefault();
      reset();
      write("output", "");
      $("input").oninput = null;
      const r = await api("catalogue", {});
      if (!r) return;
      const filter = () => {
        const query = $("input").value.trim().toLowerCase();
        const hits = r.results.filter((v) =>
          [v.Title, v.Domain, v.BreachDate, ...v.DataClasses]
            .join(" ")
            .toLowerCase()
            .includes(query),
        );
        write(
          "output",
          r.checked + " · " + hits.length + " notices · Showing up to 50",
        );
        for (const v of hits.slice(0, 50)) {
          const p = document.createElement("p");
          p.textContent = [
            v.Title,
            v.Domain,
            v.BreachDate,
            v.IsVerified ? "Provider verified" : "Unverified",
            v.PwnCount + " global records",
            v.DataClasses.join(", "),
            "Added " + v.AddedDate,
            "Updated " + v.ModifiedDate,
          ].join(" · ");
          $("output").append(p);
        }
      };
      $("input").oninput = filter;
      filter();
    };
  }
  async function providers() {
    panel.innerHTML = card(
      tabs[mode],
      "Configuration only. No connection test or message has been sent.",
      '<output></output><button id="smKeys">API Keys</button>',
    );
    $("#smKeys").onclick = () => window.navToView("api_keys");
    const r = await api("status");
    if (!r) return;
    write(
      "output",
      Object.entries(r)
        .filter(([name]) => mode !== 3 || name === "Telegram")
        .map(
          ([name, v]) =>
            name +
            " · " +
            (v ? "Configured" : "Disabled or missing credentials"),
        )
        .join("\n"),
    );
    if (mode === 3) {
      const test = document.createElement("button");
      test.textContent = "Test bot connection";
      test.disabled = !r.Telegram;
      test.onclick = async () => {
        const bot = await api("telegram/test", {});
        if (bot) status("Connected to @" + bot.username);
      };
      $("article").append(test);
      if (r.Telegram) {
        const box = document.createElement("section");
        $("article").append(box);
        const draw = (result) => {
          const stage = result.stage;
          box.replaceChildren();
          const note = document.createElement("p");
          note.textContent = {
            disconnected:
              "Dedicated polling bot · Sign in as admin. One private chat for five minutes. No automatic messages.",
            waiting:
              "Open Telegram, press Start, then refresh here. Link expires in five minutes.",
            confirm:
              "Check that this is your private chat before confirming: " +
              result.chat,
            linked:
              "Linked for this session. Sharing is optional. Only send your own data. Disconnect to revoke.",
            contact:
              "Use Telegram to send your own contact now, then refresh once. Only the last two digits are shown.",
            location:
              "Send one point in your linked private chat now. Refresh to display it here. Telegram receives your coordinates.",
          }[stage];
          box.append(note);
          if (result.url) {
            const a = document.createElement("a");
            a.href = result.url;
            a.rel = "noreferrer";
            a.target = "_blank";
            a.textContent = "Open private bot ↗";
            box.append(a);
          }
          if (result.reading) {
            const point = result.reading;
            const reading = document.createElement("output");
            reading.textContent = [
              point.source,
              point.masked ??
                point.latitude +
                  ", " +
                  point.longitude +
                  " · Accuracy " +
                  (point.accuracy == null ? "unknown" : point.accuracy + " m"),
              new Date(point.timestamp * 1000).toLocaleString(),
            ].join(" · ");
            box.append(reading);
            setTimeout(() => reading.remove(), 30000);
          }
          const add = (action, label) => {
            const b = document.createElement("button");
            b.textContent = label;
            b.onclick = async () => {
              box
                .querySelectorAll("button")
                .forEach((btn) => (btn.disabled = true));
              const next = await api("telegram/private/" + action, {});
              if (next) draw(next);
              else
                box
                  .querySelectorAll("button")
                  .forEach((btn) => (btn.disabled = false));
            };
            box.append(b);
          };
          if (stage === "disconnected") add("start", "Connect Telegram");
          if (stage === "confirm") add("confirm", "Confirm my chat");
          if (stage === "linked") {
            add("contact", "Receive my contact once");
            add("location", "Receive one shared point");
          }
          add("refresh", "Refresh private session");
          add("unlink", "Disconnect");
        };
        draw({ stage: "disconnected" });
      }
    }
  }
  function change(i, record = true) {
    if (i < 0 || i >= tabs.length) return;
    reset();
    cleanup();
    cleanup = () => {};
    leaf?.remove();
    leaf = null;
    mode = i;
    $("details").open = false;
    panel.replaceChildren();
    all("nav button").forEach((b) =>
      b.setAttribute("aria-pressed", String(Number(b.dataset.mode) === i)),
    );
    const docked = integrated && [0, 1, 2, 7, 9].includes(i);
    if (integrated) {
      if (!docked || i === 9) clearPoint();
      legacy.classList.toggle("snmk-unified", docked);
      root.classList.toggle("snmk-dock", docked);
      if (docked) {
        side.prepend(root);
        legacy.hidden = false;
        window.switchMapTab("overview");
        window.initMapLeaflet();
        requestAnimationFrame(() => networkMap.snmkLeaflet?.invalidateSize({ pan: false }));
      } else view.prepend(root);
      for (const b of shortcuts.querySelectorAll("button"))
        b.setAttribute("aria-pressed", String(Number(b.dataset.tool) === i));
    }
    const net = i === 6 || i === 9 || docked;
    legacy.hidden = !net;
    shortcuts.hidden = !net;
    shortcuts.style.display = net ? "flex" : "none";
    const crumb = document.getElementById("currentBreadcrumb");
    if (crumb) crumb.title = crumb.textContent = "MAP / " + tabs[i];
    if (record) {
      const url = new URL(location.href);
      if (i === 0) url.searchParams.delete("mapMode");
      else
        url.searchParams.set(
          "mapMode",
          tabs[i].toLowerCase().replaceAll(" ", "-"),
        );
      history.pushState(null, "", url);
    }
    if (i === 6 || i === 9) {
      network().catch(() => status("Network information unavailable"));
      window.switchMapTab(i === 6 ? "geolocation" : "overview");
      return;
    }
    if (i === 0) mobile();
    if (i === 1) email();
    if (i === 2 || i === 7) coordinates(i === 7);
    if (i === 3 || i === 11) providers();
    if (i === 4) publicSearch();
    if (i === 5) breaches();
    if (i === 8) contacts();
    if (i === 10) {
      panel.innerHTML = card(
        "Reports & Export",
        "Choose a local validation result and export its redacted summary. Personal values are excluded.",
        '<button data-mode="0">Mobile Number</button><button data-mode="1">Email</button><button id="smReports">Project reports</button>',
      );
      $("#smReports").onclick = () => window.navToView("reports");
    }
  }
  root.onclick = (e) => {
    const b = e.target.closest("[data-mode]");
    if (b) change(Number(b.dataset.mode));
  };
  root.onkeydown = (e) => {
    if (e.key === "Escape") $("details").open = false;
    if (
      !e.target.closest("nav button") ||
      !["ArrowRight", "ArrowLeft", "Home", "End"].includes(e.key)
    )
      return;
    e.preventDefault();
    const i = Number(e.target.dataset.mode);
    const j =
      e.key === "Home"
        ? 0
        : e.key === "End"
          ? tabs.length - 1
          : (i + (e.key === "ArrowLeft" ? -1 : 1) + tabs.length) % tabs.length;
    $("details").open = j >= 6;
    all("nav button")[j].focus();
  };
  const watcher = new MutationObserver(() => {
    if (!view.classList.contains("active")) {
      const url = new URL(location.href);
      if (url.searchParams.has("mapMode")) {
        url.searchParams.delete("mapMode");
        history.replaceState(history.state, "", url);
      }
      dispose();
    }
  });
  watcher.observe(view, { attributes: true, attributeFilter: ["class"] });
  const sw = document.getElementById("topbarWorkspaceSelect"),
    onSwitch = () => { clearPoint(); change(0); };
  sw?.addEventListener("change", onSwitch);
  dispose = () => {
    watcher.disconnect();
    sw?.removeEventListener("change", onSwitch);
    reset();
    cleanup();
    leaf?.remove();
    clearPoint();
    legacy.classList.remove("snmk-unified");
    grid?.classList.remove("snmk-map-layout");
    shortcuts.remove();
    root.remove();
    dispose = () => {};
  };
  const link = new URL(location.href).searchParams.get("mapMode");
  change(
    Math.max(
      0,
      !link && integrated ? 9 : tabs.findIndex((t) => t.toLowerCase().replaceAll(" ", "-") === link),
    ),
    false,
  );
}
