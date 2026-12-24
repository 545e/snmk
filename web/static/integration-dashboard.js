// Only local status endpoints. Never probe a configured provider from this view.
const paths = ["/api/map/providers", "/api/email-security/status", "/api/map/health"];
const states = {
  CONFIGURED: "Configured", CONNECTED: "Connected", DISABLED: "Disabled",
  NOT_CONFIGURED: "Not configured", RATE_LIMITED: "Rate limited",
  AUTHENTICATION_FAILED: "Authentication failed", UNAVAILABLE: "Unavailable",
  ERROR: "Error", UNKNOWN: "Unknown"
};
function row(name, category, code) {
  const state = Object.hasOwn(states, code) ? states[code] : states.UNKNOWN;
  return {name: String(name || "Unnamed"), category: String(category || "Other").replaceAll("_", " "), state};
}
function csvCell(value) {
  const text = String(value).replace(/[\r\n\t]/g, " ");
  return '"' + (/^\s*[=+@-]/.test(text) ? "'" : "") + text.replaceAll('"', '""') + '"';
}
export function mount(panel, body, util) {
  body.innerHTML = `
    <div class="ops-row">
      <strong data-health>MAP database · Checking</strong>
      <span data-count></span><span data-time role="status"></span>
      <button data-refresh>Refresh</button><button data-keys>Manage API keys</button>
    </div>
    <p>Server-reported configuration and last known connection states. No external providers are contacted by this panel.</p>
    <div data-chart aria-label="Filter by provider status" role="group"></div>
    <div class="ops-row">
      <input type="search" data-search placeholder="Search providers or categories" aria-label="Search providers or categories">
      <span data-total aria-live="polite"></span><button data-export disabled>Export CSV</button>
    </div>
    <table aria-label="Integration status"><thead><tr>
      <th scope="col"><button data-sort="name">Provider</button></th>
      <th scope="col"><button data-sort="category">Category</button></th>
      <th scope="col"><button data-sort="state">Status</button></th>
    </tr></thead><tbody></tbody></table>
    <p data-error role="status"></p>
    <details><summary>Offline distance and bearing</summary>
      <p>Enter decimal latitude, longitude or DMS. Coordinates stay in this page. Distance follows a great circle.</p>
      <form class="ops-row">
        <label>From <input data-from required maxlength="120" autocomplete="off" placeholder="12.97, 77.59"></label>
        <label>To <input data-to required maxlength="120" autocomplete="off" placeholder="17.69, 83.22"></label>
        <button>Measure</button><button type="reset">Clear</button>
      </form>
      <output data-distance></output>
    </details>`;
  const field = key => body.querySelector("[data-" + key + "]");
  let rows = [], shown = [], filter = "", sort = "name", direction = 1;
  let controller, timer, checked = "", failure = "";
  const active = () => panel.open && !document.hidden && panel.getClientRects().length > 0;
  function render() {
    const query = field("search").value.trim().toLowerCase();
    const matched = rows.filter(r => (r.name + " " + r.category).toLowerCase().includes(query));
    const chart = field("chart");
    const focused = chart.contains(document.activeElement) ? document.activeElement.dataset.group : null;
    chart.replaceChildren();
    const groups = ["", ...new Set(rows.map(r => r.state))];
    if (!groups.includes(filter)) filter = "";
    for (const group of groups) {
      const n = matched.filter(r => !group || r.state === group).length;
      const button = document.createElement("button");
      button.dataset.group = group;
      button.setAttribute("aria-pressed", String(group === filter));
      button.textContent = (group || "All") + " · " + n;
      const bar = document.createElement("i");
      bar.style.width = (100 * n / Math.max(1, matched.length)) + "%";
      button.append(bar);
      button.onclick = () => { filter = group; render(); };
      chart.append(button);
      if (focused === group) button.focus({preventScroll:true});
    }
    shown = matched.filter(r => !filter || r.state === filter)
      .sort((a,b) => direction * a[sort].localeCompare(b[sort]));
    field("total").textContent = shown.length + " of " + rows.length;
    field("export").disabled = !shown.length;
    const table = body.querySelector("tbody");
    table.replaceChildren();
    for (const r of shown) {
      const tr = table.insertRow();
      for (const key of ["name","category","state"]) tr.insertCell().textContent = r[key];
    }
    for (const btn of body.querySelectorAll("[data-sort]")) {
      const selected = sort === btn.dataset.sort;
      btn.parentElement.setAttribute("aria-sort", selected ? direction === 1 ? "ascending" : "descending" : "none");
    }
    field("error").textContent = failure || (!shown.length ? "No matching providers." : "");
  }
  field("search").oninput = render;
  for (const btn of body.querySelectorAll("[data-sort]")) btn.onclick = () => {
    direction = sort === btn.dataset.sort ? -direction : 1;
    sort = btn.dataset.sort;
    render();
  };
  field("keys").onclick = () => window.navToView("api_keys");
  field("export").onclick = () => {
    const lines = [["Provider","Category","Status","Checked UTC"], ...shown.map(r => [r.name,r.category,r.state,checked])];
    const csv = lines.map(line => line.map(csvCell).join(",")).join("\r\n");
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([csv], {type:"text/csv;charset=utf-8"}));
    link.download = "snmk-provider-status.csv";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  async function refresh() {
    if (!active() || controller) return;
    const request = new AbortController();
    controller = request;
    field("refresh").disabled = true;
    const timeout = setTimeout(() => request.abort(), 10000);
    try {
      const results = await Promise.allSettled(paths.map(path => util.api(path,{signal:request.signal})));
      if (controller !== request) return;
      const [map,email,health] = results.map(r => r.value);
      const missing = [];
      rows = [];
      if (Array.isArray(map?.providers)) {
        rows = map.providers.filter(p => p && p.name).map(p => row(p.name,p.category,p.state));
      } else missing.push("MAP providers");
      if (email?.hibp_status) rows.push(row("Have I Been Pwned","email",email.hibp_status));
      else missing.push("Email");
      const ok = health?.database_ok;
      if (typeof ok !== "boolean") missing.push("MAP health");
      field("health").textContent = "MAP database · " + (ok === true ? "Available" : ok === false ? "Failed" : "Unknown");
      field("count").textContent = ok && Number.isInteger(health.observations_count) ? health.observations_count + " saved observations" : "";
      checked = new Date().toISOString();
      field("time").textContent = "Checked " + new Date(checked).toLocaleTimeString();
      failure = missing.length ? "Unavailable · " + missing.join(", ") : "";
      render();
    } finally {
      clearTimeout(timeout);
      if (controller === request) { controller = null; field("refresh").disabled = false; }
    }
  }
  function sync() {
    clearInterval(timer);
    if (active()) {
      refresh();
      timer = setInterval(refresh, 60000);
    } else {
      controller?.abort();
      controller = null;
      field("refresh").disabled = false;
    }
  }
  field("refresh").onclick = refresh;
  panel.addEventListener("toggle", sync);
  document.addEventListener("visibilitychange", sync);
  new MutationObserver(sync).observe(panel.closest("#viewDashboard"), {attributes:true,attributeFilter:["class","hidden","style"]});
  const form = body.querySelector("form");
  form.onreset = form.oninput = () => { field("distance").textContent = ""; };
  form.onsubmit = event => {
    event.preventDefault();
    const a = util.parseCoordinates(field("from").value), b = util.parseCoordinates(field("to").value);
    if (!a || !b) { field("distance").textContent = "Check both coordinate pairs."; return; }
    const distance = util.haversine(a,b);
    const heading = (util.bearing(a,b) + 360) % 360;
    const undefinedHeading = distance < 0.01 || Math.abs(distance - Math.PI * 6371008.8) < 1 || Math.abs(a.lat) === 90;
    field("distance").textContent = util.formatDistance(distance) + " · " +
      (undefinedHeading ? "Bearing undefined" : "Initial bearing " + (Math.round(heading * 10) / 10 % 360) + "°");
  };
  sync();
}
