const j = ".snmk\\:my-\\[14px\\]{margin-block:14px}.snmk\\:flex{display:flex}.snmk\\:flex-wrap{flex-wrap:wrap}.snmk\\:items-center{align-items:center}.snmk\\:gap-\\[8px\\]{gap:8px}.snmk\\:gap-\\[10px\\]{gap:10px}#snmk46 svg{vertical-align:middle}#snmk46 [data-chart]{grid-template-columns:repeat(auto-fit,minmax(min(145px,100%),1fr));display:grid}";
const F = {
  xmlns: "http://www.w3.org/2000/svg",
  width: 24,
  height: 24,
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  "stroke-width": 2,
  "stroke-linecap": "round",
  "stroke-linejoin": "round"
};
const U = ([t, a, r]) => {
  const c = document.createElementNS("http://www.w3.org/2000/svg", t);
  return Object.keys(a).forEach((e) => {
    a[e] != null && c.setAttribute(e, String(a[e]));
  }), r?.length && r.forEach((e) => {
    const p = U(e);
    c.appendChild(p);
  }), c;
}, B = (t, a = {}) => {
  const c = {
    ...F,
    ...a
  };
  return U(["svg", c, t]);
};
const H = [
  ["path", { d: "M12 15V3" }],
  ["path", { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }],
  ["path", { d: "m7 10 5 5 5-5" }]
];
const V = [
  [
    "path",
    {
      d: "M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"
    }
  ],
  ["circle", { cx: "16.5", cy: "7.5", r: ".5", fill: "currentColor" }]
];
const G = [
  ["path", { d: "M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" }],
  ["path", { d: "M21 3v5h-5" }],
  ["path", { d: "M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" }],
  ["path", { d: "M8 16H3v5" }]
];
const K = [
  [
    "path",
    {
      d: "M21.3 15.3a2.4 2.4 0 0 1 0 3.4l-2.6 2.6a2.4 2.4 0 0 1-3.4 0L2.7 8.7a2.41 2.41 0 0 1 0-3.4l2.6-2.6a2.41 2.41 0 0 1 3.4 0Z"
    }
  ],
  ["path", { d: "m14.5 12.5 2-2" }],
  ["path", { d: "m11.5 9.5 2-2" }],
  ["path", { d: "m8.5 6.5 2-2" }],
  ["path", { d: "m17.5 15.5 2-2" }]
];
var s = 63710088e-1, W = {
  centimeters: s * 100,
  centimetres: s * 100,
  cm: s * 100,
  degrees: 360 / (2 * Math.PI),
  deg: 360 / (2 * Math.PI),
  feet: s * 3.28084,
  ft: s * 3.28084,
  inches: s * 39.37,
  in: s * 39.37,
  kilometers: s / 1e3,
  kilometres: s / 1e3,
  km: s / 1e3,
  meters: s,
  metres: s,
  m: s,
  miles: s / 1609.344,
  mi: s / 1609.344,
  millimeters: s * 1e3,
  millimetres: s * 1e3,
  mm: s * 1e3,
  nauticalmiles: s / 1852,
  nmi: s / 1852,
  radians: 1,
  rad: 1,
  yards: s * 1.0936,
  yd: s * 1.0936
};
function z(t, a = "kilometers") {
  const r = W[a];
  if (!r)
    throw new Error(a + " units is invalid");
  return t * r;
}
function J(t) {
  return t % (2 * Math.PI) * 180 / Math.PI;
}
function k(t) {
  return t % 360 * Math.PI / 180;
}
function A(t) {
  if (!t)
    throw new Error("coord is required");
  if (!Array.isArray(t)) {
    if (t.type === "Feature" && t.geometry !== null && t.geometry.type === "Point")
      return [...t.geometry.coordinates];
    if (t.type === "Point")
      return [...t.coordinates];
  }
  if (Array.isArray(t) && t.length >= 2 && !Array.isArray(t[0]) && !Array.isArray(t[1]))
    return [...t];
  throw new Error("coord must be GeoJSON Point or an Array of numbers");
}
function Z(t, a, r = {}) {
  var c = A(t), e = A(a), p = k(e[1] - c[1]), f = k(e[0] - c[0]), g = k(c[1]), h = k(e[1]), b = Math.pow(Math.sin(p / 2), 2) + Math.pow(Math.sin(f / 2), 2) * Math.cos(g) * Math.cos(h);
  return z(
    2 * Math.atan2(Math.sqrt(b), Math.sqrt(1 - b)),
    r.units
  );
}
function q(t, a, r = {}) {
  if (r.final === !0)
    return $(t, a);
  const c = A(t), e = A(a), p = k(c[0]), f = k(e[0]), g = k(c[1]), h = k(e[1]), b = Math.sin(f - p) * Math.cos(h), x = Math.cos(g) * Math.sin(h) - Math.sin(g) * Math.cos(h) * Math.cos(f - p);
  return J(Math.atan2(b, x));
}
function $(t, a) {
  let r = q(a, t);
  return r = (r + 180) % 360, r > 180 ? r - 360 : r;
}
function O(t) {
  return typeof t == "object" && t !== null && !Array.isArray(t);
}
const Q = ["/api/map/providers", "/api/email-security/status", "/api/map/health"], L = {
  CONFIGURED: "Configured",
  CONNECTED: "Connected",
  DISABLED: "Disabled",
  NOT_CONFIGURED: "Not configured",
  RATE_LIMITED: "Rate limited",
  AUTHENTICATION_FAILED: "Authentication failed",
  UNAVAILABLE: "Unavailable",
  ERROR: "Error",
  UNKNOWN: "Unknown"
};
function P(t, a, r) {
  const c = typeof r == "string" && Object.hasOwn(L, r) ? L[r] : L.UNKNOWN;
  return { name: String(t || "Unnamed"), category: String(a || "Other").replaceAll("_", " "), state: c };
}
function X(t) {
  const a = String(t).replace(/[\r\n\t]/g, " ");
  return '"' + (/^\s*[=+@-]/.test(a) ? "'" : "") + a.replaceAll('"', '""') + '"';
}
function Y(t, a, r) {
  const c = document.createElement("style");
  c.textContent = j, t.prepend(c), a.innerHTML = `
    <div class="snmk:flex snmk:flex-wrap snmk:items-center snmk:gap-[8px]">
      <strong data-health>MAP database · Checking</strong>
      <span data-count></span><span data-time role="status"></span>
      <button data-refresh>Refresh</button><button data-keys>Manage API keys</button>
    </div>
    <p>Server-reported configuration and last known connection states. No external providers are contacted by this panel.</p>
    <div data-chart class="snmk:gap-[10px] snmk:my-[14px]" aria-label="Filter by provider status" role="group"></div>
    <div class="snmk:flex snmk:flex-wrap snmk:items-center snmk:gap-[8px]">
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
      <form class="snmk:flex snmk:flex-wrap snmk:items-center snmk:gap-[8px]">
        <label>From <input data-from required maxlength="120" autocomplete="off" placeholder="12.97, 77.59"></label>
        <label>To <input data-to required maxlength="120" autocomplete="off" placeholder="17.69, 83.22"></label>
        <button>Measure</button><button type="reset">Clear</button>
      </form>
      <output data-distance></output>
    </details>`;
  function e(i) {
    const d = a.querySelector("[data-" + i + "]");
    if (!d) throw new Error("Missing dashboard control " + i);
    return d;
  }
  function p(i, d) {
    const l = B(d);
    l.setAttribute("aria-hidden", "true"), l.setAttribute("width", "16"), l.setAttribute("height", "16"), i.prepend(l, " ");
  }
  p(e("refresh"), G), p(e("keys"), V), p(e("export"), H), p(a.querySelector("summary"), K);
  let f = [], g = [], h = "", b = "name", x = 1, w = null, R, E = "", N = "";
  const D = () => t.open && !document.hidden && t.getClientRects().length > 0;
  function M() {
    const i = e("search").value.trim().toLowerCase(), d = f.filter((n) => (n.name + " " + n.category).toLowerCase().includes(i)), l = e("chart"), m = document.activeElement instanceof HTMLElement && l.contains(document.activeElement) ? document.activeElement.dataset.group : null;
    l.replaceChildren();
    const y = ["", ...new Set(f.map((n) => n.state))];
    y.includes(h) || (h = "");
    for (const n of y) {
      const u = d.filter((_) => !n || _.state === n).length, o = document.createElement("button");
      o.dataset.group = n, o.setAttribute("aria-pressed", String(n === h)), o.textContent = (n || "All") + " · " + u;
      const T = document.createElement("i");
      T.style.width = 100 * u / Math.max(1, d.length) + "%", o.append(T), o.onclick = () => {
        h = n, M();
      }, l.append(o), m === n && o.focus({ preventScroll: !0 });
    }
    g = d.filter((n) => !h || n.state === h).sort((n, u) => x * n[b].localeCompare(u[b])), e("total").textContent = g.length + " of " + f.length, e("export").disabled = !g.length;
    const v = a.querySelector("tbody");
    v.replaceChildren();
    for (const n of g) {
      const u = v.insertRow();
      for (const o of ["name", "category", "state"]) u.insertCell().textContent = n[o];
    }
    for (const n of a.querySelectorAll("[data-sort]")) {
      const u = b === n.dataset.sort;
      n.parentElement.setAttribute("aria-sort", u ? x === 1 ? "ascending" : "descending" : "none");
    }
    e("error").textContent = N || (g.length ? "" : "No matching providers.");
  }
  e("search").oninput = M;
  for (const i of a.querySelectorAll("[data-sort]")) i.onclick = () => {
    x = b === i.dataset.sort ? -x : 1, b = i.dataset.sort, M();
  };
  e("keys").onclick = () => window.navToView("api_keys"), e("export").onclick = () => {
    const d = [["Provider", "Category", "Status", "Checked UTC"], ...g.map((m) => [m.name, m.category, m.state, E])].map((m) => m.map(X).join(",")).join(`\r
`), l = document.createElement("a");
    l.href = URL.createObjectURL(new Blob([d], { type: "text/csv;charset=utf-8" })), l.download = "snmk-provider-status.csv", l.click(), setTimeout(() => URL.revokeObjectURL(l.href), 1e3);
  };
  async function S() {
    if (!D() || w) return;
    const i = new AbortController();
    w = i, e("refresh").disabled = !0;
    const d = setTimeout(() => i.abort(), 1e4);
    try {
      const l = await Promise.allSettled(Q.map((o) => r.api(o, { signal: i.signal })));
      if (w !== i) return;
      const [m, y, v] = l.map((o) => o.status === "fulfilled" && O(o.value) ? o.value : void 0), n = [];
      f = [], Array.isArray(m?.providers) ? f = m.providers.flatMap((o) => O(o) && typeof o.name == "string" ? [P(o.name, o.category, o.state)] : []) : n.push("MAP providers"), typeof y?.hibp_status == "string" ? f.push(P("Have I Been Pwned", "email", y.hibp_status)) : n.push("Email");
      const u = v?.database_ok;
      typeof u != "boolean" && n.push("MAP health"), e("health").textContent = "MAP database · " + (u === !0 ? "Available" : u === !1 ? "Failed" : "Unknown"), e("count").textContent = u && Number.isInteger(v.observations_count) ? v.observations_count + " saved observations" : "", E = (/* @__PURE__ */ new Date()).toISOString(), e("time").textContent = "Checked " + new Date(E).toLocaleTimeString(), N = n.length ? "Unavailable · " + n.join(", ") : "", M();
    } finally {
      clearTimeout(d), w === i && (w = null, e("refresh").disabled = !1);
    }
  }
  function C() {
    clearInterval(R), D() ? (S(), R = setInterval(S, 6e4)) : (w?.abort(), w = null, e("refresh").disabled = !1);
  }
  e("refresh").onclick = S, t.addEventListener("toggle", C), document.addEventListener("visibilitychange", C), new MutationObserver(C).observe(t.closest("#viewDashboard"), { attributes: !0, attributeFilter: ["class", "hidden", "style"] });
  const I = a.querySelector("form");
  I.onreset = I.oninput = () => {
    e("distance").textContent = "";
  }, I.onsubmit = (i) => {
    i.preventDefault();
    const d = r.parseCoordinates(e("from").value), l = r.parseCoordinates(e("to").value);
    if (!d || !l) {
      e("distance").textContent = "Check both coordinate pairs.";
      return;
    }
    const m = [d.lng, d.lat], y = [l.lng, l.lat], v = Z(m, y, { units: "meters" }), n = (q(m, y) + 360) % 360, u = v < 0.01 || Math.abs(v - Math.PI * 63710088e-1) < 1 || Math.abs(d.lat) === 90;
    e("distance").textContent = r.formatDistance(v) + " · " + (u ? "Bearing undefined" : "Initial bearing " + Math.round(n * 10) / 10 % 360 + "°");
  }, C();
}
export {
  Y as mount
};
