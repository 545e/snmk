/* MAP step-up runs before the V4 shell creates Leaflet or loads panels. */
(function (ns) {
  "use strict";
  const root = document.getElementById("viewMapV4");
  if (!root) return;
  const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("snmk-map-lock") : null;
  const access = "/api/map/v5/access/";
  const contacts = "/api/map/v5/contacts";
  let open = false, pending = false, deadline = 0, idle = 0, changing = false;
  let revision = 0;
  const by = id => document.getElementById(id);
  const active = () => root.classList.contains("active");

  const secondaryViews = {map_legacy:"viewMap", mobile_intel:"viewMobileIntel"};
  const navigate = window.navToView;
  let resumeView = "";
  if (typeof navigate === "function") {
    window.navToView = function (view, updateHash) {
      const route = String(view || "").toLowerCase().replace(/[^a-z0-9_]/g, "");
      if (!open && Object.hasOwn(secondaryViews, route)) {
        resumeView = route;
        return navigate.call(this, "map", updateHash);
      }
      resumeView = "";
      return navigate.apply(this, arguments);
    };
  }

  async function request(path, body, method) {
    // A wrong MAP PIN must not trigger the global SNMK login overlay.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch(path, {
        method: method || (body ? "POST" : "GET"), cache: "no-store",
        mode: "same-origin", signal: controller.signal,
        headers: {"Content-Type":"application/json","X-Requested-With":"SNMK"},
        body: body ? JSON.stringify(body) : undefined
      });
      if (res.status === 401) document.dispatchEvent(new Event("snmk:auth-failure"));
      const data = await res.json();
      if (!res.ok) throw Object.assign(new Error("MAP request failed"), {details:data});
      return data;
    } finally { clearTimeout(timer); }
  }

  function errorText(error) {
    const detail = error.details && error.details.detail;
    return typeof detail === "string" ? detail : "Cannot reach secure MAP. Check the connection and retry.";
  }

  function screen(message = "") {
    root.innerHTML = `<section class="m5-lock"><form id="m5Form">
      <strong>SNMK <span>VAPT</span></strong>
      <svg aria-hidden="true" viewBox="0 0 48 48" width="66" height="66" fill="none" stroke="currentColor" stroke-width="3"><rect x="8" y="20" width="32" height="24" rx="5"/><path d="M15 20v-7a9 9 0 0 1 18 0v7M24 29v6"/></svg>
      <h2>Secure MAP workspace</h2>
      <label for="m5Pin">Enter your passcode</label>
      <input type="password" autocomplete="current-password" inputmode="numeric" id="m5Pin" pattern="[0-9]{6,12}" minlength="6" maxlength="12" required>
      <p role="alert" id="m5Error"></p>
      <button class="m5-primary" type="submit">Unlock MAP</button>
      <button type="button" id="m5Back">Back to dashboard</button>
      <details><summary>Forgot passcode?</summary>Ask the server administrator to run python -m web.map_access for your login.</details>
    </form></section>`;
    by("m5Error").textContent = message;
    by("m5Back").onclick = () => window.navToView("dashboard");
    by("m5Form").onkeydown = e => { if (e.key === "Escape") by("m5Back").click(); };
    by("m5Form").onsubmit = async event => {
      event.preventDefault();
      const field = by("m5Pin"), button = event.submitter || event.target.querySelector("button");
      if (button.disabled) return;
      button.disabled = true;
      const pin = field.value;
      field.value = "";
      const current = ++revision;
      try {
        const result = await request(access + "unlock", {pin});
        if (current === revision && active()) show(result);
        else await request(access + "lock", {});
      } catch (err) {
        if (field.isConnected) {
          by("m5Error").textContent = errorText(err);
          field.focus();
        }
      } finally { button.disabled = false; }
    };
  }

  async function lock(broadcast = true) {
    ++revision;
    open = false;
    clearTimeout(deadline);
    clearTimeout(idle);
    sessionStorage.setItem("snmk-map-locked", "1");
    if (broadcast && channel) channel.postMessage("lock");
    if (ns.stopMobileGPS) ns.stopMobileGPS();
    root.replaceChildren();
    const secondary = Object.values(secondaryViews).map(by).filter(Boolean);
    const onSecondary = secondary.some(view => view.classList.contains("active"));
    secondary.forEach(view => { view.hidden = true; view.replaceChildren(); });
    try {
      await request(access + "lock", {});
    } catch {
      sessionStorage.setItem("snmk-map-retry-lock", "1");
    }
    // Drop Leaflet state, drafts in memory and outstanding callbacks together.
    if (active() || onSecondary) location.reload();
    else root.dataset.needsReset = "true";
  }
  if (channel) channel.onmessage = () => { if (open) lock(false); };

  function activity() {
    clearTimeout(idle);
    if (open) idle = setTimeout(lock, 600000);
  }

  function show(status) {
    if (!status.map_unlocked) return screen();
    sessionStorage.removeItem("snmk-map-locked");
    open = true;
    activity();
    if (resumeView) {
      monitor();
      window.navToView(resumeView);
      return;
    }
    ns.init();
    const tools = by("v4NetworkTools");
    if (!tools) return;
    if (!by("m5Lock")) {
      const button = document.createElement("button");
      button.id = "m5Lock";
      button.className = "v4-btn primary";
      button.textContent = "Lock MAP";
      button.onclick = () => lock();
      tools.before(button);
      const change = document.createElement("button");
      change.textContent = "Change PIN";
      change.className = "v4-btn";
      change.onclick = changePin;
      tools.after(change);
    }
    monitor();
  }

  function changePin() {
    if (changing) return;
    changing = true;
    const dialog = document.createElement("dialog");
    dialog.className = "m5-change";
    dialog.innerHTML = `<form><h2>Change MAP PIN</h2>
      <label>Current PIN<input type="password" required inputmode="numeric" pattern="[0-9]{6,12}" autocomplete="current-password"></label>
      <label>New PIN<input type="password" required inputmode="numeric" pattern="[0-9]{6,12}" autocomplete="new-password"></label>
      <label>Confirm PIN<input type="password" required inputmode="numeric" pattern="[0-9]{6,12}" autocomplete="new-password"></label>
      <p role="alert"></p><button class="v4-btn primary">Save and lock</button>
      <button class="v4-btn" type="button">Cancel</button></form>`;
    root.append(dialog);
    dialog.onclose = () => { changing = false; dialog.remove(); };
    dialog.querySelector('[type="button"]').onclick = () => dialog.close();
    dialog.querySelector("form").onsubmit = async e => {
      e.preventDefault();
      const [pin, next, confirm] = dialog.querySelectorAll("input");
      const error = dialog.querySelector("p");
      if (next.value !== confirm.value) { error.textContent = "New PINs differ."; return; }
      try {
        await request(access + "change-pin", {pin:pin.value,new_pin:next.value});
        dialog.close();
        lock();
      } catch (err) { error.textContent = errorText(err); }
    };
    dialog.showModal();
  }

  function monitor() {
    clearTimeout(deadline);
    deadline = setTimeout(async () => {
      if (!open) return;
      try {
        const state = await request(access + "status");
        if (!open) return;
        if (state.map_unlocked) { monitor(); return; }
      } catch { /* fail closed */ }
      lock();
    }, 15000);
  }

  window.initMapV4 = async function () {
    if (root.dataset.needsReset) { location.reload(); return; }
    if (pending) return;
    pending = true;
    const current = ++revision;
    try {
      if (sessionStorage.getItem("snmk-map-retry-lock")) {
        await request(access + "lock", {});
        sessionStorage.removeItem("snmk-map-retry-lock");
      }
      const status = await request(access + "status");
      if (current !== revision || !active()) return;
      if (status.setup_required) screen("Ask the server administrator to enroll this login.");
      else if (status.map_unlocked && !sessionStorage.getItem("snmk-map-locked")) show(status);
      else if (open) lock();
      else screen();
    } catch (err) {
      if (open) lock();
      else if (active()) screen(errorText(err));
    } finally { pending = false; }
  };

  ["keydown","pointerdown"].forEach(type => root.addEventListener(type, activity));
  document.addEventListener("change", e => {
    if (open && ["topbarWorkspaceSelect","topbarProjectSelect"].includes(e.target.id)) lock();
  }, true);
  document.addEventListener("visibilitychange", () => {
    if (open && document.hidden && matchMedia("(pointer:coarse)").matches) lock();
  });
  window.addEventListener("pagehide", () => {
    if (!open) return;
    root.hidden = true;
    fetch(access + "lock", {method:"POST",keepalive:true,headers:{"X-Requested-With":"SNMK"}}).catch(() => {});
  });
  window.addEventListener("pageshow", e => { if (e.persisted && root.hidden) location.reload(); });

  ns.bindProfiles = function (host) {
    const pane = host.querySelector('[data-mob-pane="profile"]');
    const tab = host.querySelector('[data-mob-sub="profile"]');
    let selected = null;
    const mask = digits => digits ? "•••• •••• " + digits : "—";
    function node(tag, text, parent = pane) {
      const item = document.createElement(tag);
      item.textContent = text;
      parent.append(item);
      return item;
    }
    function action(label, handler, primary = false) {
      const button = node("button", label);
      button.className = "v4-btn" + (primary ? " primary" : "");
      button.onclick = handler;
    }
    function clearMarker() { ns.removeMarker("m5-contact"); }
    function render(record) {
      clearMarker();
      selected = record;
      pane.replaceChildren();
      if (record) {
        node("h3", record.name);
        node("small", "Consent recorded · Identity unverified");
        const list = node("dl", "");
        list.className = "v4-kv";
        for (const [key,value] of Object.entries({
          "Primary phone":mask(record.primary), "Alternate phone":mask(record.alternate),
          City:record.city, State:record.region, Source:"Operator record", Updated:record.updated
        })) {
          node("dt",key,list);
          node("dd",value || "—",list);
        }
        if (record.lat !== null) action("Show saved address", () => {
          const point = [record.lat,record.lng];
          ns.addMarker("saved", point, "Saved address", null, {marker_id:"m5-contact",inspector_tab:"phone",
            source_provider:"Operator record",verification_status:"Saved point · not live GPS"});
          ns.state.map.setView(point, 14);
        }, true);
        action("Export redacted", () => {
          const data = {source:"Operator record",updated:record.updated,identity_verified:false,consent:record.consent};
          const url = URL.createObjectURL(new Blob([JSON.stringify(data,null,2)], {type:"application/json"}));
          const a = document.createElement("a");
          a.href = url; a.download = "redacted-profile.json"; a.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        });
        action("Edit", () => edit(record));
        action("Revoke and delete", async () => {
          if (!window.confirm("Remove this record and its saved coordinates?")) return;
          try { await request(contacts + "/" + record.id, null, "DELETE"); await load(); }
          catch (err) { node("p", errorText(err)); }
        });
        action("All profiles", () => load());
      }
    }
    function edit(record) {
      pane.replaceChildren();
      const form = node("form", "");
      for (const [key,label] of Object.entries({name:"Display name",primary:"Primary · last 2 digits",alternate:"Alternate · last 2 digits",city:"City",region:"State",lat:"Saved latitude",lng:"Saved longitude"})) {
        const input = node("input","",node("label",label,form));
        input.name = key;
        input.value = record?.[key] ?? "";
        input.required = ["name","primary"].includes(key);
        input.maxLength = 80;
        if (["primary","alternate"].includes(key)) { input.pattern="[0-9]{2}"; input.maxLength=2; input.inputMode="numeric"; }
        if (["lat","lng"].includes(key)) { input.type="number"; input.step="any"; }
      }
      const consent = node("input","",node("label","I have consent to store these details ",form));
      consent.type="checkbox"; consent.required=true;
      const submit = node("button","Save profile",form);
      submit.className="v4-btn primary";
      const error = node("p","",form);
      error.role="alert";
      form.onsubmit = async e => {
        e.preventDefault();
        const data = Object.fromEntries(new FormData(form));
        data.consent = consent.checked;
        for (const k of ["lat","lng"]) data[k] = data[k] === "" ? null : Number(data[k]);
        submit.disabled=true;
        try {
          const saved = await request(contacts + (record ? "/"+record.id : ""), data, record ? "PUT" : "POST");
          await load(saved.id);
        } catch (err) { error.textContent = errorText(err); }
        finally { submit.disabled=false; }
      };
      action("Cancel", () => load(selected?.id));
    }
    async function load(id) {
      render(null);
      node("p","Loading profiles…");
      try {
        const profiles = await request(contacts);
        if (!pane.isConnected) return;
        pane.replaceChildren();
        const found = profiles.find(item => item.id === id);
        if (found) return render(found);
        if (!profiles.length) node("p","No authorized contact record available.");
        profiles.forEach(item => action(item.name + " · " + mask(item.primary), () => render(item)));
        action("Add authorized contact", () => edit(null), true);
      } catch (err) { pane.replaceChildren(); node("p",errorText(err)); }
    }
    tab.addEventListener("click", () => load(selected?.id));
  };
})(window.SNMKV4);
