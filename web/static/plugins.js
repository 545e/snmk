/* SNMK Plugin Management View Controller
 * Connects #viewPlugins to /api/plugins/* endpoints without fake/hardcoded data.
 */
(function () {
    "use strict";

    let allPlatformPlugins = [];
    let selectedCategory = "all";
    let searchQuery = "";
    let activePluginId = null;

    function _esc(val) {
        const div = document.createElement("div");
        div.textContent = val == null ? "" : String(val);
        return div.innerHTML;
    }

    function _authHeaders(extra) {
        const hdrs = Object.assign({ "Content-Type": "application/json" }, extra || {});
        if (typeof getApiAuthHeaders === "function") {
            return Object.assign(hdrs, getApiAuthHeaders());
        }
        return hdrs;
    }

    async function _api(path, options) {
        if (typeof apiFetch === "function") {
            return apiFetch(path, options);
        }
        return fetch(path, options);
    }

    function _statusPill(statusVal) {
        const s = String(statusVal || "UNKNOWN").toUpperCase();
        if (s === "HEALTHY" || s === "ENABLED" || s === "COMPLETED" || s === "OK") {
            return `<span class="badge plug-badge-ok">${_esc(s)}</span>`;
        }
        if (s === "DEGRADED" || s === "INSTALLED" || s === "REGISTERED") {
            return `<span class="badge plug-badge-warn">${_esc(s)}</span>`;
        }
        if (s === "RUNNING" || s === "UPDATING") {
            return `<span class="badge plug-badge-info">${_esc(s)}</span>`;
        }
        if (s === "FAILED" || s === "DENIED" || s === "ERROR") {
            return `<span class="badge plug-badge-err">${_esc(s)}</span>`;
        }
        return `<span class="badge plug-badge-muted">${_esc(s)}</span>`;
    }

    function _toast(msg, kind) {
        if (typeof showToast === "function") {
            showToast(msg, kind || "info");
        }
    }

    async function loadPlatformPluginsView() {
        try {
            const [ovRes, listRes] = await Promise.all([
                _api("/api/plugins/overview"),
                _api("/api/plugins?include_all=true"),
            ]);
            if (ovRes.ok) {
                const ov = await ovRes.json();
                renderOverviewCards(ov);
            }
            if (listRes.ok) {
                allPlatformPlugins = await listRes.json();
                renderCategoryPills(allPlatformPlugins);
                renderPluginInventory();
            }
        } catch (err) {
            const errEl = document.getElementById("pluginsViewError");
            if (errEl) {
                errEl.style.display = "block";
                errEl.textContent = "Failed loading plugins from API: " + (err && err.message ? err.message : err);
            }
        }
    }

    function renderOverviewCards(ov) {
        const setTxt = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = String(val != null ? val : 0);
        };
        setTxt("plugKpiTotal", ov.total);
        setTxt("plugKpiInstalled", ov.installed);
        setTxt("plugKpiEnabled", ov.enabled);
        setTxt("plugKpiDisabled", ov.disabled);
        setTxt("plugKpiFailed", ov.failed);
        setTxt("plugKpiRunning", ov.running);

        const navBadge = document.getElementById("sidebarPluginsCountBadge");
        if (navBadge) navBadge.textContent = String(ov.total || 0);
    }

    function renderCategoryPills(items) {
        const bar = document.getElementById("pluginsCategoryPills");
        if (!bar) return;
        const counts = {};
        items.forEach(p => {
            const c = (p.category || "other").toLowerCase();
            counts[c] = (counts[c] || 0) + 1;
        });
        const cats = ["all"].concat(Object.keys(counts).sort());
        bar.innerHTML = cats.map(c => {
            const activeCls = c === selectedCategory ? " active" : "";
            const label = c === "all" ? `All (${items.length})` : `${c.toUpperCase()} (${counts[c]})`;
            return `<button type="button" class="pill-item${activeCls}" onclick="window.setPluginCategoryFilter('${_esc(c)}')">${_esc(label)}</button>`;
        }).join("");
    }

    function setPluginCategoryFilter(cat) {
        selectedCategory = cat || "all";
        renderCategoryPills(allPlatformPlugins);
        renderPluginInventory();
    }

    function setPluginSearchQuery(q) {
        searchQuery = (q || "").trim().toLowerCase();
        renderPluginInventory();
    }

    function renderPluginInventory() {
        const tbody = document.getElementById("pluginsInventoryTableBody");
        if (!tbody) return;
        let filtered = allPlatformPlugins;
        if (selectedCategory !== "all") {
            filtered = filtered.filter(p => String(p.category || "").toLowerCase() === selectedCategory);
        }
        if (searchQuery) {
            filtered = filtered.filter(p =>
                [p.plugin_id, p.display_name, p.description, p.category, p.state, p.health_status]
                    .some(v => String(v || "").toLowerCase().includes(searchQuery))
            );
        }
        if (!filtered.length) {
            tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:24px; color:var(--text-muted);">No matching plugins found.</td></tr>`;
            return;
        }
        tbody.innerHTML = filtered.map(p => {
            const pid = p.plugin_id;
            const compatText = p.compatible ? "Compatible" : "Incompatible";
            const lastExec = p.last_executed_at
                ? `${_esc(p.last_executed_at)} (${_esc(p.last_status || "DONE")})`
                : "Never";
            const trustBadge = p.trust_level === "third_party"
                ? `<span class="badge plug-badge-warn" title="Runs isolated in child subprocess">subprocess</span>`
                : `<span class="badge plug-badge-muted" title="Built-in verified SNMK adapter">builtin</span>`;
            const enableBtn = p.enabled
                ? `<button class="btn btn-secondary btn-xs" onclick="window.confirmPluginAction('disable', '${_esc(pid)}')">Disable</button>`
                : (p.installed
                    ? `<button class="btn btn-primary btn-xs" onclick="window.runPluginLifecycle('${_esc(pid)}', 'enable')">Enable</button>`
                    : `<button class="btn btn-primary btn-xs" onclick="window.confirmPluginAction('install', '${_esc(pid)}')">Install</button>`);
            return `
                <tr>
                    <td>
                        <div style="font-weight:700; color:var(--text-title);">${_esc(p.display_name)}</div>
                        <div style="font-size:11px; color:var(--text-muted); font-family:var(--mono);">${_esc(pid)} ${trustBadge}</div>
                        <div style="font-size:11.5px; color:var(--text-muted); margin-top:2px; max-width:340px;">${_esc(p.description)}</div>
                    </td>
                    <td><span class="source-tag">${_esc(p.category)}</span></td>
                    <td style="font-family:var(--mono);">v${_esc(p.version)}</td>
                    <td>${_statusPill(p.state)}</td>
                    <td><span style="font-size:11.5px; color:${p.compatible ? '#34d399' : '#f87171'};">${compatText}</span></td>
                    <td style="font-size:11.5px; font-family:var(--mono);">${lastExec}</td>
                    <td>${_statusPill(p.health_status)}</td>
                    <td style="white-space:nowrap;">
                        <div style="display:flex; gap:5px; flex-wrap:wrap;">
                            ${enableBtn}
                            <button class="btn btn-secondary btn-xs" onclick="window.testPlatformPlugin('${_esc(pid)}')">Test</button>
                            <button class="btn btn-primary btn-xs" onclick="window.openPluginExecuteModal('${_esc(pid)}')" ${p.enabled ? "" : "disabled"}>Execute</button>
                            <button class="btn btn-secondary btn-xs" onclick="window.openPluginConfigModal('${_esc(pid)}')">Configure</button>
                            <button class="btn btn-secondary btn-xs" onclick="window.openPluginDetailModal('${_esc(pid)}')">Details</button>
                        </div>
                    </td>
                </tr>
            `;
        }).join("");
    }

    async function runPluginLifecycle(pluginId, action, bodyObj) {
        try {
            const isDelete = action === "uninstall";
            const url = isDelete ? `/api/plugins/${encodeURIComponent(pluginId)}` : `/api/plugins/${encodeURIComponent(pluginId)}/${action}`;
            const res = await _api(url, {
                method: isDelete ? "DELETE" : "POST",
                headers: _authHeaders(),
                body: isDelete ? undefined : JSON.stringify(bodyObj || {}),
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                throw new Error(data.detail || `HTTP ${res.status}`);
            }
            _toast(`Plugin '${pluginId}' action '${action}' succeeded`, "success");
            await loadPlatformPluginsView();
            return data;
        } catch (err) {
            _toast(`Plugin action failed: ${err.message}`, "error");
            return null;
        }
    }

    async function confirmPluginAction(action, pluginId) {
        const warnings = {
            disable: `Disable plugin '${pluginId}'? Active hooks will stop invoking this plugin.`,
            uninstall: `Uninstall plugin '${pluginId}'? Granted permissions will be revoked while audit history is retained.`,
            install: `Install and grant declared permissions for plugin '${pluginId}'?`,
        };
        if (!window.confirm(warnings[action] || `Proceed with '${action}' on '${pluginId}'?`)) {
            return;
        }
        await runPluginLifecycle(pluginId, action, action === "install" ? { approved: true } : {});
    }

    async function testPlatformPlugin(pluginId) {
        try {
            const res = await _api(`/api/plugins/${encodeURIComponent(pluginId)}/test`, {
                method: "POST",
                headers: _authHeaders(),
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
            const hc = data.health || {};
            _toast(`${pluginId}: ${hc.status} — ${hc.message}`, hc.healthy ? "success" : "warning");
            await loadPlatformPluginsView();
        } catch (err) {
            _toast(`Health check failed: ${err.message}`, "error");
        }
    }

    async function discoverPlatformPlugins() {
        const res = await _api("/api/plugins/discover", { method: "POST", headers: _authHeaders() });
        if (res.ok) {
            const data = await res.json();
            _toast(`Discovered & synced ${data.discovered_count} plugin(s)`, "success");
            await loadPlatformPluginsView();
        }
    }

    async function openPluginDetailModal(pluginId) {
        activePluginId = pluginId;
        const modal = document.getElementById("pluginDetailModal");
        const body = document.getElementById("pluginDetailBody");
        if (!modal || !body) return;
        modal.style.display = "flex";
        body.innerHTML = `<div style="color:var(--text-muted); padding:20px;">Loading plugin details, dependencies, permissions, logs, and history...</div>`;

        try {
            const res = await _api(`/api/plugins/${encodeURIComponent(pluginId)}`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const p = await res.json();
            document.getElementById("pluginDetailTitle").textContent = `${p.display_name} (${p.plugin_id})`;

            const depsHtml = (p.dependencies || []).length
                ? p.dependencies.map(d => `<li><code>${_esc(d.dependency_name)}</code> (${_esc(d.dep_type)}, ${_esc(d.version_spec)}) — ${d.satisfied ? '<span style="color:#34d399;">READY</span>' : '<span style="color:#f87171;">MISSING</span>'} <small>${_esc(d.detail || "")}</small></li>`).join("")
                : `<li style="color:var(--text-muted);">No external dependencies</li>`;

            const permsHtml = (p.permissions || []).length
                ? p.permissions.map(pm => `<li><code>${_esc(pm.permission)}</code> <span class="source-tag">${_esc(pm.risk)}</span> — ${_esc(pm.description)}</li>`).join("")
                : `<li style="color:var(--text-muted);">No elevated permissions declared</li>`;

            const cfgEntries = Object.entries(p.configuration || {});
            const cfgHtml = cfgEntries.length
                ? cfgEntries.map(([k, v]) => `<div><code>${_esc(k)}</code>: <span>${_esc(typeof v === "object" ? JSON.stringify(v) : v)}</span></div>`).join("")
                : `<div style="color:var(--text-muted);">Using default configuration</div>`;

            const execHtml = (p.executions || []).length
                ? p.executions.slice(0, 10).map(ex => `<tr><td>${_esc(ex.execution_id)}</td><td>${_statusPill(ex.status)}</td><td>${_esc(ex.target || "-")}</td><td>${_esc(ex.duration_ms)} ms</td><td>${_esc(ex.started_at)}</td></tr>`).join("")
                : `<tr><td colspan="5" style="color:var(--text-muted);">No executions recorded yet.</td></tr>`;

            const logsHtml = (p.logs || []).length
                ? p.logs.slice(0, 20).map(lg => `<div style="font-family:var(--mono); font-size:11px;">[${_esc(lg.timestamp)}] [${_esc(lg.level)}] ${_esc(lg.message)}</div>`).join("")
                : `<div style="color:var(--text-muted); font-size:11.5px;">No execution logs recorded yet.</div>`;

            const canUninstall = !String(p.plugin_id).startsWith("owasp_a");
            body.innerHTML = `
                <div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; margin-bottom:14px;">
                    <div class="swa-card" style="padding:12px;">
                        <h4 style="margin:0 0 8px 0;">Health &amp; Compatibility</h4>
                        <div>Status: ${_statusPill(p.health_status)} | State: ${_statusPill(p.state)}</div>
                        <div style="font-size:12px; margin-top:6px;">Version: <code>v${_esc(p.version)}</code> (min SNMK <code>${_esc(p.minimum_snmk_version)}</code>)</div>
                        <div style="font-size:12px;">Trust: <code>${_esc(p.trust_level)}</code> | Isolation: <code>${_esc(p.isolation_mode)}</code></div>
                        ${p.last_error ? `<div style="margin-top:6px; color:#f87171; font-size:11.5px;">Last error: ${_esc(p.last_error)}</div>` : ""}
                    </div>
                    <div class="swa-card" style="padding:12px;">
                        <h4 style="margin:0 0 8px 0;">Dependencies &amp; Permissions</h4>
                        <div style="font-size:12px; font-weight:700; margin-bottom:4px;">Dependencies:</div>
                        <ul style="margin:0 0 8px 0; padding-left:18px; font-size:11.5px;">${depsHtml}</ul>
                        <div style="font-size:12px; font-weight:700; margin-bottom:4px;">Permissions:</div>
                        <ul style="margin:0; padding-left:18px; font-size:11.5px;">${permsHtml}</ul>
                    </div>
                </div>
                <div class="swa-card" style="padding:12px; margin-bottom:12px;">
                    <h4 style="margin:0 0 6px 0;">Configuration (Secrets Masked)</h4>
                    <div style="font-size:12px;">${cfgHtml}</div>
                </div>
                <div class="swa-card" style="padding:12px; margin-bottom:12px;">
                    <h4 style="margin:0 0 8px 0;">Execution History</h4>
                    <div style="overflow-x:auto;">
                        <table class="custom-table" style="min-width:540px;">
                            <thead><tr><th>Exec ID</th><th>Status</th><th>Target</th><th>Duration</th><th>Started At</th></tr></thead>
                            <tbody>${execHtml}</tbody>
                        </table>
                    </div>
                </div>
                <div class="swa-card" style="padding:12px; margin-bottom:12px;">
                    <h4 style="margin:0 0 6px 0;">Execution &amp; Error Logs</h4>
                    <div style="max-height:150px; overflow-y:auto; background:rgba(15,23,42,0.5); padding:8px; border-radius:6px;">${logsHtml}</div>
                </div>
                <div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                    <div style="display:flex; gap:8px;">
                        <button class="btn btn-secondary" onclick="window.promptPluginUpdate('${_esc(p.plugin_id)}', '${_esc(p.version)}')">Update Version</button>
                        ${canUninstall ? `<button class="btn btn-danger" style="background:#7f1d1d; color:#fecaca;" onclick="window.confirmPluginAction('uninstall', '${_esc(p.plugin_id)}')">Uninstall</button>` : ""}
                    </div>
                    <button class="btn btn-primary" onclick="window.closePluginModal('pluginDetailModal')">Close</button>
                </div>
            `;
        } catch (err) {
            body.innerHTML = `<div style="color:#f87171; padding:14px;">Failed loading details: ${_esc(err.message)}</div>`;
        }
    }

    async function openPluginConfigModal(pluginId) {
        activePluginId = pluginId;
        const modal = document.getElementById("pluginConfigModal");
        const fieldsWrap = document.getElementById("pluginConfigFields");
        if (!modal || !fieldsWrap) return;
        modal.style.display = "flex";
        document.getElementById("pluginConfigTitle").textContent = `Configure ${pluginId}`;

        const item = allPlatformPlugins.find(p => p.plugin_id === pluginId) || {};
        const props = (item.configuration_schema && item.configuration_schema.properties) || {};
        const current = item.configuration || {};
        const keys = Object.keys(props);
        if (!keys.length) {
            fieldsWrap.innerHTML = `<div style="color:var(--text-muted); font-size:12.5px;">This plugin defines no custom configuration parameters.</div>`;
            return;
        }
        fieldsWrap.innerHTML = keys.map(k => {
            const spec = props[k] || {};
            const isSecret = spec.secret === true || spec.format === "password" || /key|token|secret|password/i.test(k);
            const curVal = current[k] != null ? String(current[k]) : (spec.default != null ? String(spec.default) : "");
            if (spec.type === "boolean") {
                const checked = (current[k] != null ? Boolean(current[k]) : Boolean(spec.default)) ? "checked" : "";
                return `<label style="display:flex; align-items:center; gap:8px; margin-bottom:10px; font-size:12.5px;">
                    <input type="checkbox" data-plug-cfg="${_esc(k)}" data-plug-type="boolean" ${checked}>
                    <span>${_esc(spec.title || k)}</span>
                </label>`;
            }
            if (Array.isArray(spec.enum)) {
                const opts = spec.enum.map(opt => `<option value="${_esc(opt)}" ${String(opt) === curVal ? "selected" : ""}>${_esc(opt)}</option>`).join("");
                return `<div style="margin-bottom:10px;">
                    <label style="display:block; font-size:12px; font-weight:600; margin-bottom:4px;">${_esc(spec.title || k)}</label>
                    <select class="input-target" data-plug-cfg="${_esc(k)}" data-plug-type="string" style="width:100%; padding:7px 10px;">${opts}</select>
                </div>`;
            }
            return `<div style="margin-bottom:10px;">
                <label style="display:block; font-size:12px; font-weight:600; margin-bottom:4px;">${_esc(spec.title || k)}${isSecret ? ' <small style="color:#34d399;">(encrypted at rest)</small>' : ""}</label>
                <input type="${isSecret ? "password" : "text"}" class="input-target" data-plug-cfg="${_esc(k)}" data-plug-type="${_esc(spec.type || "string")}" value="${isSecret ? "" : _esc(curVal)}" placeholder="${isSecret ? (curVal || "Enter new secret...") : _esc(spec.default || "")}" style="width:100%; padding:7px 10px;">
            </div>`;
        }).join("");
    }

    async function savePluginConfiguration() {
        if (!activePluginId) return;
        const inputs = document.querySelectorAll("#pluginConfigFields [data-plug-cfg]");
        const cfg = {};
        inputs.forEach(el => {
            const key = el.getAttribute("data-plug-cfg");
            const typ = el.getAttribute("data-plug-type");
            if (typ === "boolean") {
                cfg[key] = Boolean(el.checked);
            } else if (el.value !== "") {
                if (typ === "integer") cfg[key] = parseInt(el.value, 10);
                else if (typ === "number") cfg[key] = parseFloat(el.value);
                else cfg[key] = el.value;
            }
        });
        const out = await runPluginLifecycle(activePluginId, "configure", { config: cfg });
        if (out) closePluginModal("pluginConfigModal");
    }

    function openPluginExecuteModal(pluginId) {
        activePluginId = pluginId;
        const modal = document.getElementById("pluginExecuteModal");
        if (!modal) return;
        document.getElementById("pluginExecTitle").textContent = `Execute ${pluginId}`;
        document.getElementById("pluginExecOutput").style.display = "none";
        document.getElementById("pluginExecConfirmChk").checked = false;
        modal.style.display = "flex";
    }

    async function submitPluginExecution() {
        if (!activePluginId) return;
        const confirmed = document.getElementById("pluginExecConfirmChk").checked;
        if (!confirmed) {
            _toast("Confirm authorization & security boundaries before executing a plugin.", "warning");
            return;
        }
        const target = (document.getElementById("pluginExecTarget").value || "").trim();
        const extraRaw = (document.getElementById("pluginExecJson").value || "{}").trim();
        let reqObj = {};
        try {
            reqObj = extraRaw ? JSON.parse(extraRaw) : {};
        } catch (err) {
            _toast("Invalid JSON request parameters", "error");
            return;
        }
        const outEl = document.getElementById("pluginExecOutput");
        outEl.style.display = "block";
        outEl.textContent = "Executing plugin...";
        try {
            const res = await _api(`/api/plugins/${encodeURIComponent(activePluginId)}/execute`, {
                method: "POST",
                headers: _authHeaders(),
                body: JSON.stringify({ target: target || null, request: reqObj }),
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
            outEl.textContent = JSON.stringify(data, null, 2);
            _toast(`Executed ${activePluginId}: ${data.status}`, data.success ? "success" : "warning");
            await loadPlatformPluginsView();
        } catch (err) {
            outEl.textContent = "ERROR: " + err.message;
            _toast(`Execution error: ${err.message}`, "error");
        }
    }

    async function promptPluginUpdate(pluginId, currentVer) {
        const nextVer = window.prompt(`Enter new version for '${pluginId}' (current: ${currentVer}):`, currentVer);
        if (!nextVer) return;
        await runPluginLifecycle(pluginId, "update", { manifest: { version: nextVer.trim() } });
        closePluginModal("pluginDetailModal");
    }

    async function submitRegisterCustomPlugin() {
        const manifestTxt = document.getElementById("customPluginManifest").value;
        const scriptTxt = document.getElementById("customPluginCode").value;
        const approved = document.getElementById("customPluginApproveChk").checked;
        let manifestObj;
        try {
            manifestObj = JSON.parse(manifestTxt);
        } catch (err) {
            _toast("Invalid plugin.json syntax: " + err.message, "error");
            return;
        }
        if (!approved) {
            _toast("Explicit security approval checkbox is required for custom plugins.", "warning");
            return;
        }
        try {
            const res = await _api("/api/plugins/packages", {
                method: "POST",
                headers: _authHeaders(),
                body: JSON.stringify({ manifest: manifestObj, script_code: scriptTxt, approved: true, install: true }),
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
            _toast(`Registered third-party plugin '${data.plugin_id}' in subprocess sandbox`, "success");
            closePluginModal("pluginRegisterModal");
            await loadPlatformPluginsView();
        } catch (err) {
            _toast(`Registration rejected: ${err.message}`, "error");
        }
    }

    function openPluginModal(id) {
        const el = document.getElementById(id);
        if (el) el.style.display = "flex";
    }

    function closePluginModal(id) {
        const el = document.getElementById(id);
        if (el) el.style.display = "none";
    }

    window.loadPlatformPluginsView = loadPlatformPluginsView;
    window.setPluginCategoryFilter = setPluginCategoryFilter;
    window.setPluginSearchQuery = setPluginSearchQuery;
    window.runPluginLifecycle = runPluginLifecycle;
    window.confirmPluginAction = confirmPluginAction;
    window.testPlatformPlugin = testPlatformPlugin;
    window.discoverPlatformPlugins = discoverPlatformPlugins;
    window.openPluginDetailModal = openPluginDetailModal;
    window.openPluginConfigModal = openPluginConfigModal;
    window.savePluginConfiguration = savePluginConfiguration;
    window.openPluginExecuteModal = openPluginExecuteModal;
    window.submitPluginExecution = submitPluginExecution;
    window.promptPluginUpdate = promptPluginUpdate;
    window.submitRegisterCustomPlugin = submitRegisterCustomPlugin;
    window.openPluginModal = openPluginModal;
    window.closePluginModal = closePluginModal;
})();
