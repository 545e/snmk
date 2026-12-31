/* SNMK V7.5 — Final Combined Self-Diagnostics & Application Health Center
 * Strictly mounted inside #viewApplicationHealth (.snmk-health-center).
 * 100% real backend data (/api/health-center/*), zero fake metrics or hardcoded counts.
 * Interactive Latency Column Chart (Typical/Full range, Current/Last20/Last60/Prev),
 * Floating 3D Shield, 115-deg Glass Flash, Continuous Progress Bars, and Preserved Lower Section.
 */
(function (root) {
    'use strict';

    const API = '/api/health-center';

    const STATE = {
        mounted: false,
        activeTab: 'overview', // overview | history | dependencies | repairs | startup
        summary: null,
        components: [],
        issues: [],
        history: [],
        activity: [],
        repairsCatalog: [],
        repairsHistory: [],
        dependencies: null,
        startup: null,
        telemetry: [],
        regressions: null,
        comparison: null,
        activeRunId: null,
        runStatus: 'idle',
        sse: null,
        pollTimer: null,
        elapsedTimer: null,
        runStartMs: 0,
        expanded: new Set(),
        cardFilter: 'all', // all | passed | warning | failed
        search: '',
        statusFilter: 'all',
        severityFilter: 'all',
        componentFilter: 'all',
        repairableOnly: false,
        sortBy: 'status', // status | severity | duration | component | latest
        compareCurrent: '',
        comparePrev: '',
        exportMenuOpen: false,
        activityCategory: '',
        modalEl: null,
        lastFocusEl: null,
        // V7.5 Chart controls
        chartScale: 'typical', // typical | full
        chartRange: 'last20',  // current | last20 | last60 | previous
        chartView: 'bars',     // bars | table
        selectedBarIdx: -1,
        toolsSummary: null,
    };

    const STATUS_ORDER = { failed: 0, blocked: 1, unavailable: 2, warning: 3, running: 4, paused: 5, pending: 6, skipped: 7, cancelled: 8, idle: 9, passed: 10 };
    const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

    const SETTINGS_ROUTE_MAP = {
        api_providers: 'api_keys',
        provider_deps: 'api_keys',
        ai_models: 'ai_models',
        local_tools: 'tools',
        map_workspace: 'map',
        digital_forensics: 'forensics',
        malware_analysis: 'malware_analysis',
        security_controls: 'settings',
        reporting_audit: 'reports',
    };

    let searchDebounceTimer = null;

    function esc(val) {
        return String(val == null ? '' : val).replace(/[&<>"']/g, function (c) {
            return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
        });
    }

    function fmtLocalTime(iso) {
        if (!iso) return 'Never';
        const d = new Date(iso);
        if (isNaN(d.getTime())) return String(iso);
        try {
            return d.toLocaleString(undefined, { hour12: false, year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short' });
        } catch (_e) {
            return d.toISOString();
        }
    }

    function fmtShortTime(iso) {
        if (!iso) return '—';
        const d = new Date(iso);
        if (isNaN(d.getTime())) return '—';
        return d.toLocaleTimeString(undefined, { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
    }

    function fmtElapsed(ms) {
        const val = Math.max(0, Number(ms) || 0);
        if (val > 0 && val < 1000) return `${Math.round(val)} ms`;
        const s = Math.floor(val / 1000);
        const mm = String(Math.floor(s / 60)).padStart(2, '0');
        const ss = String(s % 60).padStart(2, '0');
        return `${mm}:${ss}`;
    }

    function statusLabel(st) {
        const s = String(st || 'idle').toLowerCase();
        return s.charAt(0).toUpperCase() + s.slice(1).replace(/_/g, ' ');
    }

    function icon(key, status, size, shape, label, flashDelay) {
        if (root.SNMKHealthIcons && typeof root.SNMKHealthIcons.renderGlassIcon === 'function') {
            return root.SNMKHealthIcons.renderGlassIcon(key, {
                status: status || 'idle',
                size: size || 32,
                shape: shape || 'tile',
                label: label || key,
                flash: Boolean(flashDelay !== undefined),
                flashDelay: flashDelay || undefined,
            });
        }
        return '';
    }

    function heroShield() {
        return (root.SNMKHealthIcons && root.SNMKHealthIcons.renderHeroShield) ? root.SNMKHealthIcons.renderHeroShield(46) : '';
    }

    function floatingShield(status) {
        return (root.SNMKHealthIcons && root.SNMKHealthIcons.renderFloatingShield) ? root.SNMKHealthIcons.renderFloatingShield(status, 102) : '';
    }

    function notify(msg, type) {
        if (typeof root.showToast === 'function') root.showToast(msg, type || 'info');
    }

    function activeWorkspace() {
        const sel = document.getElementById('topbarWorkspaceSelect');
        return (sel && sel.value) ? sel.value : 'ws_default';
    }

    async function apiJson(path, opts) {
        const ws = activeWorkspace();
        const options = Object.assign({ method: 'GET', headers: {} }, opts || {});
        options.headers = Object.assign({ 'X-Workspace-Id': ws }, options.headers || {});
        if (options.body && typeof options.body !== 'string') {
            options.headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify(options.body);
        }
        const fetcher = typeof root.apiFetch === 'function' ? root.apiFetch : fetch;
        const resp = await fetcher(API + path, options);
        let data = null;
        try { data = await resp.json(); } catch (_e) { data = null; }
        if (!resp.ok) throw new Error((data && (data.detail || data.message)) || `HTTP ${resp.status}`);
        return data;
    }

    // ---- Data Loading ----

    async function refreshAll(silent) {
        try {
            const [sum, comps, iss, hist, act, tel, startup] = await Promise.all([
                apiJson('/summary'),
                apiJson('/components'),
                apiJson('/issues'),
                apiJson('/history?limit=30'),
                apiJson('/activity?limit=80' + (STATE.activityCategory ? `&category=${encodeURIComponent(STATE.activityCategory)}` : '')),
                apiJson('/telemetry?limit=60'),
                apiJson('/startup'),
            ]);
            STATE.summary = sum;
            STATE.components = comps.components || [];
            STATE.issues = iss.issues || [];
            STATE.history = hist.runs || [];
            STATE.activity = act.events || [];
            STATE.telemetry = tel.samples || [];
            STATE.startup = startup;

            if (sum && sum.active_run_id) {
                STATE.activeRunId = sum.active_run_id;
                STATE.runStatus = (sum.focus_run && sum.focus_run.status) || 'running';
                connectStream(sum.active_run_id);
            } else if (sum && sum.focus_run) {
                STATE.runStatus = sum.focus_run.status || 'idle';
            }
            if (STATE.history.length >= 2 && !STATE.compareCurrent) {
                STATE.compareCurrent = STATE.history[0].run_id;
                STATE.comparePrev = STATE.history[1].run_id;
            }
            if (STATE.activeTab === 'dependencies') await loadDependencies();
            if (STATE.activeTab === 'repairs') await loadRepairs();
            if (STATE.activeTab === 'history') await loadRegressions();
            render();
        } catch (err) {
            if (!silent) notify('Health Center load failed: ' + err.message, 'error');
            renderError(err.message);
        }
    }

    async function loadDependencies() { STATE.dependencies = await apiJson('/dependencies'); }

    async function loadRepairs() {
        const [cat, hist] = await Promise.all([apiJson('/repairs'), apiJson('/repairs/history?limit=50')]);
        STATE.repairsCatalog = cat.repairs || [];
        STATE.repairsHistory = hist.repairs || [];
    }

    async function loadRegressions() { STATE.regressions = await apiJson('/regressions'); }

    // ---- Real-time SSE + Bounded Polling Fallback ----

    function closeStream() {
        if (STATE.sse) { try { STATE.sse.close(); } catch (_e) {} STATE.sse = null; }
        if (STATE.pollTimer) { clearInterval(STATE.pollTimer); STATE.pollTimer = null; }
        if (STATE.elapsedTimer) { clearInterval(STATE.elapsedTimer); STATE.elapsedTimer = null; }
    }

    function startElapsedTicker() {
        if (STATE.elapsedTimer) clearInterval(STATE.elapsedTimer);
        STATE.elapsedTimer = setInterval(() => {
            if (document.hidden) return;
            const el = document.getElementById('hcElapsedVal');
            if (el && (STATE.runStatus === 'running' || STATE.runStatus === 'paused')) {
                el.textContent = fmtElapsed(Date.now() - STATE.runStartMs);
            }
        }, 500);
    }

    function applyLiveResult(result) {
        if (!result || !result.check_id) return;
        for (const comp of STATE.components) {
            const match = (comp.checks || []).find(c => c.definition && c.definition.id === result.check_id);
            if (match) {
                match.result = result;
                let p = 0, w = 0, f = 0, b = 0, s = 0, c = 0, u = 0, done = 0;
                for (const item of comp.checks) {
                    const st = item.result ? item.result.status : null;
                    if (!st) continue;
                    done += 1;
                    if (st === 'passed') p++; else if (st === 'warning') w++; else if (st === 'failed') f++;
                    else if (st === 'blocked') b++; else if (st === 'skipped') s++; else if (st === 'cancelled') c++; else if (st === 'unavailable') u++;
                }
                comp.passed = p; comp.warnings = w; comp.failed = f; comp.blocked = b;
                comp.skipped = s; comp.cancelled = c; comp.unavailable = u;
                comp.checks_completed = done;
                comp.last_executed_at = result.finished_at;
                comp.status = f ? 'failed' : (b ? 'blocked' : (w ? 'warning' : (u ? 'unavailable' : (done ? 'passed' : 'idle'))));
                break;
            }
        }
        STATE.telemetry.push({ source: 'diagnostic', label: result.check_id, latency_ms: result.duration_ms || 0, status: result.status, timestamp_utc: result.finished_at });
        if (STATE.telemetry.length > 60) STATE.telemetry = STATE.telemetry.slice(-60);
    }

    function connectStream(runId) {
        if (!runId) return;
        if (STATE.sse && STATE.activeRunId === runId) return;
        closeStream();
        STATE.activeRunId = runId;
        STATE.runStartMs = Date.now();
        startElapsedTicker();

        if (typeof EventSource !== 'undefined') {
            const ws = encodeURIComponent(activeWorkspace());
            const es = new EventSource(`${API}/runs/${encodeURIComponent(runId)}/events?workspace_id=${ws}`);
            STATE.sse = es;
            es.onmessage = (ev) => {
                if (document.hidden) return;
                let msg = null;
                try { msg = JSON.parse(ev.data); } catch (_e) { return; }
                const data = msg.data || {};
                if (data.run) {
                    STATE.runStatus = data.run.status;
                    if (STATE.summary) {
                        STATE.summary.focus_run = data.run;
                        STATE.summary.active_run_id = (data.run.status === 'running' || data.run.status === 'paused') ? runId : null;
                        STATE.summary.run_counts = {
                            total: data.run.total_checks, completed: data.run.completed_checks,
                            passed: data.run.passed, warnings: data.run.warnings, failed: data.run.failed,
                            blocked: data.run.blocked, skipped: data.run.skipped, cancelled: data.run.cancelled,
                            unavailable: data.run.unavailable, pending: data.run.pending,
                        };
                        STATE.summary.condition = data.run.status === 'paused' ? 'Diagnostics paused'
                            : data.run.status === 'running' ? 'Diagnostics running'
                            : data.run.failed > 0 ? 'Degraded'
                            : data.run.warnings > 0 ? 'Operational with warnings' : 'Healthy';
                    }
                }
                if (msg.type === 'snapshot' && Array.isArray(data.results)) data.results.forEach(applyLiveResult);
                else if (msg.type === 'check_completed' && data.result) applyLiveResult(data.result);
                else if (msg.type === 'run_finished') {
                    closeStream();
                    STATE.activeRunId = null;
                    refreshAll(true);
                    return;
                }
                render();
            };
            es.onerror = () => {
                if (STATE.sse) { try { STATE.sse.close(); } catch (_e) {} STATE.sse = null; }
                startPolling(runId);
            };
        } else {
            startPolling(runId);
        }
    }

    function startPolling(runId) {
        if (STATE.pollTimer) clearInterval(STATE.pollTimer);
        STATE.pollTimer = setInterval(async () => {
            if (document.hidden) return;
            try {
                const res = await apiJson(`/runs/${encodeURIComponent(runId)}`);
                if (res.run) {
                    STATE.runStatus = res.run.status;
                    if (res.run.status !== 'running' && res.run.status !== 'paused') {
                        closeStream();
                        STATE.activeRunId = null;
                        await refreshAll(true);
                        return;
                    }
                    if (STATE.summary) STATE.summary.focus_run = res.run;
                    (res.results || []).forEach(applyLiveResult);
                    render();
                }
            } catch (_e) { closeStream(); }
        }, 1200);
    }

    // ---- Actions ----

    async function startDiagnosticRun(mode, extra) {
        try {
            const payload = Object.assign({ mode: mode || 'quick' }, extra || {});
            const res = await apiJson('/runs', { method: 'POST', body: payload });
            const run = res.run;
            if (run && run.run_id) {
                STATE.runStatus = 'running';
                if (STATE.summary) {
                    STATE.summary.focus_run = run;
                    STATE.summary.active_run_id = run.run_id;
                    STATE.summary.condition = 'Diagnostics running';
                }
                render();
                connectStream(run.run_id);
                notify(`Started ${mode} health check (${run.total_checks} checks).`, 'info');
            }
        } catch (err) {
            notify('Could not start run: ' + err.message, 'error');
        }
    }

    async function pauseRun() {
        if (!STATE.activeRunId) return;
        try { await apiJson(`/runs/${encodeURIComponent(STATE.activeRunId)}/pause`, { method: 'POST' }); STATE.runStatus = 'paused'; render(); notify('Diagnostic run paused.', 'info'); }
        catch (err) { notify('Pause failed: ' + err.message, 'error'); }
    }

    async function resumeRun() {
        if (!STATE.activeRunId) return;
        try { await apiJson(`/runs/${encodeURIComponent(STATE.activeRunId)}/resume`, { method: 'POST' }); STATE.runStatus = 'running'; render(); notify('Diagnostic run resumed.', 'info'); }
        catch (err) { notify('Resume failed: ' + err.message, 'error'); }
    }

    async function cancelRun() {
        if (!STATE.activeRunId) return;
        try { await apiJson(`/runs/${encodeURIComponent(STATE.activeRunId)}/cancel`, { method: 'POST' }); notify('Cancellation requested.', 'info'); }
        catch (err) { notify('Cancel failed: ' + err.message, 'error'); }
    }

    async function recheckSingle(checkId) {
        try {
            notify(`Rechecking ${checkId}...`, 'info');
            const res = await apiJson(`/checks/${encodeURIComponent(checkId)}/recheck`, { method: 'POST' });
            if (res.result) applyLiveResult(res.result);
            await refreshAll(true);
            notify(`Recheck ${checkId}: ${res.result ? res.result.status : 'done'}.`, 'success');
        } catch (err) { notify('Recheck failed: ' + err.message, 'error'); }
    }

    async function openRepairPreview(repairId, checkId) {
        try {
            const res = await apiJson('/repairs/preview', { method: 'POST', body: { repair_id: repairId, check_id: checkId } });
            showRepairModal(res.preview);
        } catch (err) { notify('Repair preview failed: ' + err.message, 'error'); }
    }

    async function applyRepair(confirmToken) {
        try {
            const btn = document.getElementById('hcConfirmRepairBtn');
            if (btn) { btn.disabled = true; btn.textContent = 'Applying & Rechecking...'; }
            const res = await apiJson('/repairs/confirm', { method: 'POST', body: { confirm_token: confirmToken } });
            closeModal();
            showRepairResultModal(res.repair);
            await refreshAll(true);
        } catch (err) {
            notify('Repair failed: ' + err.message, 'error');
            const btn = document.getElementById('hcConfirmRepairBtn');
            if (btn) { btn.disabled = false; btn.textContent = 'Apply Approved Repair'; }
        }
    }

    async function runCompare() {
        if (!STATE.compareCurrent || !STATE.comparePrev) return;
        try {
            STATE.comparison = await apiJson(`/compare?current_run_id=${encodeURIComponent(STATE.compareCurrent)}&previous_run_id=${encodeURIComponent(STATE.comparePrev)}`);
            render();
        } catch (err) { notify('Compare failed: ' + err.message, 'error'); }
    }

    async function promoteBaseline(runId) {
        try {
            await apiJson('/baselines', { method: 'POST', body: { run_id: runId, label: `Trusted baseline (${runId})` } });
            notify(`Baseline set from ${runId}.`, 'success');
            await refreshAll(true);
        } catch (err) { notify('Baseline promotion failed: ' + err.message, 'error'); }
    }

    function exportReport(format) {
        STATE.exportMenuOpen = false;
        const run = STATE.summary && STATE.summary.focus_run;
        if (!run || !run.run_id) { notify('Run a diagnostic check first before exporting.', 'warning'); render(); return; }
        const ws = encodeURIComponent(activeWorkspace());
        window.open(`${API}/reports/${encodeURIComponent(run.run_id)}?format=${encodeURIComponent(format)}&workspace_id=${ws}`, '_blank', 'noopener');
        notify(`Exporting ${format.toUpperCase()} report for ${run.run_id}.`, 'info');
        render();
    }

    function resetView() {
        STATE.cardFilter = 'all';
        STATE.search = '';
        STATE.statusFilter = 'all';
        STATE.severityFilter = 'all';
        STATE.componentFilter = 'all';
        STATE.repairableOnly = false;
        STATE.sortBy = 'status';
        STATE.activeTab = 'overview';
        STATE.expanded.clear();
        STATE.exportMenuOpen = false;
        STATE.selectedBarIdx = -1;
        render();
        notify('Presentation filters reset (history preserved).', 'info');
    }

    function copySanitized(obj) {
        const text = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(() => notify('Sanitized details copied.', 'success')).catch(() => notify('Clipboard unavailable.', 'warning'));
        } else { notify('Clipboard API unavailable.', 'warning'); }
    }

    // ---- Modals ----

    function closeModal() {
        if (STATE.modalEl) { STATE.modalEl.remove(); STATE.modalEl = null; }
        if (STATE.lastFocusEl && typeof STATE.lastFocusEl.focus === 'function') { STATE.lastFocusEl.focus(); STATE.lastFocusEl = null; }
    }

    function mountModal(title, bodyHtml, footHtml) {
        closeModal();
        STATE.lastFocusEl = document.activeElement;
        const wrap = document.createElement('div');
        wrap.className = 'hc-modal-backdrop';
        wrap.setAttribute('role', 'dialog');
        wrap.setAttribute('aria-modal', 'true');
        wrap.setAttribute('aria-label', title);
        wrap.innerHTML = `<div class="hc-modal">
            <div class="hc-modal-head"><h3>${esc(title)}</h3><button type="button" class="hc-btn hc-btn-sm" id="hcModalClose" aria-label="Close modal">&times;</button></div>
            <div class="hc-modal-body">${bodyHtml}</div>
            <div class="hc-modal-foot">${footHtml}</div>
        </div>`;
        document.body.appendChild(wrap);
        STATE.modalEl = wrap;
        wrap.querySelector('#hcModalClose').addEventListener('click', closeModal);
        wrap.addEventListener('click', (e) => { if (e.target === wrap) closeModal(); });
        wrap.querySelector('#hcModalClose').focus();
        return wrap;
    }

    function showShieldInspectionModal() {
        const sum = STATE.summary || {};
        const rc = sum.run_counts || {};
        const st = STATE.runStatus === 'running' ? 'running' : (STATE.runStatus === 'paused' ? 'paused' : (rc.failed > 0 ? 'failed' : (rc.warnings > 0 ? 'warning' : 'passed')));
        const body = `
            <div style="display:flex;align-items:center;gap:18px;flex-wrap:wrap;">
                ${(root.SNMKHealthIcons && root.SNMKHealthIcons.renderFloatingShield) ? root.SNMKHealthIcons.renderFloatingShield(st, 128) : ''}
                <div style="flex:1;min-width:200px;">
                    <div style="font-size:16px;font-weight:800;margin-bottom:4px;">${esc(sum.condition || 'Application Health')}</div>
                    <div style="color:#9FB4CC;font-size:12px;">3D Metallic Glass Security Shield · Status lighting reflects real diagnostic results (${rc.passed || 0} passed, ${rc.warnings || 0} warnings, ${rc.failed || 0} failed).</div>
                </div>
            </div>
        `;
        const m = mountModal('3D Security Shield Inspection', body, `<button type="button" class="hc-btn hc-btn-primary" id="hcShClose">Close</button>`);
        m.querySelector('#hcShClose').onclick = closeModal;
    }

    function showCheckDetailsModal(checkItem) {
        const d = checkItem.definition || {};
        const r = checkItem.result || {};
        const settingsRoute = SETTINGS_ROUTE_MAP[d.component_id];
        const body = `
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <span class="hc-pill hc-pill-${esc(r.status || 'idle')}">${esc(statusLabel(r.status || 'idle'))}</span>
                <span class="hc-sec-pill">Severity: ${esc(d.severity)}</span>
                <span class="hc-sec-pill">Duration: ${esc(r.duration_ms != null ? r.duration_ms + ' ms' : '—')}</span>
                <code class="hc-check-id">${esc(d.id)}</code>
            </div>
            <div><strong>Summary:</strong> ${esc(r.summary || d.description || 'Not yet executed.')}</div>
            <div class="hc-check-kv">
                <div><strong>Expected:</strong><br>${esc(r.expected_result || '—')}</div>
                <div><strong>Observed:</strong><br>${esc(r.observed_result || '—')}</div>
            </div>
            ${r.blocked_by && r.blocked_by.length ? `<div class="hc-issue-card"><strong>Blocked by dependency:</strong> ${esc(r.blocked_by.join(', '))}</div>` : ''}
            ${r.remediation ? `<div><strong>Recommended correction:</strong><br>${esc(r.remediation)}</div>` : ''}
            <div><strong>Sanitized supporting evidence:</strong><pre class="hc-code-box">${esc(JSON.stringify(r.sanitized_details || {}, null, 2))}</pre></div>
        `;
        const foot = `
            <button type="button" class="hc-btn" id="hcMdlCopy">Copy Sanitized Details</button>
            ${settingsRoute ? `<button type="button" class="hc-btn" id="hcMdlSettings">Open Settings</button>` : ''}
            ${r.repair_available && r.repair_id ? `<button type="button" class="hc-btn hc-btn-warn" id="hcMdlRepair">Preview Repair</button>` : ''}
            <button type="button" class="hc-btn hc-btn-primary" id="hcMdlRecheck">Recheck</button>
            <button type="button" class="hc-btn" id="hcMdlClose">Close</button>
        `;
        const m = mountModal(d.name || d.id, body, foot);
        m.querySelector('#hcMdlCopy').onclick = () => copySanitized({ check_id: d.id, status: r.status, summary: r.summary, expected: r.expected_result, observed: r.observed_result, details: r.sanitized_details || {} });
        m.querySelector('#hcMdlRecheck').onclick = () => { closeModal(); recheckSingle(d.id); };
        m.querySelector('#hcMdlClose').onclick = closeModal;
        const setBtn = m.querySelector('#hcMdlSettings');
        if (setBtn) setBtn.onclick = () => { closeModal(); if (typeof root.navToView === 'function') root.navToView(settingsRoute); };
        const repBtn = m.querySelector('#hcMdlRepair');
        if (repBtn) repBtn.onclick = () => openRepairPreview(r.repair_id, d.id);
    }

    function showRepairModal(preview) {
        const body = `
            <div class="hc-issue-card"><strong>${esc(preview.title)}</strong><div class="hc-issue-desc">${esc(preview.description)}</div></div>
            <div><strong>Target Check:</strong> <code class="hc-check-id">${esc(preview.check_id)}</code></div>
            <div><strong>Impact:</strong> ${esc(preview.impact_explanation)}</div>
            <div><strong>Rollback Guidance:</strong> ${esc(preview.rollback_guidance)}</div>
            <div><strong>Captured Before-State:</strong><pre class="hc-code-box">${esc(JSON.stringify(preview.before_state || {}, null, 2))}</pre></div>
            <div style="font-size:11px;color:#9FB4CC;">Allowlisted non-destructive action. Confirmation token expires at ${esc(fmtLocalTime(preview.expires_at))}. Automatic post-repair diagnostic recheck runs immediately.</div>
        `;
        const foot = `<button type="button" class="hc-btn" id="hcCancelRepair">Cancel</button><button type="button" class="hc-btn hc-btn-primary" id="hcConfirmRepairBtn">Apply Approved Repair</button>`;
        const m = mountModal('Preview Safe Repair', body, foot);
        m.querySelector('#hcCancelRepair').onclick = closeModal;
        m.querySelector('#hcConfirmRepairBtn').onclick = () => applyRepair(preview.confirm_token);
    }

    function showRepairResultModal(rep) {
        const ok = rep.status === 'succeeded';
        const body = `
            <div><span class="hc-pill hc-pill-${ok ? 'passed' : 'warning'}">${esc(statusLabel(rep.status))}</span> &nbsp; Recheck status: <strong>${esc(statusLabel(rep.recheck_status || 'unknown'))}</strong></div>
            <div>${esc(rep.summary)}</div>
            <div class="hc-check-kv">
                <div><strong>Before:</strong><pre class="hc-code-box">${esc(JSON.stringify(rep.before_state || {}, null, 2))}</pre></div>
                <div><strong>After:</strong><pre class="hc-code-box">${esc(JSON.stringify(rep.after_state || {}, null, 2))}</pre></div>
            </div>
        `;
        const m = mountModal('Repair & Post-Repair Recheck Result', body, `<button type="button" class="hc-btn hc-btn-primary" id="hcRepDone">Done</button>`);
        m.querySelector('#hcRepDone').onclick = closeModal;
    }

    function showCustomCheckModal() {
        const compBoxes = STATE.components.map(c => `<label class="hc-check-toggle" style="padding:4px 0;"><input type="checkbox" class="hc-custom-comp" value="${esc(c.component.id)}" checked> <strong>${esc(c.component.name)}</strong> (${c.checks_total} checks)</label>`).join('');
        const body = `
            <div style="font-size:12px;color:#9FB4CC;">Select diagnostic components for this custom run. Zero external scans or billable AI calls are executed.</div>
            <div id="hcCustomScopeCount" class="hc-sec-pill" style="align-self:flex-start;">Scope: ${STATE.components.reduce((a, c) => a + c.checks_total, 0)} check(s)</div>
            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:6px;">${compBoxes}</div>
        `;
        const foot = `<button type="button" class="hc-btn" id="hcCustCancel">Cancel</button><button type="button" class="hc-btn hc-btn-primary" id="hcCustStart">Run Custom Check</button>`;
        const m = mountModal('Custom Diagnostic Selection', body, foot);
        const updateCount = () => {
            const chosen = new Set(Array.from(m.querySelectorAll('.hc-custom-comp:checked')).map(el => el.value));
            const total = STATE.components.filter(c => chosen.has(c.component.id)).reduce((a, c) => a + c.checks_total, 0);
            m.querySelector('#hcCustomScopeCount').textContent = `Scope: ${total} check(s) across ${chosen.size} component(s)`;
        };
        m.querySelectorAll('.hc-custom-comp').forEach(el => el.addEventListener('change', updateCount));
        m.querySelector('#hcCustCancel').onclick = closeModal;
        m.querySelector('#hcCustStart').onclick = () => {
            const ids = Array.from(m.querySelectorAll('.hc-custom-comp:checked')).map(el => el.value);
            if (!ids.length) { notify('Select at least one component.', 'warning'); return; }
            closeModal();
            startDiagnosticRun('component', { component_ids: ids });
        };
    }

    // ---- V7.5 Interactive Latency Column Chart (Replaces Zigzag Waveform) ----

    function getChartSamples() {
        const all = STATE.telemetry || [];
        if (!all.length) return [];
        if (STATE.chartRange === 'last20') return all.slice(-20);
        if (STATE.chartRange === 'previous' && all.length > 20) return all.slice(-40, -20);
        if (STATE.chartRange === 'current') {
            const curRun = STATE.summary && STATE.summary.focus_run;
            if (curRun && curRun.started_at) {
                const filt = all.filter(s => (s.timestamp_utc || '') >= curRun.started_at);
                if (filt.length) return filt.slice(-60);
            }
            return all.slice(-20);
        }
        return all.slice(-60);
    }

    function computeLatencyStats(samples) {
        if (!samples.length) return { latest: 0, median: 0, p95: 0, peak: 0, avg: 0, count: 0 };
        const vals = samples.map(s => Math.max(0, Number(s.latency_ms) || 0));
        const sorted = [...vals].sort((a, b) => a - b);
        const latest = vals[vals.length - 1];
        const median = sorted[Math.floor(sorted.length / 2)];
        const p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
        const peak = sorted[sorted.length - 1];
        const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
        return { latest, median, p95, peak, avg, count: vals.length };
    }

    function renderLatencyColumnChart(samples, stats) {
        if (!samples.length) {
            return `<div class="hc-chart-empty">Waiting for measurements — run a diagnostic check to capture real latency columns.</div>`;
        }
        if (STATE.chartView === 'table') {
            const trows = samples.slice().reverse().map((s, idx) => `<tr>
                <td>#${samples.length - idx}</td>
                <td><code class="hc-check-id">${esc(s.label || s.source)}</code></td>
                <td>${esc(s.latency_ms)} ms</td>
                <td><span class="hc-pill hc-pill-${esc(s.status === 'ok' ? 'passed' : s.status)}">${esc(statusLabel(s.status))}</span></td>
                <td>${esc(fmtShortTime(s.timestamp_utc))}</td>
            </tr>`).join('');
            return `<div class="hc-table-wrap" style="max-height:126px;overflow:auto;"><table class="hc-table"><thead><tr><th>#</th><th>Sample / Check</th><th>Latency</th><th>Status</th><th>Time</th></tr></thead><tbody>${trows}</tbody></table></div>`;
        }

        const W = 580, H = 124, padL = 38, padR = 12, padT = 16, padB = 16;
        const plotW = W - padL - padR;
        const plotH = H - padT - padB;
        const vals = samples.map(s => Math.max(0.5, Number(s.latency_ms) || 0));

        // Typical Range caps scale at P85/median so a single 7000ms outlier doesn't flatten normal 2-40ms bars
        const sortedVals = [...vals].sort((a, b) => a - b);
        const p85 = sortedVals[Math.min(sortedVals.length - 1, Math.floor(sortedVals.length * 0.85))] || stats.median;
        const typicalCap = Math.max(25, p85 * 1.6, stats.median * 4);
        const scaleMax = STATE.chartScale === 'typical' && stats.peak > typicalCap ? typicalCap : Math.max(15, stats.peak * 1.08);
        const peakVal = Math.max(...vals);

        const n = vals.length;
        const step = plotW / Math.max(1, n);
        const barW = Math.max(5, Math.min(20, step * 0.68));

        const medY = padT + plotH - Math.min(1, stats.median / scaleMax) * plotH;

        const barsHtml = samples.map((s, i) => {
            const v = vals[i];
            const isOutlier = STATE.chartScale === 'typical' && v > scaleMax;
            const ratio = Math.min(1, v / scaleMax);
            const bh = Math.max(3, ratio * plotH);
            const x = padL + i * step + (step - barW) / 2;
            const y = padT + plotH - bh;
            const isPeak = v === peakVal;
            const isFail = s.status === 'failed';
            const fill = isFail ? 'url(#hcColRed)' : (isPeak || isOutlier ? 'url(#hcColAmber)' : 'url(#hcColCyan)');
            const selCls = STATE.selectedBarIdx === i ? ' selected' : '';
            return `<g>
                <rect class="hc-col-bar${selCls}" data-idx="${i}" tabindex="0" role="button" aria-label="Sample ${i + 1}: ${esc(s.label || s.source)} ${Math.round(v)} ms (${esc(s.status)})" x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="3" fill="${fill}"/>
                ${isOutlier ? `<circle cx="${(x + barW / 2).toFixed(1)}" cy="${(padT - 5).toFixed(1)}" r="2.6" fill="#FFB84D"/>` : ''}
            </g>`;
        }).join('');

        return `<svg class="hc-col-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Interactive latency column chart">
            <defs>
                <linearGradient id="hcColCyan" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#3FE6FF"/><stop offset="100%" stop-color="#125FA8"/>
                </linearGradient>
                <linearGradient id="hcColAmber" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#FFD074"/><stop offset="100%" stop-color="#B86B14"/>
                </linearGradient>
                <linearGradient id="hcColRed" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#FF6F87"/><stop offset="100%" stop-color="#9E1E36"/>
                </linearGradient>
            </defs>
            <line x1="${padL}" y1="${padT}" x2="${W - padR}" y2="${padT}" stroke="rgba(159,180,204,0.12)" stroke-width="1"/>
            <line x1="${padL}" y1="${(padT + plotH / 2).toFixed(1)}" x2="${W - padR}" y2="${(padT + plotH / 2).toFixed(1)}" stroke="rgba(159,180,204,0.12)" stroke-width="1"/>
            <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="rgba(159,180,204,0.22)" stroke-width="1"/>
            <line x1="${padL}" y1="${medY.toFixed(1)}" x2="${W - padR}" y2="${medY.toFixed(1)}" stroke="#24E1B1" stroke-dasharray="4 3" stroke-opacity="0.6" stroke-width="1.2"/>
            <text x="${padL - 5}" y="${padT + 4}" text-anchor="end" fill="#9FB4CC" font-size="9">${Math.round(scaleMax)}ms</text>
            <text x="${padL - 5}" y="${padT + plotH}" text-anchor="end" fill="#9FB4CC" font-size="9">0</text>
            ${barsHtml}
        </svg><div class="hc-chart-tooltip" id="hcChartTip"></div>`;
    }

    // ---- Rendering ----

    function renderError(msg) {
        const host = document.getElementById('viewApplicationHealth');
        if (!host) return;
        const tSum = STATE.toolsSummary || (root.toolHealthState && root.toolHealthState.summary) || null;
        const toolsPillText = (tSum && Number.isInteger(tSum.healthy) && Number.isInteger(tSum.total_monitored))
            ? (tSum.nav_text || `${tSum.healthy}/${tSum.total_monitored} Tools Healthy`)
            : '';
        const toolsPillColor = (tSum && tSum.overall_status === 'HEALTHY') ? '#24E1B1' : ((tSum && tSum.overall_status === 'DEGRADED') ? '#FFB84D' : '#8FB7E8');
        const toolsPillHtml = toolsPillText
            ? `<button type="button" class="hc-sec-pill" id="hcToolsHealthPill" style="margin-left:auto;border-color:color-mix(in srgb, ${toolsPillColor} 42%, transparent);color:${toolsPillColor};" title="Open Security Tools Health &amp; Diagnostics">🔧 ${esc(toolsPillText)}</button>`
            : '';

        host.innerHTML = `<div class="snmk-health-center"><div class="hc-panel" style="padding:24px;">
            <h2 style="margin:0 0 8px;color:#FF526D;">Application Health Center Unavailable</h2>
            <p style="color:#9FB4CC;margin:0 0 12px;">${esc(msg)}</p>
            <button type="button" class="hc-btn hc-btn-primary" id="hcRetryLoad">Retry</button>
        </div></div>`;
        host.querySelector('#hcRetryLoad').onclick = () => refreshAll(false);
    }

    function filteredComponents() {
        const q = STATE.search.trim().toLowerCase();
        const effStatus = STATE.cardFilter !== 'all' ? STATE.cardFilter : STATE.statusFilter;
        const out = [];
        for (const comp of STATE.components) {
            if (STATE.componentFilter !== 'all' && comp.component.id !== STATE.componentFilter) continue;
            const checks = (comp.checks || []).filter(item => {
                const d = item.definition || {};
                const r = item.result || {};
                const st = r.status || 'idle';
                if (effStatus !== 'all' && st !== effStatus) return false;
                if (STATE.severityFilter !== 'all' && d.severity !== STATE.severityFilter) return false;
                if (STATE.repairableOnly && !(r.repair_available || d.repair_id)) return false;
                if (q) {
                    const blob = [d.id, d.name, d.component_id, comp.component.name, d.description, r.summary, r.observed_result, r.error_category, (r.affected_modules || []).join(' ')].join(' ').toLowerCase();
                    if (!blob.includes(q)) return false;
                }
                return true;
            });
            if (!checks.length && (q || effStatus !== 'all' || STATE.severityFilter !== 'all' || STATE.repairableOnly)) continue;
            out.push(Object.assign({}, comp, { visibleChecks: checks }));
        }
        out.sort((a, b) => {
            if (STATE.sortBy === 'status') return (STATUS_ORDER[a.status] ?? 99) - (STATUS_ORDER[b.status] ?? 99);
            if (STATE.sortBy === 'component') return a.component.name.localeCompare(b.component.name);
            if (STATE.sortBy === 'duration') {
                const da = (a.visibleChecks || []).reduce((s, x) => s + ((x.result && x.result.duration_ms) || 0), 0);
                const db = (b.visibleChecks || []).reduce((s, x) => s + ((x.result && x.result.duration_ms) || 0), 0);
                return db - da;
            }
            if (STATE.sortBy === 'severity') {
                const sa = Math.min(...(a.visibleChecks || []).map(x => SEV_ORDER[x.definition.severity] ?? 9), 9);
                const sb = Math.min(...(b.visibleChecks || []).map(x => SEV_ORDER[x.definition.severity] ?? 9), 9);
                return sa - sb;
            }
            if (STATE.sortBy === 'latest') return String(b.last_executed_at || '').localeCompare(String(a.last_executed_at || ''));
            return a.component.order - b.component.order;
        });
        return out;
    }

    function renderOverviewTab() {
        const comps = filteredComponents();
        const visibleChecksCount = comps.reduce((s, c) => s + (c.visibleChecks || []).length, 0);
        const rowsHtml = comps.length ? comps.map(c => {
            const cid = c.component.id;
            const expanded = STATE.expanded.has(cid);
            const pct = c.checks_total ? Math.round((c.checks_completed / c.checks_total) * 100) : 0;
            const barCol = c.status === 'running' ? '#28DFFF' : (c.failed ? '#FF526D' : (c.warnings || c.blocked ? '#FFB84D' : (c.passed ? '#24E1B1' : '#8BA3BE')));
            const barTooltip = `Completed: ${c.checks_completed} of ${c.checks_total} | Passed: ${c.passed} | Warnings: ${c.warnings} | Failed: ${c.failed}`;

            const checksHtml = (c.visibleChecks || []).map(item => {
                const d = item.definition || {};
                const r = item.result || {};
                const st = r.status || 'idle';
                const settingsRoute = SETTINGS_ROUTE_MAP[cid];
                return `<div class="hc-check-card" data-check-id="${esc(d.id)}">
                    <div class="hc-check-top">
                        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;">
                            <span class="hc-check-name">${esc(d.name)}</span>
                            <code class="hc-check-id">${esc(d.id)}</code>
                        </div>
                        <div style="display:flex;align-items:center;gap:6px;">
                            <span class="hc-sec-pill" style="font-size:10px;">${esc(d.severity)}</span>
                            <span class="hc-sec-pill" style="font-size:10px;">${r.duration_ms != null ? esc(r.duration_ms) + ' ms' : '—'}</span>
                            <span class="hc-pill hc-pill-${esc(st)}">${esc(statusLabel(st))}</span>
                        </div>
                    </div>
                    <div class="hc-check-summary">${esc(r.summary || d.description)}</div>
                    <div class="hc-check-kv">
                        <div><strong>Expected:</strong> ${esc(r.expected_result || '—')}</div>
                        <div><strong>Observed:</strong> ${esc(r.observed_result || 'Not executed yet')}</div>
                    </div>
                    ${r.blocked_by && r.blocked_by.length ? `<div style="font-size:11px;color:#FFB84D;">Blocked by dependency: <code>${esc(r.blocked_by.join(', '))}</code></div>` : ''}
                    ${r.remediation ? `<div style="font-size:11px;color:#9CE8FF;">Remediation: ${esc(r.remediation)}</div>` : ''}
                    <div class="hc-check-actions">
                        <button type="button" class="hc-btn hc-btn-sm" data-act="details" data-check="${esc(d.id)}">View Details</button>
                        <button type="button" class="hc-btn hc-btn-sm" data-act="recheck" data-check="${esc(d.id)}">Recheck</button>
                        ${d.repair_id ? `<button type="button" class="hc-btn hc-btn-sm hc-btn-warn" data-act="preview-repair" data-repair="${esc(d.repair_id)}" data-check="${esc(d.id)}">Preview Repair</button>` : ''}
                        <button type="button" class="hc-btn hc-btn-sm" data-act="copy" data-check="${esc(d.id)}">Copy Sanitized Details</button>
                        ${settingsRoute ? `<button type="button" class="hc-btn hc-btn-sm" data-act="open-route" data-route="${esc(settingsRoute)}">Open Settings</button>` : ''}
                    </div>
                </div>`;
            }).join('');

            return `<div class="hc-comp-item${expanded ? ' expanded' : ''}" data-comp="${esc(cid)}">
                <div class="hc-comp-row" data-act="toggle-comp" data-comp="${esc(cid)}" role="button" tabindex="0" aria-expanded="${expanded}">
                    <span class="hc-chev">▶</span>
                    ${icon(c.component.icon_key, c.status, 32, 'tile', c.component.name)}
                    <div style="min-width:0;">
                        <div class="hc-comp-name">${esc(c.component.name)}</div>
                        <div class="hc-comp-desc">${esc(c.component.description)}</div>
                    </div>
                    <span class="hc-pill hc-pill-${esc(c.status)}">${esc(statusLabel(c.status))}</span>
                    <div class="hc-comp-counts">${c.checks_completed}/${c.checks_total} checks</div>
                    <div class="hc-row-bar" title="${esc(barTooltip)}"><div class="hc-row-bar-fill${c.status === 'running' ? ' is-running' : ''}" style="width:${pct}%;background-color:${barCol};"></div></div>
                    <button type="button" class="hc-btn hc-btn-sm" data-act="check-comp" data-comp="${esc(cid)}">Check</button>
                </div>
                <div class="hc-comp-checks">${checksHtml || '<div class="hc-empty-muted">No checks match current filters.</div>'}</div>
            </div>`;
        }).join('') : `<div class="hc-empty-muted">No diagnostic checks match active filters. <button type="button" class="hc-btn hc-btn-sm" data-act="clear-filters">Clear Filters</button></div>`;

        const compOpts = STATE.components.map(c => `<option value="${esc(c.component.id)}"${STATE.componentFilter === c.component.id ? ' selected' : ''}>${esc(c.component.name)}</option>`).join('');

        const issuesHtml = STATE.issues.length ? STATE.issues.map(i => `<div class="hc-issue-card${i.status === 'failed' ? ' sev-failed' : ''}">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
                <span class="hc-issue-title">${esc(i.title)}</span>
                <span class="hc-pill hc-pill-${esc(i.status)}">${esc(statusLabel(i.status))}</span>
            </div>
            <div class="hc-issue-desc">${esc(i.summary)}</div>
            <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;font-size:10.5px;color:#9FB4CC;">
                <span>${esc(i.component_id)} · ${esc(i.severity)}${i.optional_config ? ' · optional' : ''}${i.blocked_dependents && i.blocked_dependents.length ? ` · blocks ${i.blocked_dependents.length}` : ''}</span>
                <button type="button" class="hc-btn hc-btn-sm" data-act="review-issue" data-check="${esc(i.check_id)}" data-comp="${esc(i.component_id)}">Review Issue</button>
            </div>
        </div>`).join('') : `<div class="hc-empty-ok">✓ No unresolved failures or warnings in the latest run.</div>`;

        const actHtml = STATE.activity.length ? STATE.activity.slice(0, 50).map(ev => `<div class="hc-act-item">
            <div class="hc-act-meta"><span class="hc-cat-tag">${esc(String(ev.event_category || '').toUpperCase())}</span><span>${esc(fmtShortTime(ev.timestamp_utc))}</span></div>
            <div style="color:#DCEAF8;">${esc(ev.description)}</div>
        </div>`).join('') : `<div class="hc-empty-muted">No diagnostic activity events recorded yet.</div>`;

        return `<div class="hc-main-grid">
            <section class="hc-panel" aria-label="Diagnostic components and checks">
                <div class="hc-panel-head">
                    <h2 class="hc-panel-title">Diagnostic Components (${comps.length} shown · ${visibleChecksCount} checks)</h2>
                    <div style="display:flex;gap:6px;flex-wrap:wrap;">
                        <button type="button" class="hc-btn hc-btn-sm" data-act="recheck-failed">Recheck Failed</button>
                        <button type="button" class="hc-btn hc-btn-sm" data-act="recheck-warnings">Recheck Warnings</button>
                        <button type="button" class="hc-btn hc-btn-sm" data-act="clear-filters">Clear Filters</button>
                    </div>
                </div>
                <div class="hc-toolbar">
                    <input type="search" class="hc-input" id="hcSearchInput" value="${esc(STATE.search)}" placeholder="Search check name, ID, component, error, module...">
                    <select class="hc-select" id="hcStatusSel" aria-label="Filter by status">
                        ${['all','passed','warning','failed','running','pending','blocked','skipped','cancelled','unavailable'].map(s => `<option value="${s}"${(STATE.cardFilter !== 'all' ? STATE.cardFilter : STATE.statusFilter) === s ? ' selected' : ''}>Status: ${statusLabel(s)}</option>`).join('')}
                    </select>
                    <select class="hc-select" id="hcSevSel" aria-label="Filter by severity">
                        ${['all','critical','high','medium','low','info'].map(s => `<option value="${s}"${STATE.severityFilter === s ? ' selected' : ''}>Severity: ${statusLabel(s)}</option>`).join('')}
                    </select>
                    <select class="hc-select" id="hcCompSel" aria-label="Filter by component">
                        <option value="all">All Components</option>${compOpts}
                    </select>
                    <select class="hc-select" id="hcSortSel" aria-label="Sort components">
                        ${[['status','Status'],['severity','Severity'],['duration','Duration'],['component','Component'],['latest','Latest']].map(([v,l]) => `<option value="${v}"${STATE.sortBy === v ? ' selected' : ''}>Sort: ${l}</option>`).join('')}
                    </select>
                    <label class="hc-check-toggle"><input type="checkbox" id="hcRepairOnly"${STATE.repairableOnly ? ' checked' : ''}> Repairable</label>
                </div>
                <div class="hc-comp-list">${rowsHtml}</div>
            </section>
            <aside class="hc-right-col">
                <section class="hc-panel" id="hcNeedsAttentionPanel" aria-label="Needs attention issues">
                    <div class="hc-panel-head">
                        <h2 class="hc-panel-title">Needs Attention (${STATE.issues.length})</h2>
                        <span class="hc-sec-pill">Root-cause grouped</span>
                    </div>
                    <div class="hc-list-scroll">${issuesHtml}</div>
                </section>
                <section class="hc-panel" aria-label="Recent diagnostic activity log">
                    <div class="hc-panel-head">
                        <h2 class="hc-panel-title">Activity Log</h2>
                        <span class="hc-sec-pill">${STATE.activity.length} events</span>
                    </div>
                    <div class="hc-list-scroll">${actHtml}</div>
                </section>
            </aside>
        </div>`;
    }

    function renderHistoryTab() {
        const opts = STATE.history.map(r => `<option value="${esc(r.run_id)}">${esc(r.run_id)} · ${esc(r.mode)} · ${esc(r.status)} (${r.passed}P/${r.warnings}W/${r.failed}F)</option>`).join('');
        const rows = STATE.history.map(r => {
            const canBaseline = r.status === 'completed' || r.status === 'completed_with_warnings';
            return `<tr>
                <td><code class="hc-check-id">${esc(r.run_id)}</code></td>
                <td>${esc(r.mode)}${r.is_startup ? ' <span class="hc-sec-pill">startup</span>' : ''}</td>
                <td><span class="hc-pill hc-pill-${esc(r.status === 'completed' ? 'passed' : (r.failed ? 'failed' : (r.status === 'cancelled' ? 'cancelled' : 'warning')))}">${esc(statusLabel(r.status))}</span></td>
                <td>${r.passed}P / ${r.warnings}W / ${r.failed}F / ${r.blocked}B / ${r.skipped}S</td>
                <td>${Math.round(r.duration_ms || 0)} ms</td>
                <td>v${esc(r.application_version)} · ${esc(r.git_commit)}</td>
                <td>${esc(fmtShortTime(r.started_at))}</td>
                <td>${canBaseline ? `<button type="button" class="hc-btn hc-btn-sm" data-act="set-baseline" data-run="${esc(r.run_id)}">Set Baseline</button>` : '<span style="font-size:10.5px;color:#9FB4CC;">Not eligible</span>'}</td>
            </tr>`;
        }).join('') || `<tr><td colspan="8" class="hc-empty-muted">No diagnostic runs recorded yet.</td></tr>`;

        const cmpHtml = STATE.comparison ? `<div class="hc-cmp-grid">
            <div class="hc-cmp-box"><h4>Newly Failed (${STATE.comparison.newly_failed.length})</h4>${STATE.comparison.newly_failed.map(x => `<div><code class="hc-check-id">${esc(x.check_id)}</code> (${esc(x.from)} → ${esc(x.to)})</div>`).join('') || '<div style="color:#24E1B1;">None</div>'}</div>
            <div class="hc-cmp-box"><h4>Resolved (${STATE.comparison.resolved.length})</h4>${STATE.comparison.resolved.map(x => `<div><code class="hc-check-id">${esc(x.check_id)}</code> (${esc(x.from)} → passed)</div>`).join('') || '<div style="color:#9FB4CC;">None</div>'}</div>
            <div class="hc-cmp-box"><h4>Persistent Failures (${STATE.comparison.persistent_failures.length})</h4>${STATE.comparison.persistent_failures.map(x => `<div><code class="hc-check-id">${esc(x.check_id)}</code></div>`).join('') || '<div style="color:#9FB4CC;">None</div>'}</div>
            <div class="hc-cmp-box"><h4>Added / Removed</h4><div>+${STATE.comparison.added_checks.length} added · ${STATE.comparison.removed_checks.length} removed (not counted as resolved)</div></div>
        </div>` : `<div class="hc-empty-muted">Select two runs and click Compare Runs to inspect differences.</div>`;

        const reg = STATE.regressions;
        const regHtml = reg ? `<div class="hc-cmp-grid">
            <div class="hc-cmp-box"><h4>Regression Status</h4><div><strong>${esc(statusLabel(reg.status))}</strong></div><div style="font-size:11px;color:#9FB4CC;">${reg.baseline_available ? `Baseline: ${esc(reg.baseline.run_id)} (v${esc(reg.baseline.application_version)} · ${esc(reg.baseline.git_commit)})` : 'No trusted baseline promoted yet.'}</div></div>
            <div class="hc-cmp-box"><h4>New Issues</h4><div>${(reg.categories.new_issue || []).length}</div></div>
            <div class="hc-cmp-box"><h4>Resolved Issues</h4><div>${(reg.categories.resolved_issue || []).length}</div></div>
            <div class="hc-cmp-box"><h4>Unavailable / Removed</h4><div>${(reg.categories.check_unavailable || []).length}</div></div>
        </div>` : '';

        return `<div style="display:flex;flex-direction:column;gap:12px;">
            <section class="hc-panel">
                <div class="hc-panel-head"><h2 class="hc-panel-title">Historical Run Comparison &amp; Post-Update Regression</h2></div>
                <div class="hc-toolbar">
                    <select class="hc-select" id="hcCmpCur" aria-label="Current run">${opts}</select>
                    <select class="hc-select" id="hcCmpPrev" aria-label="Previous run">${opts}</select>
                    <button type="button" class="hc-btn hc-btn-primary hc-btn-sm" id="hcCmpBtn">Compare Runs</button>
                </div>
                ${cmpHtml}${regHtml}
            </section>
            <section class="hc-panel">
                <div class="hc-panel-head"><h2 class="hc-panel-title">Diagnostic Run History (${STATE.history.length})</h2></div>
                <div class="hc-table-wrap"><table class="hc-table"><thead><tr><th>Run ID</th><th>Mode</th><th>Status</th><th>Results</th><th>Duration</th><th>Version</th><th>Started</th><th>Baseline</th></tr></thead><tbody>${rows}</tbody></table></div>
            </section>
        </div>`;
    }

    function renderDependenciesTab() {
        const dep = STATE.dependencies;
        if (!dep) return `<section class="hc-panel"><div class="hc-empty-muted">Loading provider dependency mapping...</div></section>`;
        const rows = (dep.mappings || []).map(m => {
            const logo = root.SNMKHealthIcons ? root.SNMKHealthIcons.renderProviderLogo(m.provider_id, m.category, m.display_name, m.status) : '';
            const chips = (m.used_by || []).map(u => `<span class="hc-mod-chip">${esc(u)}</span>`).join('') || '<span class="hc-mod-chip">General</span>';
            const stCls = m.status === 'verified' ? 'passed' : (m.status === 'missing_credentials' || m.status === 'keyless_available' ? 'skipped' : (m.status === 'disabled' ? 'idle' : 'warning'));
            return `<tr>
                <td><div style="display:flex;align-items:center;gap:9px;">${logo}<div><strong>${esc(m.display_name)}</strong><div class="hc-check-id">${esc(m.provider_id)}</div></div></div></td>
                <td><code>${esc(m.adapter_class)}</code></td>
                <td><div class="hc-used-by">${chips}</div></td>
                <td><span class="hc-pill hc-pill-${stCls}">${esc(statusLabel(m.status))}</span></td>
                <td>${esc(m.credential_source)}</td>
                <td style="font-size:11px;color:#9FB4CC;">${esc(m.impact)}</td>
                <td><button type="button" class="hc-btn hc-btn-sm" data-act="open-route" data-route="api_keys">Configure</button></td>
            </tr>`;
        }).join('');
        return `<section class="hc-panel">
            <div class="hc-panel-head"><h2 class="hc-panel-title">Provider → Adapter → Module Dependency Map (${dep.total_providers} providers)</h2><span class="hc-sec-pill">Reuses API Manager V7.3</span></div>
            <div class="hc-table-wrap"><table class="hc-table"><thead><tr><th>Provider</th><th>Adapter</th><th>Used By</th><th>Status</th><th>Credential Source</th><th>Impact</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table></div>
        </section>`;
    }

    function renderRepairsTab() {
        const catRows = (STATE.repairsCatalog || []).map(r => `<tr>
            <td><strong>${esc(r.title)}</strong><div class="hc-check-id">${esc(r.repair_id)}</div></td>
            <td>${esc(r.risk_level)}</td>
            <td style="font-size:11.5px;color:#C7D9EC;">${esc(r.impact_explanation)}</td>
            <td>${(r.target_checks || []).map(c => `<code class="hc-check-id">${esc(c)}</code>`).join(', ')}</td>
            <td>${(r.target_checks && r.target_checks.length) ? `<button type="button" class="hc-btn hc-btn-sm hc-btn-warn" data-act="preview-repair" data-repair="${esc(r.repair_id)}" data-check="${esc(r.target_checks[0])}">Preview</button>` : '—'}</td>
        </tr>`).join('') || `<tr><td colspan="5" class="hc-empty-muted">Loading allowlisted repairs...</td></tr>`;

        const histRows = (STATE.repairsHistory || []).map(h => `<tr>
            <td><code class="hc-check-id">${esc(h.repair_exec_id)}</code></td>
            <td>${esc(h.repair_id)}</td>
            <td><code class="hc-check-id">${esc(h.check_id)}</code></td>
            <td><span class="hc-pill hc-pill-${h.status === 'succeeded' ? 'passed' : 'warning'}">${esc(statusLabel(h.status))}</span></td>
            <td>${esc(h.recheck_status || '—')}</td>
            <td>${esc(h.summary)}</td>
        </tr>`).join('') || `<tr><td colspan="6" class="hc-empty-muted">No repair executions recorded yet.</td></tr>`;

        return `<div style="display:flex;flex-direction:column;gap:12px;">
            <section class="hc-panel">
                <div class="hc-panel-head"><h2 class="hc-panel-title">Allowlisted Safe Repairs (No Arbitrary Shell Execution)</h2></div>
                <div class="hc-table-wrap"><table class="hc-table"><thead><tr><th>Repair Action</th><th>Risk</th><th>Impact</th><th>Target Checks</th><th>Action</th></tr></thead><tbody>${catRows}</tbody></table></div>
            </section>
            <section class="hc-panel">
                <div class="hc-panel-head"><h2 class="hc-panel-title">Repair Audit History (${STATE.repairsHistory.length})</h2></div>
                <div class="hc-table-wrap"><table class="hc-table"><thead><tr><th>Exec ID</th><th>Repair</th><th>Check</th><th>Status</th><th>Recheck</th><th>Summary</th></tr></thead><tbody>${histRows}</tbody></table></div>
            </section>
        </div>`;
    }

    function renderStartupTab() {
        const srun = (STATE.startup && STATE.startup.startup_run) || null;
        const sres = (STATE.startup && STATE.startup.results) || [];
        const ver = (STATE.summary && STATE.summary.version) || {};
        const rows = sres.map(r => `<tr>
            <td><code class="hc-check-id">${esc(r.check_id)}</code></td>
            <td>${esc(r.check_name)}</td>
            <td><span class="hc-pill hc-pill-${esc(r.status)}">${esc(statusLabel(r.status))}</span></td>
            <td>${esc(r.duration_ms)} ms</td>
            <td>${esc(r.summary)}</td>
        </tr>`).join('') || `<tr><td colspan="5" class="hc-empty-muted">No startup diagnostic record yet.</td></tr>`;

        return `<div style="display:flex;flex-direction:column;gap:12px;">
            <section class="hc-panel">
                <div class="hc-panel-head"><h2 class="hc-panel-title">Automatic Startup Diagnostics &amp; Version Snapshot</h2><span class="hc-pill hc-pill-${srun && srun.failed ? 'failed' : 'passed'}">${esc((srun && srun.startup_condition) || 'Pending')}</span></div>
                <div class="hc-cmp-grid">
                    <div class="hc-cmp-box"><h4>Application Version</h4><div>v${esc(ver.application_version)} (${esc(ver.git_branch)})</div><div class="hc-check-id">Commit: ${esc(ver.git_commit)}</div></div>
                    <div class="hc-cmp-box"><h4>Frontend Build ID</h4><div><code>${esc(ver.frontend_build_id)}</code></div><div class="hc-check-id">Registry v${esc(ver.registry_version)}</div></div>
                    <div class="hc-cmp-box"><h4>Startup Duration</h4><div>${srun ? Math.round(srun.duration_ms) + ' ms' : '—'}</div><div style="font-size:11px;color:#9FB4CC;">${srun ? esc(fmtLocalTime(srun.started_at)) : 'Not recorded'}</div></div>
                    <div class="hc-cmp-box"><h4>Safety Policy</h4><div style="font-size:11.5px;color:#C7D9EC;">Once per lifecycle · Zero paid calls · Zero external scans · Zero destructive actions.</div></div>
                </div>
                <div class="hc-table-wrap"><table class="hc-table"><thead><tr><th>Check ID</th><th>Name</th><th>Status</th><th>Duration</th><th>Summary</th></tr></thead><tbody>${rows}</tbody></table></div>
            </section>
        </div>`;
    }

    function render() {
        const host = document.getElementById('viewApplicationHealth');
        if (!host) return;
        const activeId = document.activeElement && document.activeElement.id;
        const selStart = activeId === 'hcSearchInput' ? document.activeElement.selectionStart : null;

        const sum = STATE.summary || {};
        const rc = sum.run_counts || { total: 0, completed: 0, passed: 0, warnings: 0, failed: 0, blocked: 0, skipped: 0, cancelled: 0, unavailable: 0, pending: 0 };
        const run = sum.focus_run || null;
        const isRunning = STATE.runStatus === 'running';
        const isPaused = STATE.runStatus === 'paused';
        const isCompleted = Boolean(run && !isRunning && !isPaused);
        const progPct = rc.total ? Math.round((rc.completed / rc.total) * 100) : 0;
        const condPillCls = isRunning ? 'running' : (isPaused ? 'paused' : (rc.failed > 0 ? 'failed' : (rc.warnings > 0 ? 'warning' : (run ? 'passed' : 'idle'))));
        const progFillCls = isRunning ? ' is-running' : (rc.failed > 0 ? ' has-fail' : (rc.warnings > 0 ? ' has-warn' : ''));
        const lastRunTs = run ? fmtLocalTime(run.finished_at || run.started_at) : 'Awaiting first diagnostic';
        const shieldStatus = isRunning ? 'running' : (isPaused ? 'paused' : (rc.failed > 0 ? 'failed' : (rc.warnings > 0 ? 'warning' : (run ? 'passed' : 'idle'))));

        const chartSamples = getChartSamples();
        const chartStats = computeLatencyStats(chartSamples);

        // Context-sensitive toolbar
        let toolbarButtons = '';
        if (isRunning) {
            toolbarButtons = `
                <button type="button" class="hc-btn" id="hcBtnPause">Pause</button>
                <button type="button" class="hc-btn hc-btn-danger" id="hcBtnCancel">Cancel</button>
                <button type="button" class="hc-btn hc-btn-primary" id="hcBtnViewProgress">View Progress</button>`;
        } else if (isPaused) {
            toolbarButtons = `
                <button type="button" class="hc-btn hc-btn-primary" id="hcBtnResume">Resume</button>
                <button type="button" class="hc-btn hc-btn-danger" id="hcBtnCancel">Cancel</button>`;
        } else {
            toolbarButtons = `
                <button type="button" class="hc-btn hc-btn-primary" id="hcBtnComplete">${isCompleted ? 'Run Again' : 'Run Complete Health Check'}</button>
                <button type="button" class="hc-btn" id="hcBtnQuick">Quick Check</button>
                <button type="button" class="hc-btn" id="hcBtnCustom">Custom Check</button>
                <button type="button" class="hc-btn hc-btn-warn" id="hcBtnReviewIssues">Review Issues</button>
                ${(rc.failed > 0 || rc.warnings > 0) ? `<button type="button" class="hc-btn" id="hcBtnRecheckIssues">Recheck Issues</button>` : ''}`;
        }

        let tabBody = '';
        if (STATE.activeTab === 'overview') tabBody = renderOverviewTab();
        else if (STATE.activeTab === 'history') tabBody = renderHistoryTab();
        else if (STATE.activeTab === 'dependencies') tabBody = renderDependenciesTab();
        else if (STATE.activeTab === 'repairs') tabBody = renderRepairsTab();
        else tabBody = renderStartupTab();

        const secFilter = STATE.cardFilter !== 'all' ? STATE.cardFilter : STATE.statusFilter;

        const orbIcon = (key, st, label, delay) => (root.SNMKHealthIcons && root.SNMKHealthIcons.renderGlassIcon)
            ? root.SNMKHealthIcons.renderGlassIcon(key, { status: st, size: 42, shape: 'orb', label, flash: true, flashDelay: delay })
            : '';

        let bannerHeadline = sum.condition || 'Awaiting first diagnostic';
        if (!isRunning && !isPaused && rc.failed > 0) bannerHeadline = `${rc.failed} check${rc.failed === 1 ? '' : 's'} failed`;
        else if (!isRunning && !isPaused && rc.warnings > 0) bannerHeadline = `${rc.warnings} check${rc.warnings === 1 ? '' : 's'} need${rc.warnings === 1 ? 's' : ''} attention`;
        else if (!isRunning && !isPaused && run) bannerHeadline = 'All systems healthy';

        const tSum = STATE.toolsSummary || (root.toolHealthState && root.toolHealthState.summary) || null;
        const toolsPillText = (tSum && Number.isInteger(tSum.healthy) && Number.isInteger(tSum.total_monitored))
            ? (tSum.nav_text || `${tSum.healthy}/${tSum.total_monitored} Tools Healthy`)
            : '';
        const toolsPillColor = (tSum && tSum.overall_status === 'HEALTHY') ? '#24E1B1' : ((tSum && tSum.overall_status === 'DEGRADED') ? '#FFB84D' : '#8FB7E8');
        const toolsPillHtml = toolsPillText
            ? `<button type="button" class="hc-sec-pill" id="hcToolsHealthPill" style="margin-left:auto;border-color:color-mix(in srgb, ${toolsPillColor} 42%, transparent);color:${toolsPillColor};" title="Open Security Tools Health &amp; Diagnostics">🔧 ${esc(toolsPillText)}</button>`
            : '';

        host.innerHTML = `<div class="snmk-health-center">
            <div class="hc-hero">
                <div class="hc-hero-left">
                    ${heroShield()}
                    <div style="min-width:0;">
                        <h1 class="hc-title">Application Health Center <span class="hc-badge-v75">V7.5</span></h1>
                        <p class="hc-subtitle">Monitor service performance and investigate diagnostic results. · ${esc(sum.registered_components || 0)} components · ${esc(sum.registered_checks || 0)} checks · App v${esc((sum.version && sum.version.application_version) || '2.4.0')}</p>
                    </div>
                </div>
                <div class="hc-hero-actions">
                    <span class="hc-sync-meta">Last check: ${esc(lastRunTs)}</span>
                    <button type="button" class="hc-btn" id="hcBtnRefresh">Refresh</button>
                    <button type="button" class="hc-btn" id="hcBtnReset">↻ Reset</button>
                    <button type="button" class="hc-btn" data-act="open-route" data-route="settings">Settings</button>
                    <div class="hc-export-wrap">
                        <button type="button" class="hc-btn" id="hcBtnExport" aria-expanded="${STATE.exportMenuOpen}">↓ Export report</button>
                        <div class="hc-export-menu${STATE.exportMenuOpen ? ' open' : ''}" id="hcExportMenu">
                            <button type="button" data-export="html">Offline HTML Report</button>
                            <button type="button" data-export="csv">CSV Matrix (Safe)</button>
                            <button type="button" data-export="json">Sanitized JSON</button>
                            <button type="button" data-export="pdf">PDF (Typst)</button>
                        </div>
                    </div>
                </div>
            </div>

            <section class="hc-kpi-grid" aria-label="Diagnostic summary cards">
                <div class="hc-kpi-card${STATE.cardFilter === 'all' ? ' active' : ''}" style="--kpi-color:#28DFFF;" role="button" tabindex="0" data-card="all" aria-pressed="${STATE.cardFilter === 'all'}">
                    <div><div class="hc-kpi-lbl">All checks</div><div class="hc-kpi-val">${rc.total}</div><div class="hc-kpi-sub">${sum.registered_components || 0} components</div></div>
                    ${orbIcon('all_checks', 'all', 'All checks', '0s')}
                </div>
                <div class="hc-kpi-card${STATE.cardFilter === 'passed' ? ' active' : ''}" style="--kpi-color:#24E1B1;" role="button" tabindex="0" data-card="passed" aria-pressed="${STATE.cardFilter === 'passed'}">
                    <div><div class="hc-kpi-lbl">Passed</div><div class="hc-kpi-val">${rc.passed}</div><div class="hc-kpi-sub">Checks completed</div></div>
                    ${orbIcon('passed', 'passed', 'Passed', '0.55s')}
                </div>
                <div class="hc-kpi-card${STATE.cardFilter === 'warning' ? ' active' : ''}" style="--kpi-color:#FFB84D;" role="button" tabindex="0" data-card="warning" aria-pressed="${STATE.cardFilter === 'warning'}">
                    <div><div class="hc-kpi-lbl">Warnings</div><div class="hc-kpi-val">${rc.warnings}</div><div class="hc-kpi-sub">Review recommended</div></div>
                    ${orbIcon('warning', 'warning', 'Warnings', '1.1s')}
                </div>
                <div class="hc-kpi-card${STATE.cardFilter === 'failed' ? ' active' : ''}" style="--kpi-color:#FF526D;" role="button" tabindex="0" data-card="failed" aria-pressed="${STATE.cardFilter === 'failed'}">
                    <div><div class="hc-kpi-lbl">Failed</div><div class="hc-kpi-val">${rc.failed}</div><div class="hc-kpi-sub">Needs investigation</div></div>
                    ${orbIcon('failed', 'failed', 'Failed', '1.65s')}
                </div>
            </section>

            <div class="hc-overview-split">
                <section class="hc-banner" aria-label="System health overview">
                    <div class="hc-banner-top">
                        <div class="hc-banner-info">
                            <div class="hc-banner-kicker"><span class="dot"></span> SYSTEM HEALTH &nbsp;/&nbsp; ${esc((run && run.mode ? run.mode.toUpperCase() : 'LIVE') + ' SNAPSHOT')}</div>
                            <h2 class="hc-banner-headline">${esc(bannerHeadline)}</h2>
                            <div class="hc-banner-counts">${rc.passed} passed · ${rc.warnings} warnings · ${rc.failed} failed · ${rc.pending} pending · ${rc.skipped} skipped${rc.blocked ? ` · ${rc.blocked} blocked` : ''}</div>
                            <div class="hc-banner-actions">${toolbarButtons}</div>
                        </div>
                        ${floatingShield(shieldStatus)}
                    </div>
                    <div class="hc-banner-bottom">
                        <div class="hc-progress-track"><div class="hc-progress-fill${progFillCls}" style="width:${progPct}%;"></div></div>
                        <div class="hc-banner-foot">
                            <span>${rc.completed} of ${rc.total} checks complete · Elapsed <strong id="hcElapsedVal">${isRunning || isPaused ? fmtElapsed(Date.now() - STATE.runStartMs) : fmtElapsed(run ? run.duration_ms : 0)}</strong></span>
                            <span>Last verified: ${esc(fmtShortTime(sum.last_successful_check_at))}${sum.startup_run ? ` · Startup: ${esc(sum.startup_run.startup_condition || sum.startup_run.status)}` : ''}</span>
                        </div>
                    </div>
                </section>

                <section class="hc-chart-card" aria-label="Response time latency column chart">
                    <div class="hc-chart-head">
                        <span class="hc-chart-title">Response time</span>
                        <div class="hc-chart-controls">
                            <select class="hc-select" id="hcChartRangeSel" style="padding:4px 9px;font-size:11.5px;" aria-label="Chart sample range">
                                <option value="last20"${STATE.chartRange === 'last20' ? ' selected' : ''}>20 samples</option>
                                <option value="last60"${STATE.chartRange === 'last60' ? ' selected' : ''}>60 samples</option>
                                <option value="current"${STATE.chartRange === 'current' ? ' selected' : ''}>Current run</option>
                                <option value="previous"${STATE.chartRange === 'previous' ? ' selected' : ''}>Previous window</option>
                            </select>
                            <select class="hc-select" id="hcChartScaleSel" style="padding:4px 9px;font-size:11.5px;" aria-label="Chart range scale">
                                <option value="typical"${STATE.chartScale === 'typical' ? ' selected' : ''}>Typical range</option>
                                <option value="full"${STATE.chartScale === 'full' ? ' selected' : ''}>Full range</option>
                            </select>
                            <button type="button" class="hc-btn hc-btn-sm" id="hcChartTableToggle">${STATE.chartView === 'table' ? 'Chart view' : 'Table view'}</button>
                        </div>
                    </div>
                    <div class="hc-chart-box" id="hcChartBox">${renderLatencyColumnChart(chartSamples, chartStats)}</div>
                    <div class="hc-chart-foot">
                        <div class="hc-legend">
                            <span><i style="display:inline-block;width:9px;height:9px;border-radius:2px;background:#28DFFF;"></i> Response time (ms)</span>
                            <span><i style="display:inline-block;width:14px;border-top:2px dashed #24E1B1;"></i> Median</span>
                            <span><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#FFB84D;"></i> Peak</span>
                        </div>
                        <div class="hc-chart-stats">
                            <span>Latest: <strong>${Math.round(chartStats.latest)} ms</strong></span>
                            <span>Median: <strong>${Math.round(chartStats.median)} ms</strong></span>
                            <span>P95: <strong>${Math.round(chartStats.p95)} ms</strong></span>
                            <span>Peak: <strong style="color:#FFB84D;">${Math.round(chartStats.peak)} ms</strong></span>
                        </div>
                    </div>
                </section>
            </div>

            <div class="hc-secondary-counts" aria-label="Secondary diagnostic state counts">
                <button type="button" class="hc-sec-pill${secFilter === 'pending' ? ' active' : ''}" data-sec-filter="pending">Pending: ${rc.pending}</button>
                <button type="button" class="hc-sec-pill${secFilter === 'blocked' ? ' active' : ''}" data-sec-filter="blocked">Blocked: ${rc.blocked}</button>
                <button type="button" class="hc-sec-pill${secFilter === 'skipped' ? ' active' : ''}" data-sec-filter="skipped">Skipped: ${rc.skipped}</button>
                <button type="button" class="hc-sec-pill${secFilter === 'cancelled' ? ' active' : ''}" data-sec-filter="cancelled">Cancelled: ${rc.cancelled}</button>
                <button type="button" class="hc-sec-pill${secFilter === 'unavailable' ? ' active' : ''}" data-sec-filter="unavailable">Unavailable: ${rc.unavailable}</button>
                ${toolsPillHtml}
            </div>

            <nav class="hc-tabs" role="tablist" aria-label="Health Center sections">
                <button type="button" class="hc-tab${STATE.activeTab === 'overview' ? ' active' : ''}" data-tab="overview">Overview &amp; checks</button>
                <button type="button" class="hc-tab${STATE.activeTab === 'history' ? ' active' : ''}" data-tab="history">History &amp; compare</button>
                <button type="button" class="hc-tab${STATE.activeTab === 'dependencies' ? ' active' : ''}" data-tab="dependencies">Provider dependencies</button>
                <button type="button" class="hc-tab${STATE.activeTab === 'repairs' ? ' active' : ''}" data-tab="repairs">Repairs &amp; audit</button>
                <button type="button" class="hc-tab${STATE.activeTab === 'startup' ? ' active' : ''}" data-tab="startup">Startup &amp; settings</button>
            </nav>

            ${tabBody}
        </div>`;

        bindEvents(host, chartSamples);
        if (activeId === 'hcSearchInput') {
            const inp = host.querySelector('#hcSearchInput');
            if (inp) { inp.focus(); if (selStart != null) inp.setSelectionRange(selStart, selStart); }
        }
    }

    function findCheck(checkId) {
        for (const c of STATE.components) {
            const found = (c.checks || []).find(x => x.definition && x.definition.id === checkId);
            if (found) return found;
        }
        return null;
    }

    function bindEvents(host, chartSamples) {
        const on = (sel, ev, fn) => { const el = host.querySelector(sel); if (el) el.addEventListener(ev, fn); };
        on('#hcBtnRefresh', 'click', () => refreshAll(false));
        on('#hcToolsHealthPill', 'click', (e) => {
            if (typeof root.toggleToolHealthPopover === 'function') root.toggleToolHealthPopover(e);
        });
        on('#hcBtnReset', 'click', resetView);
        on('#hcBtnExport', 'click', (e) => { e.stopPropagation(); STATE.exportMenuOpen = !STATE.exportMenuOpen; render(); });
        on('#hcBtnComplete', 'click', () => startDiagnosticRun('complete'));
        on('#hcBtnQuick', 'click', () => startDiagnosticRun('quick'));
        on('#hcBtnCustom', 'click', showCustomCheckModal);
        on('#hcBtnPause', 'click', pauseRun);
        on('#hcBtnResume', 'click', resumeRun);
        on('#hcBtnCancel', 'click', cancelRun);
        on('#hcBtnViewProgress', 'click', () => {
            STATE.activeTab = 'overview'; render();
            const list = host.querySelector('.hc-comp-list');
            if (list) list.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
        on('#hcBtnRecheckIssues', 'click', () => startDiagnosticRun(STATE.summary && STATE.summary.run_counts && STATE.summary.run_counts.failed > 0 ? 'recheck_failed' : 'recheck_warnings'));
        on('#hcBtnReviewIssues', 'click', () => {
            STATE.activeTab = 'overview'; render();
            const p = document.getElementById('hcNeedsAttentionPanel');
            if (p) p.scrollIntoView({ behavior: 'smooth', block: 'center' });
        });

        host.querySelectorAll('[data-export]').forEach(btn => btn.addEventListener('click', () => exportReport(btn.dataset.export)));

        host.querySelectorAll('.hc-kpi-card').forEach(card => {
            const activate = () => { STATE.cardFilter = card.dataset.card || 'all'; STATE.statusFilter = 'all'; STATE.activeTab = 'overview'; render(); };
            card.addEventListener('click', activate);
            card.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); activate(); } });
        });

        host.querySelectorAll('[data-sec-filter]').forEach(btn => btn.addEventListener('click', () => {
            const target = btn.dataset.secFilter;
            STATE.cardFilter = 'all';
            STATE.statusFilter = STATE.statusFilter === target ? 'all' : target;
            STATE.activeTab = 'overview';
            render();
        }));

        host.querySelectorAll('[data-tab]').forEach(tab => tab.addEventListener('click', async () => {
            STATE.activeTab = tab.dataset.tab;
            if (STATE.activeTab === 'dependencies' && !STATE.dependencies) await loadDependencies();
            if (STATE.activeTab === 'repairs' && !STATE.repairsCatalog.length) await loadRepairs();
            if (STATE.activeTab === 'history' && !STATE.regressions) await loadRegressions();
            render();
        }));

        // Chart controls
        on('#hcChartScaleSel', 'change', (e) => { STATE.chartScale = e.target.value; render(); });
        on('#hcChartRangeSel', 'change', (e) => { STATE.chartRange = e.target.value; STATE.selectedBarIdx = -1; render(); });
        on('#hcChartTableToggle', 'click', () => { STATE.chartView = STATE.chartView === 'table' ? 'bars' : 'table'; render(); });

        // Floating shield inspect
        const shWrap = host.querySelector('.hc-float-shield-wrap');
        if (shWrap) {
            shWrap.addEventListener('click', showShieldInspectionModal);
            shWrap.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); showShieldInspectionModal(); } });
        }

        // Chart bar tooltip, click, keyboard arrow nav
        const tip = host.querySelector('#hcChartTip');
        const box = host.querySelector('#hcChartBox');
        const showTip = (idx, el) => {
            const s = (chartSamples || [])[idx];
            if (!s || !tip || !box) return;
            tip.innerHTML = `<strong>${esc(s.label || s.source)}</strong><br>${esc(s.latency_ms)} ms · ${esc(statusLabel(s.status))}<br><span style="color:#9FB4CC">${esc(fmtShortTime(s.timestamp_utc))}</span>`;
            tip.style.display = 'block';
            const rBox = box.getBoundingClientRect();
            const rBar = el.getBoundingClientRect();
            tip.style.left = Math.min(Math.max(6, rBar.left - rBox.left - 36), Math.max(6, rBox.width - 190)) + 'px';
            tip.style.top = '6px';
        };
        const bars = Array.from(host.querySelectorAll('.hc-col-bar'));
        bars.forEach(bar => {
            const idx = Number(bar.dataset.idx);
            bar.addEventListener('mouseenter', () => showTip(idx, bar));
            bar.addEventListener('mouseleave', () => { if (STATE.selectedBarIdx < 0 && tip) tip.style.display = 'none'; });
            bar.addEventListener('click', () => { STATE.selectedBarIdx = STATE.selectedBarIdx === idx ? -1 : idx; showTip(idx, bar); });
            bar.addEventListener('keydown', (e) => {
                if (e.key === 'ArrowRight' && idx + 1 < bars.length) { e.preventDefault(); bars[idx + 1].focus(); showTip(idx + 1, bars[idx + 1]); }
                else if (e.key === 'ArrowLeft' && idx - 1 >= 0) { e.preventDefault(); bars[idx - 1].focus(); showTip(idx - 1, bars[idx - 1]); }
                else if (e.key === 'Escape') { STATE.selectedBarIdx = -1; if (tip) tip.style.display = 'none'; }
            });
        });

        // Debounced search
        on('#hcSearchInput', 'input', (e) => {
            const val = e.target.value;
            clearTimeout(searchDebounceTimer);
            searchDebounceTimer = setTimeout(() => { STATE.search = val; render(); }, 160);
        });
        on('#hcStatusSel', 'change', (e) => { STATE.cardFilter = 'all'; STATE.statusFilter = e.target.value; render(); });
        on('#hcSevSel', 'change', (e) => { STATE.severityFilter = e.target.value; render(); });
        on('#hcCompSel', 'change', (e) => { STATE.componentFilter = e.target.value; render(); });
        on('#hcSortSel', 'change', (e) => { STATE.sortBy = e.target.value; render(); });
        on('#hcRepairOnly', 'change', (e) => { STATE.repairableOnly = e.target.checked; render(); });

        on('#hcCmpCur', 'change', (e) => { STATE.compareCurrent = e.target.value; });
        on('#hcCmpPrev', 'change', (e) => { STATE.comparePrev = e.target.value; });
        on('#hcCmpBtn', 'click', runCompare);

        host.querySelectorAll('[data-act]').forEach(el => {
            const act = el.dataset.act;
            el.addEventListener('click', (e) => {
                if (act === 'toggle-comp' && e.target.closest('button')) return;
                e.stopPropagation();
                if (act === 'toggle-comp') {
                    const cid = el.dataset.comp;
                    if (STATE.expanded.has(cid)) STATE.expanded.delete(cid); else STATE.expanded.add(cid);
                    render();
                } else if (act === 'check-comp') {
                    startDiagnosticRun('component', { component_ids: [el.dataset.comp] });
                } else if (act === 'recheck-failed') {
                    const hasFailed = (STATE.summary && STATE.summary.run_counts && STATE.summary.run_counts.failed > 0);
                    if (!hasFailed) { notify('No failed checks eligible to recheck.', 'info'); return; }
                    startDiagnosticRun('recheck_failed');
                } else if (act === 'recheck-warnings') {
                    const hasWarn = (STATE.summary && STATE.summary.run_counts && STATE.summary.run_counts.warnings > 0);
                    if (!hasWarn) { notify('No warning checks eligible to recheck.', 'info'); return; }
                    startDiagnosticRun('recheck_warnings');
                } else if (act === 'clear-filters') {
                    STATE.cardFilter = 'all'; STATE.search = ''; STATE.statusFilter = 'all'; STATE.severityFilter = 'all'; STATE.componentFilter = 'all'; STATE.repairableOnly = false;
                    render();
                } else if (act === 'details') {
                    const item = findCheck(el.dataset.check);
                    if (item) showCheckDetailsModal(item);
                } else if (act === 'recheck') {
                    recheckSingle(el.dataset.check);
                } else if (act === 'preview-repair') {
                    openRepairPreview(el.dataset.repair, el.dataset.check);
                } else if (act === 'copy') {
                    const item = findCheck(el.dataset.check);
                    if (item) copySanitized({ check_id: item.definition.id, status: (item.result || {}).status, summary: (item.result || {}).summary, details: (item.result || {}).sanitized_details || {} });
                } else if (act === 'open-route') {
                    if (typeof root.navToView === 'function') root.navToView(el.dataset.route);
                } else if (act === 'review-issue') {
                    const item = findCheck(el.dataset.check);
                    if (item) { STATE.expanded.add(el.dataset.comp); render(); showCheckDetailsModal(item); }
                } else if (act === 'set-baseline') {
                    promoteBaseline(el.dataset.run);
                }
            });
            if (act === 'toggle-comp') {
                el.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        const cid = el.dataset.comp;
                        if (STATE.expanded.has(cid)) STATE.expanded.delete(cid); else STATE.expanded.add(cid);
                        render();
                    }
                });
            }
        });
    }

    document.addEventListener('visibilitychange', () => {
        document.body.classList.toggle('hc-page-hidden', Boolean(document.hidden));
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            if (STATE.modalEl) closeModal();
            else if (STATE.exportMenuOpen) { STATE.exportMenuOpen = false; render(); }
        }
    });

    document.addEventListener('click', (e) => {
        if (STATE.exportMenuOpen && !e.target.closest('.hc-export-wrap')) {
            STATE.exportMenuOpen = false;
            render();
        }
    });

    function syncToolsSummary(data) {
        STATE.toolsSummary = data || null;
        if (STATE.mounted) {
            const view = document.getElementById('viewApplicationHealth');
            if (view && view.classList.contains('active')) render();
        }
    }

    function initHealthCenterV74() {
        STATE.mounted = true;
        refreshAll(false);
    }

    root.initHealthCenterV74 = initHealthCenterV74;
    root.SNMKHealthCenterV74 = { refreshAll, startDiagnosticRun, pauseRun, resumeRun, cancelRun, resetView, syncToolsSummary, STATE };
    root.SNMKHealthCenter = root.SNMKHealthCenterV74;
})(window);
