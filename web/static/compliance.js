/*
 * SNMK - Compliance Mapping (frontend controller)
 *
 * Renders the backend's curated finding-to-control mapping. ADDRESSED is a
 * remediation state, never a compliance claim, and the UI says so.
 */
(function () {
    'use strict';

    let complianceData = null;
    let selectedFramework = null;

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

    const STATUS_CLASS = {
        OPEN_ISSUES: 'ws-sev-critical',
        PARTIALLY_ADDRESSED: 'ws-sev-medium',
        ADDRESSED: 'ws-sev-low',
        NOT_ASSESSED: 'ws-sev-informational'
    };

    async function api(path, options) {
        return apiFetch(path, options).then(async (response) => {
            const text = await response.text();
            let payload = null;
            try { payload = text ? JSON.parse(text) : null; } catch (e) { payload = { detail: text }; }
            if (!response.ok) {
                const detail = (payload && (payload.detail || payload.error)) || ('HTTP ' + response.status);
                throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
            }
            return payload;
        });
    }

    function setStatus(id, text, kind) {
        const el = $(id);
        if (!el) return;
        el.textContent = text;
        el.className = 'mi-status' + (kind ? ' mi-status-' + kind : '');
    }

    window.complianceInit = function () {
        complianceLoad();
        complianceLoadCustom();
    };

    window.complianceLoad = async function () {
        try {
            complianceData = await api('/api/v1/compliance/overview');
            const totals = complianceData.totals || {};
            const set = (id, v) => { const el = $(id); if (el) el.textContent = v; };
            set('complianceTotalFindings', totals.findings ?? 0);
            set('complianceOpenFindings', totals.open_findings ?? 0);
            set('complianceFrameworkCount', Object.keys(complianceData.frameworks || {}).length);

            const frameworks = complianceData.frameworks || {};
            const cards = Object.entries(frameworks).map(([id, fw]) => `
                <div class="mi-stat" style="cursor:pointer;" onclick="complianceSelectFramework('${safe(id)}')">
                    <div class="mi-stat-label">${safe(fw.name)}</div>
                    <div class="mi-stat-value">${safe(fw.remediation_pct)}% addressed</div>
                    <div class="mi-muted">coverage ${safe(fw.coverage_pct)}% &middot; ${safe(fw.controls_assessed)}/${safe(fw.controls_total)} assessed</div>
                    <div class="mi-muted">open ${safe(fw.controls_open)} &middot; partial ${safe(fw.controls_partial)}</div>
                </div>`).join('');
            const grid = $('complianceFrameworkCards');
            if (grid) grid.innerHTML = cards || '<div class="mi-muted">No frameworks available.</div>';

            const select = $('complianceFrameworkSelect');
            if (select) {
                select.innerHTML = Object.entries(frameworks)
                    .map(([id, fw]) => `<option value="${safe(id)}">${safe(fw.name)}</option>`).join('');
                if (!selectedFramework || !frameworks[selectedFramework]) {
                    selectedFramework = Object.keys(frameworks)[0] || null;
                }
                if (selectedFramework) select.value = selectedFramework;
            }
            complianceRenderControls();
        } catch (err) {
            const grid = $('complianceFrameworkCards');
            if (grid) grid.innerHTML = `<div class="mi-muted">Compliance data unavailable: ${safe(err.message)}</div>`;
        }
    };

    window.complianceSelectFramework = function (framework) {
        selectedFramework = framework;
        const select = $('complianceFrameworkSelect');
        if (select && select.value !== framework) select.value = framework;
        complianceRenderControls();
    };

    function complianceRenderControls() {
        const body = $('complianceControlsBody');
        const title = $('complianceControlsTitle');
        const fw = (complianceData && complianceData.frameworks || {})[selectedFramework];
        if (title) title.textContent = fw ? `${fw.name} - Controls` : 'Controls';
        if (!body) return;
        if (!fw) { body.innerHTML = '<tr><td colspan="6" class="mi-muted">Select a framework.</td></tr>'; return; }
        body.innerHTML = (fw.controls || []).map((c) => `
            <tr>
                <td><code>${safe(c.control_id)}</code></td>
                <td>${safe(c.title)}<div class="mi-muted">${safe(c.description || '')}</div></td>
                <td><span class="ws-sev ${STATUS_CLASS[c.status] || 'ws-sev-informational'}">${safe(c.status)}</span></td>
                <td>${safe(c.related_count)}</td>
                <td>${safe(c.open_count)}</td>
                <td class="mi-muted">${safe(Object.entries(c.severities || {}).map(([k, v]) => `${k}:${v}`).join(', ') || '\u2014')}</td>
            </tr>`).join('') || '<tr><td colspan="6" class="mi-muted">No controls in this framework.</td></tr>';
    }

    window.complianceLoadCustom = async function () {
        const body = $('complianceCustomBody');
        try {
            const data = await api('/api/v1/compliance/controls');
            if (!body) return;
            body.innerHTML = (data.controls || []).map((c) => `
                <tr>
                    <td><code>${safe(c.control_id)}</code></td>
                    <td>${safe(c.title)}</td>
                    <td class="mi-muted">${safe([c.match_cwe, c.match_owasp].filter(Boolean).join(' / ') || 'none')}</td>
                    <td><button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="complianceDeleteControl('${safe(c.control_id)}')">Delete</button></td>
                </tr>`).join('') || '<tr><td colspan="4" class="mi-muted">No custom controls.</td></tr>';
        } catch (err) {
            if (body) body.innerHTML = `<tr><td colspan="4" class="mi-muted">Custom controls unavailable: ${safe(err.message)}</td></tr>`;
        }
    };

    window.complianceAddControl = async function () {
        const id = (($('complianceControlId') || {}).value || '').trim();
        const title = (($('complianceControlTitle') || {}).value || '').trim();
        if (!id || !title) { setStatus('complianceCustomStatus', 'Control ID and title are required.', 'error'); return; }
        try {
            await api('/api/v1/compliance/controls', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    control_id: id, title,
                    match_cwe: (($('complianceControlCwe') || {}).value || '').trim() || null,
                    match_owasp: (($('complianceControlOwasp') || {}).value || '').trim() || null
                })
            });
            setStatus('complianceCustomStatus', `Control ${id} saved.`, 'success');
            complianceLoadCustom();
            complianceLoad();
        } catch (err) {
            setStatus('complianceCustomStatus', 'Save failed: ' + err.message, 'error');
        }
    };

    window.complianceDeleteControl = async function (controlId) {
        if (!window.confirm(`Delete custom control ${controlId}?`)) return;
        try {
            await api('/api/v1/compliance/controls/' + encodeURIComponent(controlId), { method: 'DELETE' });
            setStatus('complianceCustomStatus', `Control ${controlId} deleted.`, 'info');
            complianceLoadCustom();
            complianceLoad();
        } catch (err) {
            setStatus('complianceCustomStatus', 'Delete failed: ' + err.message, 'error');
        }
    };

    window.compliancePersist = async function () {
        try {
            const data = await api('/api/v1/compliance/assess', { method: 'POST' });
            setStatus('complianceCustomStatus', `Mapping persisted (${data.persisted_mappings} rows).`, 'success');
            complianceLoad();
        } catch (err) {
            setStatus('complianceCustomStatus', 'Persist failed: ' + err.message, 'error');
        }
    };

    window.complianceExport = function (fmt) {
        window.open(`/api/v1/compliance/export?fmt=${encodeURIComponent(fmt)}`, '_blank', 'noopener');
    };
})();
