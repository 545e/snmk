/*
 * SNMK - Evidence Explorer (frontend controller)
 *
 * Lists redacted, hashed evidence records and re-checks integrity through the
 * backend on every read. Nothing is rendered as HTML without escaping.
 */
(function () {
    'use strict';

    let evRows = [];
    let evSelected = null;

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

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

    window.evInit = function () {
        evLoad();
    };

    window.evLoad = async function () {
        const body = $('evTableBody');
        try {
            const params = new URLSearchParams({ limit: '200' });
            const set = (id, key) => { const el = $(id); if (el && el.value) params.set(key, el.value.trim()); };
            set('evFindingFilter', 'finding_id');
            set('evScanFilter', 'scan_id');
            set('evTypeFilter', 'evidence_type');
            set('evEndpointFilter', 'endpoint');
            set('evStatusFilter', 'http_status_code');
            const data = await api('/api/evidence?' + params.toString());
            evRows = data.evidence || [];
            const verified = evRows.filter((r) => r.integrity_verified === true).length;
            const failed = evRows.filter((r) => r.integrity_verified === false).length;
            const types = new Set(evRows.map((r) => r.evidence_type).filter(Boolean));
            const setText = (id, v) => { const el = $(id); if (el) el.textContent = v; };
            setText('evTotal', evRows.length);
            setText('evVerified', verified);
            setText('evFailed', failed);
            setText('evTypes', types.size);
            setText('evRange', `offset ${data.offset || 0} · limit ${data.limit || 200}`);
            evRenderTable();
        } catch (err) {
            if (body) body.innerHTML = `<tr><td colspan="9" class="mi-muted">Evidence unavailable: ${safe(err.message)}</td></tr>`;
        }
    };

    window.evResetFilters = function () {
        ['evFindingFilter', 'evScanFilter', 'evTypeFilter', 'evEndpointFilter', 'evStatusFilter'].forEach((id) => {
            const el = $(id); if (el) el.value = '';
        });
        evLoad();
    };

    function integrityBadge(value) {
        if (value === true) return '<span class="mi-ok">VERIFIED</span>';
        if (value === false) return '<span class="ws-sev ws-sev-critical">FAILED</span>';
        return '<span class="mi-muted">n/a</span>';
    }

    function evRenderTable() {
        const body = $('evTableBody');
        if (!body) return;
        body.innerHTML = evRows.map((r) => `<tr>
            <td><code>${safe(r.id)}</code></td>
            <td><code>${safe(r.finding_id || '\u2014')}</code><div class="mi-muted">${safe(r.scan_id || '')}</div></td>
            <td class="mi-muted" style="max-width:240px; overflow-wrap:anywhere;">${safe(r.endpoint || '\u2014')}</td>
            <td>${safe(r.http_method || '')} ${safe(r.http_status_code ?? '')}</td>
            <td>${safe(r.evidence_type || '\u2014')}</td>
            <td>${safe(r.source || '\u2014')}</td>
            <td class="mi-muted">${safe((r.collected_at || '').replace('T', ' ').slice(0, 19))}</td>
            <td>${integrityBadge(r.integrity_verified)}</td>
            <td><button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="evView('${safe(r.id)}')">View</button></td>
        </tr>`).join('') || '<tr><td colspan="9" class="mi-muted">No evidence records match the filters.</td></tr>';
    }

    window.evView = async function (evidenceId) {
        const detail = $('evDetail');
        if (detail) detail.textContent = 'Loading ' + evidenceId + '...';
        try {
            const row = await api('/api/evidence/' + encodeURIComponent(evidenceId));
            evSelected = row;
            const meta = [
                ['Evidence ID', row.id], ['Finding', row.finding_id], ['Scan', row.scan_id],
                ['Asset', row.asset], ['Endpoint', row.endpoint], ['Method / status', `${row.http_method || ''} ${row.http_status_code ?? ''}`],
                ['Type', row.evidence_type], ['Source', `${row.source || ''} ${row.source_version || ''}`],
                ['Collected', row.collected_at], ['Collection status', row.collection_status],
                ['Content SHA-256', row.content_sha256],
            ].map(([k, v]) => `<div style="display:flex;gap:10px;padding:3px 0;border-bottom:1px solid var(--border);">
                <span class="mi-muted" style="min-width:140px;">${safe(k)}</span><span style="overflow-wrap:anywhere;">${safe(v ?? '\u2014')}</span></div>`).join('');
            const content = String(row.content || '');
            const preview = content.length > 4000 ? content.slice(0, 4000) + '\n...[truncated in preview]' : content;
            if (detail) {
                detail.innerHTML = `
                    <div style="display:flex; gap:10px; align-items:center; margin-bottom:8px;">
                        <span>Integrity on read:</span>${integrityBadge(row.integrity_verified)}
                        <span class="mi-muted">The hash proves the stored content is unchanged, not that it is true.</span>
                    </div>
                    ${meta}
                    <div class="mi-subtitle">Stored content (already redacted at collection time)</div>
                    <pre class="ws-pre">${safe(preview || '(empty)')}</pre>`;
            }
        } catch (err) {
            if (detail) detail.textContent = 'Could not load evidence: ' + err.message;
        }
    };

    window.evExport = function () {
        if (!evRows.length) { return; }
        const columns = ['id', 'finding_id', 'scan_id', 'asset', 'endpoint', 'http_method', 'http_status_code',
                         'evidence_type', 'source', 'collected_at', 'content_sha256', 'integrity_verified'];
        const csvCell = (v) => {
            const s = String(v ?? '');
            return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
        };
        const lines = [columns.join(',')].concat(evRows.map((r) => columns.map((c) => csvCell(r[c])).join(',')));
        const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = 'snmk_evidence_metadata.csv';
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(link.href);
    };
})();
