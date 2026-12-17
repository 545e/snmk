/*
 * SNMK - Web Security Headers & Clickjacking Analyzer (frontend controller)
 *
 * Renders only values returned by the backend. No header or finding is ever
 * synthesized here, and clickjacking output is labelled as header evidence.
 */
(function () {
    'use strict';

    let wsCurrentScan = null;
    let wsPollTimer = null;
    let wsAbort = null;

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

    function setStatus(text, kind) {
        const el = $('wsStatus');
        if (!el) return;
        el.textContent = text || '';
        el.className = 'mi-status' + (kind ? ' mi-status-' + kind : '');
    }

    function setProgress(pct) {
        const bar = $('wsProgressBar');
        if (bar) bar.style.width = Math.max(0, Math.min(100, pct)) + '%';
    }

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

    window.wsInit = function () {
        wsLoadHistory();
        const lab = $('wsLabMode');
        if (lab && !lab._wired) {
            lab._wired = true;
            lab.addEventListener('change', () => {
                const ind = $('wsLabIndicator');
                if (ind) ind.textContent = 'Lab mode: ' + (lab.checked ? 'on (private targets allowed)' : 'off');
            });
        }
    };

    window.wsStartScan = async function (scanType) {
        const target = (($('wsTargetInput') || {}).value || '').trim();
        if (!target) { setStatus('Enter a target URL first.', 'error'); return; }
        if (!(($('wsAuthConfirm') || {}).checked)) { setStatus('Confirm you are authorized to test this target.', 'error'); return; }
        const body = {
            target_url: target,
            authorization_confirmed: true,
            lab_mode: !!($('wsLabMode') || {}).checked,
            profile: ($('wsProfileSelect') || {}).value || 'standard',
            assessment_id: (($('wsAssessmentId') || {}).value || '').trim() || null,
            background: true
        };
        const endpoint = scanType === 'clickjacking' ? '/api/v1/clickjacking/scans' : '/api/v1/security-headers/scans';
        $('wsStartBtn').disabled = true;
        $('wsClickjackBtn').disabled = true;
        $('wsCancelBtn').disabled = false;
        setProgress(10);
        setStatus('Scan queued...', 'info');
        try {
            const created = await api(endpoint, {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
            });
            const scanId = created.scan_id;
            setStatus(`Scan ${scanId} running...`, 'info');
            setProgress(35);
            wsAbort = scanId;
            await wsPollScan(scanId);
        } catch (err) {
            console.error('[WebSec] scan failed', err);
            setStatus('Scan failed: ' + err.message, 'error');
            setProgress(0);
        } finally {
            wsAbort = null;
            $('wsStartBtn').disabled = false;
            $('wsClickjackBtn').disabled = false;
            $('wsCancelBtn').disabled = true;
        }
    };

    async function wsPollScan(scanId) {
        for (let attempt = 0; attempt < 80; attempt += 1) {
            if (wsAbort !== scanId) return;
            const scan = await api('/api/v1/security-headers/scans/' + encodeURIComponent(scanId));
            if (scan.status === 'COMPLETED') {
                setProgress(100);
                setStatus(`Scan ${scanId} completed (score ${scan.score}, grade ${scan.grade}).`, 'success');
                wsRender(scan);
                wsLoadHistory();
                return;
            }
            if (scan.status === 'FAILED' || scan.status === 'CANCELLED') {
                setProgress(100);
                setStatus(`Scan ${scanId} ${scan.status.toLowerCase()}: ${scan.error_message || 'no details'}.`, 'error');
                wsLoadHistory();
                return;
            }
            setProgress(35 + Math.min(55, attempt * 2));
            await new Promise((resolve) => setTimeout(resolve, 1000));
        }
        setStatus('Scan is taking longer than expected; check history later.', 'error');
    }

    window.wsCancelScan = async function () {
        const scanId = wsAbort;
        if (!scanId) { setStatus('Nothing to cancel.', 'info'); return; }
        try {
            await api('/api/v1/security-scans/' + encodeURIComponent(scanId) + '/cancel', { method: 'POST' });
            setStatus('Cancellation requested.', 'info');
            wsAbort = null;
        } catch (err) {
            setStatus('Cancel failed: ' + err.message, 'error');
        }
    };

    window.wsRetest = function () {
        if (!wsCurrentScan) return;
        $('wsTargetInput').value = wsCurrentScan.target_url || '';
        $('wsAuthConfirm').checked = true;
        wsStartScan(wsCurrentScan.scan_type === 'clickjacking' ? 'clickjacking' : 'headers');
    };

    // ---- rendering ---------------------------------------------------------
    window.wsRender = function (scan) {
        wsCurrentScan = scan;
        const set = (id, value) => { const el = $(id); if (el) el.textContent = (value === null || value === undefined || value === '') ? '\u2014' : String(value); };
        set('wsScore', scan.score !== null ? `${scan.score}/100` : '\u2014');
        set('wsGrade', scan.grade);
        set('wsHttpStatus', scan.status_code);
        set('wsFinalUrl', scan.final_url);
        set('wsEvidenceHash', scan.evidence_sha256);
        set('wsScannerVersion', 'websec-headers/1.0.0');
        wsRenderFindings();
        wsRenderObservations();
        wsRenderClickjacking(scan.clickjacking);
        const evidence = (scan.observations || []).length ? scan : null;
        wsRenderMetadata(evidence);
        for (const id of ['wsExportJson', 'wsExportCsv', 'wsExportHtml', 'wsExportPdf', 'wsPrintBtn',
                          'wsRetestBtn', 'wsCompareBtn', 'wsAiBtn']) {
            const el = $(id); if (el) el.disabled = false;
        }
        $('wsComparePanel').textContent = 'No comparison yet.';
        $('wsAiAnswer').textContent = 'Ask a question about this scan.';
    };

    window.wsRenderFindings = function () {
        const body = $('wsFindingsBody');
        if (!body || !wsCurrentScan) return;
        const filter = (($('wsSeverityFilter') || {}).value || '').toLowerCase();
        const findings = (wsCurrentScan.findings || []).filter((f) => !filter || (f.severity || '').toLowerCase() === filter);
        body.innerHTML = findings.map((f) => `<tr>
            <td><span class="ws-sev ws-sev-${safe((f.severity || '').toLowerCase())}">${safe(f.severity)}</span></td>
            <td><strong>${safe(f.title)}</strong><div class="mi-muted">${safe(f.evidence || '')}</div></td>
            <td class="mi-muted">${safe(f.verification || '')}</td>
        </tr>`).join('') || '<tr><td colspan="3" class="mi-muted">No findings for this filter.</td></tr>';
        const remediation = $('wsRemediationList');
        if (remediation) {
            const seen = new Set();
            const items = [];
            (wsCurrentScan.findings || []).forEach((f) => {
                if (f.remediation && !seen.has(f.remediation)) {
                    seen.add(f.remediation);
                    items.push(`<li><strong>${safe(f.title)}</strong>: ${safe(f.remediation)}</li>`);
                }
            });
            remediation.innerHTML = items.join('') || '<li class="mi-muted">No remediation needed for the observed headers.</li>';
        }
    };

    function wsRenderObservations() {
        const body = $('wsObservationsBody');
        if (!body || !wsCurrentScan) return;
        body.innerHTML = (wsCurrentScan.observations || []).map((o) => `<tr>
            <td><strong>${safe(o.header)}</strong></td>
            <td>${safe(o.status)}</td>
            <td>${safe(o.risk)}</td>
            <td class="mi-muted" style="max-width:320px; overflow-wrap:anywhere;">${safe(o.value || '\u2014')}</td>
            <td>${safe(o.cwe || '\u2014')}</td>
            <td class="mi-muted">${safe(o.verification || '')}</td>
        </tr>`).join('') || '<tr><td colspan="6" class="mi-muted">No observations.</td></tr>';
    }

    function wsRenderClickjacking(cj) {
        const panel = $('wsClickjackingPanel');
        if (!panel) return;
        if (!cj) { panel.textContent = 'Clickjacking was not assessed for this scan profile.'; return; }
        panel.innerHTML = `
            <div><strong>Verdict:</strong> ${safe(cj.verdict)}</div>
            <div><strong>Header protection:</strong> ${safe(cj.header_protection)}</div>
            <div><strong>Exploitability:</strong> ${safe(cj.exploitability)} <em>(not browser-verified)</em></div>
            <div><strong>X-Frame-Options:</strong> ${safe(cj.x_frame_options || 'absent')}</div>
            <div><strong>frame-ancestors:</strong> ${safe((cj.frame_ancestors_json || []).join(' ') || 'absent')}</div>
            <div><strong>Conflicting policies:</strong> ${cj.conflicting_policies ? 'yes' : 'no'}</div>
            <div class="mi-muted" style="margin-top:6px;">${safe(cj.limitations || '')}</div>`;
    }

    function wsRenderMetadata(scan) {
        const pre = $('wsMetadataPre');
        if (!pre) return;
        if (!scan) { pre.textContent = 'No evidence yet.'; return; }
        pre.textContent = JSON.stringify({
            scan_id: scan.scan_id, target_url: scan.target_url, final_url: scan.final_url,
            status_code: scan.status_code, method: scan.method, scanner_version: scan.scanner_version,
            authorization_scope: scan.authorization_scope, lab_mode: !!scan.lab_mode,
            evidence_sha256: scan.evidence_sha256, limits: scan.limits_json,
            created_at: scan.created_at, completed_at: scan.completed_at,
            redirect_chain: (scan.evidence_metadata || {}).redirect_chain || [],
            addresses: (scan.evidence_metadata || {}).addresses || {},
            elapsed_ms: (scan.evidence_metadata || {}).elapsed_ms,
            bytes_read: (scan.evidence_metadata || {}).bytes_read,
            truncated: (scan.evidence_metadata || {}).truncated,
            headers: (scan.evidence_metadata || {}).headers || {}
        }, null, 2);
        const chain = $('wsRedirectChain');
        if (chain) {
            const hops = ((scan.evidence_metadata || {}).redirect_chain) || [];
            chain.innerHTML = hops.length
                ? hops.map((h) => `<li>${safe(h.status)} ${safe(h.url)} &rarr; ${safe(h.location)}</li>`).join('')
                : '<li class="mi-muted">No redirects were followed.</li>';
        }
    }

    // ---- history / open / delete ---------------------------------------------
    window.wsLoadHistory = async function () {
        const body = $('wsHistoryBody');
        try {
            const data = await api('/api/v1/security-scans?limit=25');
            if (!body) return;
            body.innerHTML = (data.items || []).map((item) => `<tr>
                <td><code>${safe(item.scan_id)}</code></td>
                <td>${safe(item.scan_type)}</td>
                <td class="mi-muted" style="max-width:260px; overflow-wrap:anywhere;">${safe(item.target_url)}</td>
                <td>${safe(item.status)}</td>
                <td>${item.score !== null && item.score !== undefined ? safe(item.score) + ' (' + safe(item.grade || '') + ')' : '\u2014'}</td>
                <td class="mi-muted">${safe((item.created_at || '').replace('T', ' ').slice(0, 19))}</td>
                <td><button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="wsOpenScan('${safe(item.scan_id)}')">Open</button>
                    <button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="wsDeleteScan('${safe(item.scan_id)}')">Delete</button></td>
            </tr>`).join('') || '<tr><td colspan="7" class="mi-muted">No scans yet.</td></tr>';
        } catch (err) {
            if (body) body.innerHTML = `<tr><td colspan="7" class="mi-muted">History unavailable: ${safe(err.message)}</td></tr>`;
        }
    };

    window.wsOpenScan = async function (scanId) {
        try {
            const scan = await api('/api/v1/security-headers/scans/' + encodeURIComponent(scanId));
            wsRender(scan);
            setStatus(`Loaded scan ${scanId}.`, 'info');
        } catch (err) {
            setStatus('Could not load scan: ' + err.message, 'error');
        }
    };

    window.wsDeleteScan = async function (scanId) {
        if (!window.confirm('Delete scan ' + scanId + ' and its evidence? This cannot be undone.')) return;
        try {
            await api('/api/v1/security-scans/' + encodeURIComponent(scanId), { method: 'DELETE' });
            setStatus('Deleted ' + scanId, 'info');
            wsLoadHistory();
        } catch (err) {
            setStatus('Delete failed: ' + err.message, 'error');
        }
    };

    // ---- exports / print / compare / AI ---------------------------------------
    window.wsExport = function (fmt) {
        if (!wsCurrentScan) return;
        const url = `/api/v1/security-scans/${encodeURIComponent(wsCurrentScan.scan_id)}/report?fmt=${encodeURIComponent(fmt)}`;
        window.open(url, '_blank', 'noopener');
    };

    window.wsPrint = async function () {
        if (!wsCurrentScan) return;
        try {
            const response = await apiFetch(`/api/v1/security-scans/${encodeURIComponent(wsCurrentScan.scan_id)}/report?fmt=html`);
            const html = await response.text();
            const win = window.open('', '_blank');
            if (!win) { setStatus('Popup blocked: allow popups to print the report.', 'error'); return; }
            win.document.write(html);
            win.document.close();
            win.focus();
            win.print();
        } catch (err) {
            setStatus('Print failed: ' + err.message, 'error');
        }
    };

    window.wsCompare = async function () {
        if (!wsCurrentScan) return;
        const panel = $('wsComparePanel');
        try {
            const data = await api('/api/v1/security-scans/' + encodeURIComponent(wsCurrentScan.scan_id) + '/compare');
            if (!data.available) { panel.textContent = data.note || 'No previous scan.'; return; }
            const delta = data.score_delta > 0 ? `+${data.score_delta}` : String(data.score_delta);
            panel.innerHTML = `
                <div><strong>Compared with</strong> ${safe(data.previous_scan_id)}: score ${safe(data.score_before)} &rarr; ${safe(data.score_after)} (${safe(delta)})</div>
                <div><strong>New findings:</strong> ${safe((data.new_findings || []).join('; ') || 'none')}</div>
                <div><strong>Resolved:</strong> ${safe((data.resolved_findings || []).join('; ') || 'none')}</div>
                <div><strong>Changed headers:</strong> ${safe((data.header_changes || []).map((h) => `${h.header} ${h.before}→${h.after}`).join('; ') || 'none')}</div>`;
        } catch (err) {
            if (panel) panel.textContent = 'Comparison failed: ' + err.message;
        }
    };

    window.wsExplain = async function () {
        if (!wsCurrentScan) return;
        const answer = $('wsAiAnswer');
        if (answer) answer.textContent = 'Analyzing stored evidence...';
        try {
            const data = await api('/api/v1/security-scans/' + encodeURIComponent(wsCurrentScan.scan_id) + '/explain', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ question: (($('wsAiQuestion') || {}).value || '').trim() || null })
            });
            if (answer) {
                answer.innerHTML = `<div class="mi-muted">${safe(data.provider)} / ${safe(data.model)} (${safe(data.status)}) - evidence ${safe((data.evidence_used || '').slice(0, 16))}...</div>
                    <div style="white-space:pre-wrap; margin-top:6px;">${safe(data.answer)}</div>`;
            }
        } catch (err) {
            if (answer) answer.textContent = 'AI explanation failed: ' + err.message;
        }
    };
})();
