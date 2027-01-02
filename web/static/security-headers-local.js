/* SNMK — Free Local Security Headers Analyzer (Manual Import UI)
 * Zero external requests. Redacts cookies/credentials before storage or display.
 */
(function (root) {
    'use strict';

    const SAMPLE_FIXTURE = [
        'HTTP/1.1 200 OK',
        'Content-Type: text/html; charset=utf-8',
        "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'",
        'Strict-Transport-Security: max-age=31536000; includeSubDomains',
        'X-Frame-Options: SAMEORIGIN',
        'X-Content-Type-Options: nosniff',
        'Referrer-Policy: strict-origin-when-cross-origin',
        'Set-Cookie: session_id=SECRET_TOKEN_SAMPLE; HttpOnly; SameSite=Lax',
        'Authorization: Bearer SAMPLE_SECRET_DO_NOT_STORE',
    ].join('\n');

    function esc(v) {
        return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
    }

    function stateStyle(state) {
        if (state === 'present') return 'background:rgba(22,229,138,.15);color:#16e58a;border:1px solid rgba(22,229,138,.35);';
        if (state === 'misconfigured') return 'background:rgba(255,182,64,.15);color:#ffb640;border:1px solid rgba(255,182,64,.38);';
        if (state === 'missing') return 'background:rgba(255,69,100,.15);color:#ff4564;border:1px solid rgba(255,69,100,.38);';
        return 'background:rgba(148,163,184,.15);color:#94a3b8;border:1px solid rgba(148,163,184,.35);';
    }

    function renderResult(data) {
        const box = document.getElementById('wsLocalResult');
        if (!box) return;
        if (data.empty) {
            box.innerHTML = `<div style="padding:12px;border-radius:8px;border:1px solid rgba(255,182,64,.4);background:rgba(255,182,64,.1);color:#ffb640;font-size:12.5px;">No valid HTTP response headers parsed.${data.malformed_lines && data.malformed_lines.length ? ` Skipped ${data.malformed_lines.length} malformed line(s).` : ''}</div>`;
            return;
        }
        const rows = (data.core_summary || []).map(h => `
            <tr>
                <td style="padding:8px 10px;border-bottom:1px solid var(--border);font-weight:700;">${esc(h.header)}</td>
                <td style="padding:8px 10px;border-bottom:1px solid var(--border);"><span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:10.5px;font-weight:800;text-transform:uppercase;${stateStyle(h.state)}">${esc(h.state)}</span></td>
                <td style="padding:8px 10px;border-bottom:1px solid var(--border);font-family:var(--mono,monospace);font-size:11.5px;word-break:break-word;">${h.value ? esc(h.value) : '<span style="color:var(--text-muted);">—</span>'}</td>
                <td style="padding:8px 10px;border-bottom:1px solid var(--border);font-size:11.5px;color:var(--text-muted);">${esc(h.recommendation || 'Looks good.')}</td>
            </tr>`).join('');

        box.innerHTML = `
            <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin:10px 0;">
                <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                    <span style="font-size:18px;font-weight:800;color:#2de2ff;">Grade ${esc(data.grade)}</span>
                    <span style="font-size:13px;font-weight:700;color:var(--text-title);">${esc(data.score)}/100</span>
                    <span style="font-size:11px;padding:2px 8px;border-radius:999px;background:rgba(22,229,138,.12);color:#16e58a;font-weight:700;">${data.redacted_count || 0} secret value(s) redacted</span>
                    ${data.scan_id ? `<span style="font-size:11px;color:var(--text-muted);">Saved: <code>${esc(data.scan_id)}</code></span>` : ''}
                </div>
                <span style="font-size:11px;color:var(--text-muted);">SHA-256: <code>${esc(String(data.evidence_sha256 || '').slice(0, 16))}…</code></span>
            </div>
            ${data.malformed_lines && data.malformed_lines.length ? `<div style="font-size:11.5px;color:#ffb640;margin-bottom:8px;">Skipped ${data.malformed_lines.length} malformed line(s).</div>` : ''}
            <div style="overflow-x:auto;border:1px solid var(--border);border-radius:8px;">
                <table style="width:100%;min-width:620px;border-collapse:collapse;font-size:12px;">
                    <thead>
                        <tr style="background:rgba(15,32,56,.65);text-align:left;color:var(--text-muted);font-size:10.5px;text-transform:uppercase;">
                            <th style="padding:8px 10px;">Header</th>
                            <th style="padding:8px 10px;">State</th>
                            <th style="padding:8px 10px;">Redacted Evidence</th>
                            <th style="padding:8px 10px;">Defensive Recommendation</th>
                        </tr>
                    </thead>
                    <tbody>${rows}</tbody>
                </table>
            </div>
        `;
    }

    async function analyzeLocal() {
        const rawEl = document.getElementById('wsLocalRawHeaders');
        const tgtEl = document.getElementById('wsLocalTargetUrl');
        const asmtEl = document.getElementById('wsLocalAssessmentId');
        const saveEl = document.getElementById('wsLocalSaveHistory');
        const btn = document.getElementById('wsLocalAnalyzeBtn');
        if (!rawEl || !btn) return;
        btn.disabled = true;
        btn.textContent = 'Analyzing…';
        try {
            const fetcher = typeof root.apiFetch === 'function' ? root.apiFetch : fetch;
            const res = await fetcher('/api/v1/security-headers/manual-analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    raw_headers: rawEl.value || '',
                    target_url: (tgtEl && tgtEl.value.trim()) || 'https://manual-import.local/',
                    assessment_id: (asmtEl && asmtEl.value.trim()) || null,
                    save_to_history: saveEl ? !!saveEl.checked : true,
                }),
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
            renderResult(data);
            if (data.scan_id && typeof root.wsLoadHistory === 'function') {
                root.wsLoadHistory();
            }
        } catch (err) {
            const box = document.getElementById('wsLocalResult');
            if (box) box.innerHTML = `<div style="color:#ff4564;font-size:12.5px;">Analysis failed: ${esc(err.message)}</div>`;
        } finally {
            btn.disabled = false;
            btn.textContent = 'Analyze Headers Locally';
        }
    }

    function loadSample() {
        const rawEl = document.getElementById('wsLocalRawHeaders');
        const tgtEl = document.getElementById('wsLocalTargetUrl');
        if (rawEl) rawEl.value = SAMPLE_FIXTURE;
        if (tgtEl && !tgtEl.value) tgtEl.value = 'https://sample.example.test/';
    }

    function clearForm() {
        const rawEl = document.getElementById('wsLocalRawHeaders');
        const box = document.getElementById('wsLocalResult');
        if (rawEl) rawEl.value = '';
        if (box) box.innerHTML = '';
    }

    root.wsLocalAnalyzeHeaders = analyzeLocal;
    root.wsLocalLoadSample = loadSample;
    root.wsLocalClear = clearForm;
})(typeof window !== 'undefined' ? window : globalThis);
