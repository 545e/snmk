/*
 * SNMK - Extended Security Modules view controller.
 *
 * Every value shown here comes from the backend. Nothing is marked
 * "connected" or "healthy" locally: the status cards render exactly what the
 * APIs report, including NOT INSTALLED / NOT CONFIGURED states.
 */

async function _secModRequest(path, options) {
    const res = await apiFetch(path, options || {});
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
        const detail = data && data.detail ? data.detail : `HTTP ${res.status}`;
        throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    return data;
}

function _secModSet(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
}

function _secModPretty(value) {
    try { return JSON.stringify(value, null, 2); } catch (e) { return String(value); }
}

function _secModStatusCard(label, value, tone) {
    const colors = {
        good: { dot: '#10b981', text: '#10b981' },
        warn: { dot: '#f59e0b', text: '#f59e0b' },
        bad: { dot: '#ef4444', text: '#ef4444' },
        info: { dot: '#818cf8', text: '#818cf8' }
    }[tone] || { dot: '#818cf8', text: '#818cf8' };
    return `<div style="background: var(--bg-card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px;">
        <div style="font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: var(--text-muted); margin-bottom: 6px;">${_secModEscape(label)}</div>
        <div style="display: flex; align-items: center; gap: 8px;">
            <span style="width: 8px; height: 8px; border-radius: 50%; background: ${colors.dot}; display: inline-block;"></span>
            <span style="font-size: 13px; font-weight: 700; color: ${colors.text};">${_secModEscape(value)}</span>
        </div>
    </div>`;
}

function _secModToneFromState(state) {
    if (/READY|CONNECTED|ONLINE|installed/i.test(state) && !/NOT/i.test(state)) return 'good';
    if (/NOT INSTALLED|UNAVAILABLE|DISABLED|FAILED/i.test(state)) return 'bad';
    if (/NOT CONFIGURED|LAB|OFFLINE|NO /i.test(state)) return 'warn';
    return 'info';
}

async function loadSecurityModules() {
    const grid = document.getElementById('secModStatusGrid');
    if (!grid) return;
    grid.innerHTML = '<div style="color: var(--text-muted); font-size: 13px;">Loading real module status...</div>';

    const specs = [
        { label: 'Snort IDS', url: '/api/snort/status', state: d => d.installed ? (d.configured ? 'READY' : 'NOT CONFIGURED') : 'NOT INSTALLED' },
        { label: 'Hashcat (offline)', url: '/api/hashcat/status', state: d => d.installed ? 'READY' : 'NOT INSTALLED' },
        { label: 'Hydra (lab only)', url: '/api/hydra/status', state: d => d.execution_enabled ? 'READY (LAB)' : (d.installed ? 'LAB DISABLED' : 'NOT INSTALLED') },
        { label: 'SCA scanners', url: '/api/sca/tools', state: d => `${d.installed} of ${d.total} installed` },
        { label: 'Edge workers', url: '/api/edge/status', state: d => d.enrollment_configured ? `${d.online_workers}/${d.total_workers} online` : 'ENROLMENT DISABLED' },
        { label: 'Slack notifications', url: '/api/notifications/status', state: d => d.configured ? `CONNECTED (${d.auth_method})` : 'NOT CONFIGURED' },
        { label: 'Bettercap sensor', url: '/api/bettercap/status', state: d => d.installed ? (d.configured ? 'SENSOR CONFIGURED' : 'NOT CONFIGURED') : 'NOT INSTALLED' }
    ];

    const results = await Promise.allSettled(specs.map(s => _secModRequest(s.url)));
    grid.innerHTML = specs.map((spec, index) => {
        const result = results[index];
        if (result.status === 'fulfilled') {
            try {
                const state = spec.state(result.value);
                return _secModStatusCard(spec.label, state, _secModToneFromState(state));
            } catch (e) {
                return _secModStatusCard(spec.label, 'UNKNOWN RESPONSE', 'warn');
            }
        }
        return _secModStatusCard(spec.label, 'STATUS UNAVAILABLE', 'bad');
    }).join('');

    // Populate the dork templates from the backend (real template ids).
    try {
        const templates = await _secModRequest('/api/osint/dork/templates');
        const select = document.getElementById('secModDorkTemplate');
        if (select) {
            select.innerHTML = (templates.templates || []).map(t =>
                `<option value="${_secModEscape(t.id)}">${_secModEscape(t.label)}</option>`
            ).join('');
        }
    } catch (e) { /* the builder still works without templates */ }

    // Populate the notification event catalog from the backend.
    try {
        const events = await _secModRequest('/api/notifications/events');
        const select = document.getElementById('secModRuleEvent');
        if (select) {
            select.innerHTML = (events.events || []).map(ev =>
                `<option value="${_secModEscape(ev.type)}">${_secModEscape(ev.label)}</option>`
            ).join('');
        }
    } catch (e) { /* the rule form stays usable with an empty select */ }
}

async function buildSecurityDork() {
    const domain = (document.getElementById('secModDorkDomain') || {}).value || '';
    const template = (document.getElementById('secModDorkTemplate') || {}).value || null;
    if (!domain.trim()) { _secModSet('secModDorkOutput', 'Enter a domain you are authorized to assess.'); return; }
    _secModSet('secModDorkOutput', 'Building...');
    try {
        const data = await _secModRequest('/api/osint/dork/build', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: domain.trim(), template_id: template || undefined })
        });
        _secModSet('secModDorkOutput', `Query:\n${data.query}\n\nOpen in Google (review first):\n${data.search_url}`);
    } catch (e) {
        _secModSet('secModDorkOutput', 'Error: ' + e.message);
    }
}

async function runClickjackingAssessment() {
    const target = (document.getElementById('secModClickTarget') || {}).value || '';
    if (!target.trim()) { _secModSet('secModClickOutput', 'Enter an authorized target URL.'); return; }
    _secModSet('secModClickOutput', 'Assessing...');
    try {
        const data = await _secModRequest('/api/hardening/clickjacking', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target_url: target.trim() })
        });
        if (data.error) { _secModSet('secModClickOutput', 'Error: ' + data.error); return; }
        const findings = (data.findings || []).map(f => `[${f.severity}] ${f.title}\n  ${f.evidence}\n  Fix: ${f.remediation}`).join('\n\n');
        _secModSet('secModClickOutput',
            `Verdict: ${data.verdict}\nHTTP ${data.status_code} - ${data.final_url}\n\n${findings || 'No framing weaknesses were found in the response headers.'}`);
    } catch (e) {
        _secModSet('secModClickOutput', 'Error: ' + e.message);
    }
}

async function analyzeSnortPcap() {
    const pcap = (document.getElementById('secModSnortPcap') || {}).value || '';
    if (!pcap.trim()) { _secModSet('secModSnortOutput', 'Enter the server-side path of a PCAP file.'); return; }
    _secModSet('secModSnortOutput', 'Analyzing...');
    try {
        const data = await _secModRequest('/api/snort/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ pcap_path: pcap.trim() })
        });
        const summary = data.summary || {};
        _secModSet('secModSnortOutput',
            `Status: ${data.status}\n${data.message || ''}\nAlerts: ${summary.total_alerts || 0} (high ${summary.high_priority || 0}, medium ${summary.medium_priority || 0}, low ${summary.low_priority || 0})\n\n${_secModPretty((data.alerts || []).slice(0, 5))}`);
    } catch (e) {
        _secModSet('secModSnortOutput', 'Error: ' + e.message);
    }
}

async function identifySecurityHash() {
    const hash = (document.getElementById('secModHashInput') || {}).value || '';
    if (!hash.trim()) { _secModSet('secModHashOutput', 'Paste a hash to identify.'); return; }
    _secModSet('secModHashOutput', 'Identifying...');
    try {
        const data = await _secModRequest('/api/hashcat/identify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ hash: hash.trim() })
        });
        const candidates = (data.candidates || []).map(c => `mode ${c.mode}: ${c.name}`).join('\n') || 'No matching mode.';
        _secModSet('secModHashOutput', `${candidates}\n\n${data.note || ''}`);
    } catch (e) {
        _secModSet('secModHashOutput', 'Error: ' + e.message);
    }
}

async function runSecurityScaInventory() {
    const path = (document.getElementById('secModScaPath') || {}).value || '';
    if (!path.trim()) { _secModSet('secModScaOutput', 'Enter a path.'); return; }
    _secModSet('secModScaOutput', 'Parsing manifests...');
    try {
        const data = await _secModRequest('/api/sca/inventory', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path: path.trim() })
        });
        const ecosystems = Object.entries(data.by_ecosystem || {}).map(([k, v]) => `${k}: ${v}`).join(', ') || 'none';
        _secModSet('secModScaOutput',
            `Dependencies: ${data.total_dependencies}\nResolved: ${data.resolved_dependencies}\nUnresolved (ranges only): ${data.unresolved_dependencies}\nEcosystems: ${ecosystems}\nFiles parsed: ${(data.parsed_files || []).length}\n\n${(data.unsupported_or_malformed || []).slice(0, 10).join('\n')}`);
    } catch (e) {
        _secModSet('secModScaOutput', 'Error: ' + e.message);
    }
}

async function verifySecurityPipeline() {
    _secModSet('secModVerifyOutput', 'Verifying...');
    try {
        const data = await _secModRequest('/api/verification/pipeline');
        const s = data.summary || {};
        _secModSet('secModVerifyOutput',
            `Overall: ${data.overall}\nDatabase round-trip: ${data.database && data.database.ok ? 'PASS' : 'FAIL'}\nPersistence tables: ${data.persistence_tables && data.persistence_tables.ok ? 'PASS' : 'FAIL'}\nTools: ${s.total_tools} total, ${s.PASS} pass, ${s.UNAVAILABLE} unavailable, ${s.FAIL} fail\n\n${data.note || ''}`);
    } catch (e) {
        _secModSet('secModVerifyOutput', 'Error: ' + e.message);
    }
}

function _secModEscape(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, ch => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));
}

async function loadEdgeWorkersPanel() {
    const out = document.getElementById('secModEdgeOutput');
    if (!out) return;
    out.textContent = 'Loading workers...';
    try {
        const data = await _secModRequest('/api/edge/workers');
        const workers = data.workers || [];
        if (!workers.length) { out.textContent = 'No edge workers are registered.'; return; }
        out.innerHTML = workers.map(w => `
            <div style="display:flex; justify-content:space-between; gap:8px; padding:6px 0; border-bottom:1px solid var(--border);">
                <div>
                    <div style="font-weight:700; color:var(--text-title);">${_secModEscape(w.name)}</div>
                    <div style="font-size:11px; color:var(--text-muted);">${_secModEscape(w.status)} &middot; ${_secModEscape((w.capabilities || []).join(', '))}</div>
                </div>
                ${w.status !== 'REVOKED'
                    ? `<button class="btn btn-secondary" style="padding:4px 8px; font-size:11px;" onclick="revokeEdgeWorker('${_secModEscape(w.worker_id)}')">Revoke</button>`
                    : ''}
            </div>`).join('');
    } catch (e) {
        out.textContent = 'Error: ' + e.message;
    }
}

async function revokeEdgeWorker(workerId) {
    if (!confirm('Revoke worker ' + workerId + '? This takes effect immediately.')) return;
    try {
        await _secModRequest(`/api/edge/workers/${encodeURIComponent(workerId)}/revoke`, { method: 'POST' });
    } catch (e) {
        alert('Revocation failed: ' + e.message);
    }
    loadEdgeWorkersPanel();
}

async function loadNotificationRulesPanel() {
    const out = document.getElementById('secModRulesOutput');
    if (!out) return;
    out.textContent = 'Loading rules...';
    try {
        const data = await _secModRequest('/api/notifications/rules');
        const rules = data.rules || [];
        if (!rules.length) { out.textContent = 'No notification rules exist.'; return; }
        out.innerHTML = rules.map(r => `
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; padding:6px 0; border-bottom:1px solid var(--border);">
                <div>
                    <div style="font-weight:700; color:var(--text-title);">${_secModEscape(r.name)}</div>
                    <div style="font-size:11px; color:var(--text-muted);">${_secModEscape(r.event_type)} &middot; &ge; ${_secModEscape(r.min_severity)} &middot; ${r.enabled ? 'enabled' : 'disabled'}</div>
                </div>
                <div style="display:flex; gap:4px;">
                    <button class="btn btn-secondary" style="padding:4px 8px; font-size:11px;" onclick="toggleNotificationRule('${_secModEscape(r.id)}', ${r.enabled ? 'false' : 'true'})">${r.enabled ? 'Disable' : 'Enable'}</button>
                    <button class="btn btn-secondary" style="padding:4px 8px; font-size:11px;" onclick="deleteNotificationRule('${_secModEscape(r.id)}')">Delete</button>
                </div>
            </div>`).join('');
    } catch (e) {
        out.textContent = 'Error: ' + e.message;
    }
}

async function createNotificationRule() {
    const name = (document.getElementById('secModRuleName') || {}).value || '';
    const eventType = (document.getElementById('secModRuleEvent') || {}).value || '';
    const severity = (document.getElementById('secModRuleSeverity') || {}).value || 'HIGH';
    if (!name.trim() || !eventType) { alert('A rule name and event type are required.'); return; }
    try {
        await _secModRequest('/api/notifications/rules', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: name.trim(), event_type: eventType, min_severity: severity })
        });
        document.getElementById('secModRuleName').value = '';
        loadNotificationRulesPanel();
    } catch (e) {
        alert('Could not create the rule: ' + e.message);
    }
}

async function toggleNotificationRule(ruleId, enabled) {
    try {
        await _secModRequest(`/api/notifications/rules/${encodeURIComponent(ruleId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: enabled })
        });
    } catch (e) {
        alert('Could not update the rule: ' + e.message);
    }
    loadNotificationRulesPanel();
}

async function deleteNotificationRule(ruleId) {
    if (!confirm('Delete this notification rule?')) return;
    try {
        await _secModRequest(`/api/notifications/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
    } catch (e) {
        alert('Could not delete the rule: ' + e.message);
    }
    loadNotificationRulesPanel();
}

async function loadZapStatus() {
    const out = document.getElementById('secModZapOutput');
    if (!out) return;
    out.textContent = 'Checking ZAP...';
    try {
        const data = await _secModRequest('/api/zap/status');
        if (data.connected) {
            out.textContent = `ZAP CONNECTED\nVersion: ${_secModEscape(data.version)}\nPassive records pending: ${_secModEscape(data.passive_records_pending)}`;
        } else {
            out.textContent = `ZAP ${_secModEscape(data.status)}\n${_secModEscape(data.message || '')}`;
        }
    } catch (e) {
        out.textContent = 'Error: ' + e.message;
    }
}

async function loadZapAlerts() {
    const base = (document.getElementById('secModZapBase') || {}).value || '';
    const out = document.getElementById('secModZapOutput');
    if (!out) return;
    out.textContent = 'Loading ZAP alerts...';
    try {
        const query = base.trim() ? '?baseurl=' + encodeURIComponent(base.trim()) : '';
        const data = await _secModRequest('/api/zap/alerts' + query);
        const alerts = data.alerts || [];
        if (!alerts.length) { out.textContent = 'No ZAP alerts were returned.'; return; }
        out.textContent = alerts.map(a => [
            `[${a.severity}] ${a.name}`,
            `  ${a.url || ''}${a.parameter ? ' (' + a.parameter + ')' : ''}`,
            `  ${(a.solution || '').slice(0, 180)}`
        ].join('\n')).join('\n\n');
    } catch (e) {
        out.textContent = 'Error: ' + e.message;
    }
}
