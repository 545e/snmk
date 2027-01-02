/* SNMK V7.6 — Centralized API + MCP + OAuth + Expiry/Quota Drawer Extensions
 * Enhances API Manager V7.3 (api-connections-v63.js) without altering V7.3 layout,
 * midnight-blue theme, glass icons, or existing provider table.
 */
(function (root) {
    'use strict';

    const API_V76 = '/api/integrations/v76';
    const CACHE = { overview: null, byPid: {}, lastLoaded: 0 };

    function esc(v) {
        return String(v ?? '').replace(/[&<>"']/g, function (c) {
            return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
        });
    }

    function activeWorkspace() {
        const sel = document.getElementById('topbarWorkspaceSelect');
        return (sel && sel.value) ? sel.value : 'ws_default';
    }

    async function v76Fetch(path, opts) {
        const options = Object.assign({ method: 'GET', headers: {} }, opts || {});
        options.headers = Object.assign({ 'X-Workspace-Id': activeWorkspace() }, options.headers || {});
        if (options.body && typeof options.body !== 'string') {
            options.headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify(options.body);
        }
        const fetcher = typeof root.apiFetch === 'function' ? root.apiFetch : fetch;
        const res = await fetcher(API_V76 + path, options);
        let data = {};
        try { data = await res.json(); } catch (_e) { data = {}; }
        if (!res.ok) throw new Error(data.detail || data.message || ('HTTP ' + res.status));
        return data;
    }

    async function loadOverview() {
        try {
            const ov = await v76Fetch('/overview');
            CACHE.overview = ov;
            CACHE.byPid = {};
            (ov.providers || []).forEach(p => { CACHE.byPid[String(p.provider_id || '').toLowerCase()] = p; });
            CACHE.lastLoaded = Date.now();
            return ov;
        } catch (err) {
            console.warn('V7.6 overview fetch failed:', err);
            return null;
        }
    }

    function getProvider(pid) {
        return CACHE.byPid[String(pid || '').toLowerCase()] || null;
    }

    function renderMethodAndSubBadges(v76) {
        if (!v76) return '';
        const methods = (v76.method_badges || []).map(m =>
            `<span class="v63-chip" style="padding:2px 6px;font-size:9.5px;border-color:rgba(40,223,255,.32);color:#28DFFF;">${esc(m)}</span>`
        ).join('');
        const sub = v76.subscription_badge
            ? `<span class="v63-chip" style="padding:2px 6px;font-size:9.5px;border-color:rgba(167,139,250,.32);color:#c4b5fd;">${esc(v76.subscription_badge)}</span>`
            : '';
        return methods + sub;
    }

    function renderOAuthTab(pid, v76) {
        const oa = v76 && v76.oauth;
        if (!oa) {
            return `<div class="v63-prov-meta">Official OAuth authorization is not offered for <code>${esc(pid)}</code>.</div>`;
        }
        const stColor = oa.status === 'oauth_connected' ? '#24E1B1' : (oa.status === 'revoked' ? '#FF526D' : '#FFB84D');
        return `
            <div class="v63-diag-row"><span>OAuth Status</span><strong style="color:${stColor};">${esc(oa.status)}</strong></div>
            <div class="v63-diag-row"><span>PKCE S256</span><strong>${oa.pkce_supported ? 'Enabled (S256)' : 'Client Credentials'}</strong></div>
            <div class="v63-diag-row"><span>Scopes</span><code>${esc((oa.scopes || []).join(' '))}</code></div>
            <div class="v63-diag-row"><span>Notes</span><strong style="max-width:250px;">${esc(oa.notes || '')}</strong></div>
            <div style="display:flex;flex-direction:column;gap:8px;margin-top:8px;">
                <input type="text" id="v76OAuthClientId" class="v63-input" placeholder="Registered OAuth Client ID (optional for preview)" style="width:100%;">
                <div style="display:flex;gap:8px;flex-wrap:wrap;">
                    <button type="button" class="v63-btn v63-btn-sm v63-btn-primary" id="v76OAuthStartBtn">Connect Account / Authorize</button>
                    ${oa.status === 'oauth_connected' ? `<button type="button" class="v63-btn v63-btn-sm" id="v76OAuthRevokeBtn">Revoke Token</button>` : ''}
                    ${oa.docs_url ? `<a href="${esc(oa.docs_url)}" target="_blank" rel="noopener noreferrer" class="v63-btn v63-btn-sm" style="text-decoration:none;">OAuth Docs ↗</a>` : ''}
                </div>
                <div id="v76OAuthMsg" class="v63-prov-meta" style="white-space:pre-wrap;"></div>
            </div>
        `;
    }

    function renderMCPTab(pid, v76) {
        const m = v76 && v76.mcp;
        if (!m) {
            return `<div class="v63-prov-meta">No approved official MCP server is registered for <code>${esc(pid)}</code>.</div>`;
        }
        const stColor = m.status === 'mcp_connected' ? '#24E1B1' : (m.status === 'test_blocked' ? '#FF526D' : '#28DFFF');
        const caps = m.capabilities || [];
        const allowed = new Set(m.allowed_tools || []);
        return `
            <div class="v63-diag-row"><span>MCP Server</span><strong>${esc(m.server_name)}</strong></div>
            <div class="v63-diag-row"><span>Publisher</span><strong>${esc(m.publisher)}</strong></div>
            <div class="v63-diag-row"><span>Transport</span><code>${esc(m.transport)}</code></div>
            <div class="v63-diag-row"><span>Status</span><strong style="color:${stColor};">${esc(m.status)}</strong></div>
            <div class="v63-diag-row"><span>Auth Requirement</span><strong style="max-width:250px;">${esc(m.auth_requirement)}</strong></div>
            <div class="v63-diag-row"><span>Last Summary</span><strong style="max-width:250px;">${esc(m.last_summary || 'Not tested yet')}</strong></div>
            ${m.transport === 'streamable_http' && !m.endpoint_url ? `<input type="text" id="v76McpEndpoint" class="v63-input" value="${esc(m.custom_endpoint || '')}" placeholder="https://your-host/api/agent_builder/mcp" style="width:100%;margin-top:6px;">` : ''}
            <div style="margin-top:8px;">
                <div style="font-size:11.5px;font-weight:700;color:var(--v63-text);margin-bottom:4px;">Approved Read-Only Tool Permissions</div>
                <div style="display:flex;flex-direction:column;gap:4px;">
                    ${caps.map(t => `<label style="display:flex;align-items:center;gap:7px;font-size:12px;color:var(--v63-text-2);"><input type="checkbox" class="v76-mcp-tool-cb" value="${esc(t)}"${allowed.has(t) ? ' checked' : ''}> <code>${esc(t)}</code> (read-only)</label>`).join('')}
                </div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;">
                <button type="button" class="v63-btn v63-btn-sm v63-btn-primary" id="v76McpConnectBtn">Connect &amp; Verify MCP</button>
                <button type="button" class="v63-btn v63-btn-sm" id="v76McpSavePermsBtn">Save Permissions</button>
                ${m.status === 'mcp_connected' ? `<button type="button" class="v63-btn v63-btn-sm" id="v76McpDisconnectBtn">Disconnect</button>` : ''}
                ${m.docs_url ? `<a href="${esc(m.docs_url)}" target="_blank" rel="noopener noreferrer" class="v63-btn v63-btn-sm" style="text-decoration:none;">MCP Docs ↗</a>` : ''}
            </div>
            <div id="v76McpMsg" class="v63-prov-meta" style="margin-top:6px;white-space:pre-wrap;"></div>
        `;
    }

    function renderExpiryQuotaTab(pid, v76) {
        if (!v76) return `<div class="v63-prov-meta">V7.6 metadata loading…</div>`;
        const exp = v76.expiry || {};
        const pol = v76.policy || {};
        const qc = v76.quota_cost || {};
        const expColor = exp.status === 'valid' ? '#24E1B1' : (exp.status === 'expiring_soon' ? '#FFB84D' : (exp.status === 'expired' || exp.status === 'revoked' ? '#FF526D' : '#94a3b8'));
        return `
            <div class="v63-diag-row"><span>Credential Expiry</span><strong style="color:${expColor};">${esc(exp.label || 'Unknown expiry')}${exp.days_remaining != null ? ` (${exp.days_remaining}d)` : ''}</strong></div>
            <div class="v63-diag-row"><span>Last Rotated</span><strong>${esc(pol.last_rotated_at ? pol.last_rotated_at.slice(0, 19).replace('T', ' ') : 'Not recorded')}</strong></div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:4px;">
                <input type="date" id="v76ExpiryDate" class="v63-input" value="${esc((pol.expires_at || '').slice(0, 10))}">
                <select id="v76ReminderDays" class="v63-select">
                    ${[30, 14, 7, 3, 1].map(d => `<option value="${d}"${Number(pol.reminder_days || 14) === d ? ' selected' : ''}>Remind ${d}d before</option>`).join('')}
                </select>
                <button type="button" class="v63-btn v63-btn-sm v63-btn-primary" id="v76SaveExpiryBtn">Save Expiry</button>
                <button type="button" class="v63-btn v63-btn-sm" id="v76MarkRotatedBtn">Mark Rotated</button>
            </div>
            <hr style="border:0;border-top:1px solid var(--v63-border);margin:10px 0;">
            <div class="v63-diag-row"><span>Quota Source</span><code>${esc(qc.quota_source || 'unknown')}</code></div>
            <div class="v63-diag-row"><span>Pricing Model</span><strong>${esc(qc.pricing_model || 'unknown')}${qc.billing_required ? ' (billing required)' : ''}</strong></div>
            <div class="v63-diag-row"><span>Estimated Cost</span><strong>${esc(qc.estimated_cost || 'unknown')}</strong></div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px;">
                <input type="number" step="0.01" min="0" id="v76BudgetUsd" class="v63-input" placeholder="Monthly budget USD" value="${pol.monthly_budget_usd != null ? esc(pol.monthly_budget_usd) : ''}" style="width:150px;">
                <label style="font-size:12px;color:var(--v63-text-2);display:inline-flex;align-items:center;gap:5px;"><input type="checkbox" id="v76BillableTests"${pol.billable_tests_enabled ? ' checked' : ''}> Allow billable tests</label>
                <button type="button" class="v63-btn v63-btn-sm" id="v76SaveBudgetBtn">Save Guard</button>
            </div>
            <hr style="border:0;border-top:1px solid var(--v63-border);margin:10px 0;">
            <div class="v63-diag-row"><span>Connection Order</span><strong>API-First → Keyless → OAuth → MCP → Local</strong></div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:4px;">
                <label style="font-size:12px;color:var(--v63-text-2);display:inline-flex;align-items:center;gap:5px;"><input type="checkbox" id="v76FallbackEnabled"${pol.fallback_enabled ? ' checked' : ''}> Enable authorized fallback</label>
                <button type="button" class="v63-btn v63-btn-sm" id="v76SaveFallbackBtn">Save Fallback</button>
            </div>
            <div id="v76PolicyMsg" class="v63-prov-meta" style="margin-top:6px;"></div>
        `;
    }

    function bindDrawerTabEvents(drawer, pid, refreshCb) {
        const msg = (id, text) => { const el = drawer.querySelector(id); if (el) el.textContent = text; };

        const oaBtn = drawer.querySelector('#v76OAuthStartBtn');
        if (oaBtn) oaBtn.addEventListener('click', async () => {
            const cid = (drawer.querySelector('#v76OAuthClientId') || {}).value || '';
            try {
                const res = await v76Fetch(`/oauth/${encodeURIComponent(pid)}/authorize`, { method: 'POST', body: { client_id: cid } });
                if (res.ready && res.authorization_url) {
                    msg('#v76OAuthMsg', 'PKCE authorization URL ready. Opening official provider consent...');
                    window.open(res.authorization_url, '_blank', 'noopener,noreferrer');
                } else {
                    msg('#v76OAuthMsg', res.message || 'Client ID required.');
                }
            } catch (e) { msg('#v76OAuthMsg', e.message); }
        });

        const oaRev = drawer.querySelector('#v76OAuthRevokeBtn');
        if (oaRev) oaRev.addEventListener('click', async () => {
            try {
                await v76Fetch(`/oauth/${encodeURIComponent(pid)}/revoke`, { method: 'POST' });
                await loadOverview();
                if (refreshCb) refreshCb();
            } catch (e) { msg('#v76OAuthMsg', e.message); }
        });

        const mcpConn = drawer.querySelector('#v76McpConnectBtn');
        if (mcpConn) mcpConn.addEventListener('click', async () => {
            const ep = (drawer.querySelector('#v76McpEndpoint') || {}).value || '';
            const allowed = Array.from(drawer.querySelectorAll('.v76-mcp-tool-cb:checked')).map(c => c.value);
            msg('#v76McpMsg', 'Connecting & verifying read-only MCP capabilities...');
            try {
                const res = await v76Fetch(`/mcp/${encodeURIComponent(pid)}/connect`, { method: 'POST', body: { custom_endpoint: ep, allowed_tools: allowed } });
                await loadOverview();
                msg('#v76McpMsg', (res.result && res.result.summary) || 'MCP check complete.');
                if (refreshCb) refreshCb();
            } catch (e) { msg('#v76McpMsg', e.message); }
        });

        const mcpPerms = drawer.querySelector('#v76McpSavePermsBtn');
        if (mcpPerms) mcpPerms.addEventListener('click', async () => {
            const allowed = Array.from(drawer.querySelectorAll('.v76-mcp-tool-cb:checked')).map(c => c.value);
            try {
                await v76Fetch(`/mcp/${encodeURIComponent(pid)}/permissions`, { method: 'POST', body: { allowed_tools: allowed, read_only_only: true } });
                await loadOverview();
                msg('#v76McpMsg', 'MCP read-only tool permissions saved.');
            } catch (e) { msg('#v76McpMsg', e.message); }
        });

        const mcpDisc = drawer.querySelector('#v76McpDisconnectBtn');
        if (mcpDisc) mcpDisc.addEventListener('click', async () => {
            try {
                await v76Fetch(`/mcp/${encodeURIComponent(pid)}/disconnect`, { method: 'POST' });
                await loadOverview();
                if (refreshCb) refreshCb();
            } catch (e) { msg('#v76McpMsg', e.message); }
        });

        const expSave = drawer.querySelector('#v76SaveExpiryBtn');
        if (expSave) expSave.addEventListener('click', async () => {
            const d = (drawer.querySelector('#v76ExpiryDate') || {}).value || null;
            const rem = Number((drawer.querySelector('#v76ReminderDays') || {}).value || 14);
            try {
                await v76Fetch(`/providers/${encodeURIComponent(pid)}/expiry`, { method: 'POST', body: { expires_at: d ? `${d}T00:00:00Z` : null, reminder_days: rem } });
                await loadOverview();
                msg('#v76PolicyMsg', 'Credential expiry settings saved.');
                if (refreshCb) refreshCb();
            } catch (e) { msg('#v76PolicyMsg', e.message); }
        });

        const rotBtn = drawer.querySelector('#v76MarkRotatedBtn');
        if (rotBtn) rotBtn.addEventListener('click', async () => {
            try {
                await v76Fetch(`/providers/${encodeURIComponent(pid)}/expiry`, { method: 'POST', body: { mark_rotated: true, reminder_days: 14 } });
                await loadOverview();
                if (refreshCb) refreshCb();
            } catch (e) { msg('#v76PolicyMsg', e.message); }
        });

        const bdgBtn = drawer.querySelector('#v76SaveBudgetBtn');
        if (bdgBtn) bdgBtn.addEventListener('click', async () => {
            const raw = (drawer.querySelector('#v76BudgetUsd') || {}).value;
            const bill = Boolean((drawer.querySelector('#v76BillableTests') || {}).checked);
            try {
                await v76Fetch(`/providers/${encodeURIComponent(pid)}/budget`, { method: 'POST', body: { monthly_budget_usd: raw ? Number(raw) : null, billable_tests_enabled: bill } });
                await loadOverview();
                msg('#v76PolicyMsg', 'Budget & billable-test guard saved.');
            } catch (e) { msg('#v76PolicyMsg', e.message); }
        });

        const fbBtn = drawer.querySelector('#v76SaveFallbackBtn');
        if (fbBtn) fbBtn.addEventListener('click', async () => {
            const en = Boolean((drawer.querySelector('#v76FallbackEnabled') || {}).checked);
            try {
                await v76Fetch(`/providers/${encodeURIComponent(pid)}/fallback`, { method: 'POST', body: { fallback_enabled: en, preferred_method: 'api_first' } });
                await loadOverview();
                msg('#v76PolicyMsg', `Authorized fallback ${en ? 'enabled' : 'disabled'}.`);
            } catch (e) { msg('#v76PolicyMsg', e.message); }
        });
    }

    async function runSafeTestAll() {
        return v76Fetch('/test-safe-all', { method: 'POST' });
    }

    async function openApprovalCenterModal() {
        const existing = document.getElementById('v77ApprovalModal');
        if (existing) existing.remove();
        const modal = document.createElement('div');
        modal.id = 'v77ApprovalModal';
        modal.style.cssText = 'position:fixed;inset:0;background:rgba(2,7,15,0.82);backdrop-filter:blur(6px);display:flex;align-items:center;justify-content:center;padding:16px;z-index:16000;';
        modal.innerHTML = `<div style="background:#0B1B30;border:1px solid #2C4E73;border-radius:14px;max-width:960px;width:100%;max-height:88vh;display:flex;flex-direction:column;overflow:hidden;color:#EFF7FF;">
            <div style="display:flex;align-items:center;justify-content:space-between;padding:13px 18px;border-bottom:1px solid #213951;background:#0F233C;">
                <div><h3 style="margin:0;font-size:15px;">User Login &amp; Approval Center</h3><div style="font-size:12px;color:#9FB4CC;">Classifications A–I · Official registration links &amp; required owner approvals</div></div>
                <button type="button" id="v77AppClose" class="v63-btn v63-btn-sm">✕</button>
            </div>
            <div id="v77AppBody" style="padding:14px 18px;overflow:auto;font-size:12.5px;">Loading approval queue…</div>
        </div>`;
        document.body.appendChild(modal);
        modal.querySelector('#v77AppClose').addEventListener('click', () => modal.remove());
        modal.addEventListener('click', (e) => { if (e.target === modal) modal.remove(); });
        try {
            const q = await v76Fetch('/approval-queue');
            const rows = (q.items || []).map(it => `<tr>
                <td><strong>${esc(it.name)}</strong><br><code>${esc(it.provider_id)}</code></td>
                <td><span class="v63-chip">${esc(it.classification_code)}: ${esc(it.classification_label)}</span></td>
                <td>${esc(it.free_or_paid)}</td>
                <td>${it.approval_required ? '<strong style="color:#FFB84D;">Yes</strong>' : 'No'}</td>
                <td>${esc(it.required_user_action)}</td>
                <td>${it.registration_url ? `<a href="${esc(it.registration_url)}" target="_blank" rel="noopener noreferrer" style="color:#28DFFF;">Register ↗</a>` : '—'}</td>
            </tr>`).join('');
            modal.querySelector('#v77AppBody').innerHTML = `
                <div style="margin-bottom:10px;color:#9FB4CC;">Total: <strong>${q.total}</strong> · Approval required: <strong style="color:#FFB84D;">${q.approval_required_count}</strong></div>
                <div style="overflow:auto;"><table class="v63-table" style="width:100%;"><thead><tr><th>Provider</th><th>Class</th><th>Tier</th><th>Approval</th><th>Action</th><th>Portal</th></tr></thead><tbody>${rows}</tbody></table></div>
            `;
        } catch (err) {
            modal.querySelector('#v77AppBody').textContent = 'Failed to load approval queue: ' + err.message;
        }
    }

    root.SNMKApiMcpV76 = {
        loadOverview,
        getProvider,
        renderMethodAndSubBadges,
        renderOAuthTab,
        renderMCPTab,
        renderExpiryQuotaTab,
        bindDrawerTabEvents,
        openApprovalCenterModal,
        runSafeTestAll,
        CACHE,
    };
})(window);
