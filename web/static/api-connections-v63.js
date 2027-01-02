/* SNMK V6.3 — Dynamic API Connection Control Center
 * Upgrades ONLY #viewApiKeys using real backend APIs (/api/integrations/*).
 * Zero fabricated metrics, zero exposed secrets, full dark + light theme support.
 */
(function (root) {
    'use strict';

    const STATE = {
        providers: [],
        integrations: [],
        summary: null,
        lastSync: null,
        bucket: 'all',       // all | verified | attention | unverified | unconfigured
        category: 'all',
        tier: 'all',
        authType: 'all',
        configuredOnly: false,
        search: '',
        sortBy: 'status',    // status | name | category | latency
        viewMode: 'table',   // table | grid
        expanded: new Set(),
        drawerPid: null,
        drawerTab: 'connection',
        latencyHistory: {},  // provider_id -> real observed ms array
        testingIds: new Set(),
        lastFocusedEl: null,
        bulkChecking: false,
    };

    const HISTORY_KEY = 'snmk_v63_latency_history_v1';

    function loadLatencyHistory() {
        try {
            if (typeof localStorage === 'undefined') return;
            const raw = localStorage.getItem(HISTORY_KEY);
            if (!raw) return;
            const parsed = JSON.parse(raw);
            if (parsed && typeof parsed === 'object') {
                STATE.latencyHistory = parsed;
            }
        } catch (_e) { /* ignore storage errors */ }
    }

    function saveLatencyHistory() {
        try {
            if (typeof localStorage === 'undefined') return;
            localStorage.setItem(HISTORY_KEY, JSON.stringify(STATE.latencyHistory));
        } catch (_e) { /* ignore storage errors */ }
    }

    function recordLatency(pid, ms) {
        if (!pid || typeof ms !== 'number' || !isFinite(ms) || ms < 0) return;
        const val = Math.round(ms);
        if (!Array.isArray(STATE.latencyHistory[pid])) STATE.latencyHistory[pid] = [];
        STATE.latencyHistory[pid].push(val);
        if (STATE.latencyHistory[pid].length > 16) {
            STATE.latencyHistory[pid] = STATE.latencyHistory[pid].slice(-16);
        }
        saveLatencyHistory();
    }

    async function measureIntegrationTest(pid, iid, _btn) {
        if (!iid) return;
        STATE.testingIds.add(pid);
        renderContent();
        const t0 = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
        try {
            const fetcher = typeof root.apiFetch === 'function' ? root.apiFetch : fetch;
            const res = await fetcher(`/api/integrations/${encodeURIComponent(iid)}/test`, { method: 'POST' });
            const t1 = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
            const rtt = Math.max(1, Math.round(t1 - t0));
            let data = {};
            try { data = await res.json(); } catch (_e) { data = {}; }
            const measured = (typeof data.latency_ms === 'number' && isFinite(data.latency_ms) && data.latency_ms > 0)
                ? Math.round(data.latency_ms)
                : rtt;

            // Remove stale 1ms placeholder observations from before the endpoint fix
            if (Array.isArray(STATE.latencyHistory[pid]) && STATE.latencyHistory[pid].every(v => v <= 1)) {
                STATE.latencyHistory[pid] = [];
            }
            recordLatency(pid, measured);

            // Update local integration record from real backend response
            const integ = (STATE.integrations || []).find(i => i.id === iid || i.provider_id === pid);
            if (integ) {
                if (data.status) integ.status = data.status;
                if (data.error || data.message) integ.last_message = data.error || data.message;
                integ.last_latency_ms = measured;
                integ.last_tested_at = new Date().toISOString();
            }
            STATE.lastSync = new Date();
        } catch (err) {
            console.error('Integration test failed:', err);
        } finally {
            STATE.testingIds.delete(pid);
            renderAll();
        if (root.SNMKApiMcpV76 && typeof root.SNMKApiMcpV76.loadOverview === 'function') {
            root.SNMKApiMcpV76.loadOverview().then(() => { if (STATE.drawerPid) renderDrawer(); });
        }
        }
    }

    loadLatencyHistory();

    const TIER_LABELS = {
        free_keyless:      { label: 'Free Keyless', color: '#16e58a' },
        free_local:        { label: 'Local Free',   color: '#2dd4bf' },
        free_key_required: { label: 'Free Key',     color: '#38bdf8' },
        freemium:          { label: 'Freemium',     color: '#a78bfa' },
        paid:              { label: 'Paid',         color: '#ffb640' },
        legacy:            { label: 'Legacy',       color: '#94a3b8' },
        discontinued:      { label: 'Discontinued', color: '#ff4564' },
    };

    const LOCAL_TOOL_ROUTES = {
        local_security_headers: 'web_security_headers',
        securityheaders: 'web_security_headers',
        ollama: 'ai_models',
        owasp_zap: 'web_security',
        defectdojo: 'vulnerabilities',
    };

    const CAT_LABELS = {
        ai_provider: 'AI Models',
        threat_intel: 'Threat Intel',
        vulnerability_management: 'Vuln Mgmt',
        siem_edr: 'SIEM / EDR',
        ip_intelligence: 'Network & ISP',
        network_security: 'Network Security',
        web_security: 'Web Security',
        code_security: 'Code Security',
        cloud: 'Cloud Security',
        notification: 'Notifications',
        security_tooling: 'Service Health',
        maps_imagery: 'Maps & Satellite',
        geocoding: 'Geocoding',
        digital_forensics: 'Digital Forensics',
    };

    function esc(v) {
        return String(v ?? '').replace(/[&<>"']/g, function (c) {
            return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
        });
    }

    function iconHtml(pid, cat, size, label) {
        if (root.SNMKProviderIcons && typeof root.SNMKProviderIcons.renderProviderIconHtml === 'function') {
            return root.SNMKProviderIcons.renderProviderIconHtml(pid, cat, size, label);
        }
        return `<span class="v63-prov-icon" style="width:${size}px;height:${size}px;background:#0f263c;"></span>`;
    }

    // Truthful credential source resolver (fixes GroqCloud falsely showing "Keyless / Public")
    function resolveCredentialSource(integ) {
        if (!integ) return { key: 'not_configured', label: 'Not Configured', cls: 'v63-cred-none' };
        const src = String(integ.credential_source || '').toLowerCase();
        if (src === 'vault' || (integ.masked_credentials && Object.keys(integ.masked_credentials).length > 0 && src !== 'environment')) {
            return { key: 'vault', label: 'Encrypted Vault', cls: 'v63-cred-vault' };
        }
        if (src === 'environment' || src === 'env') {
            return { key: 'environment', label: 'Environment Var', cls: 'v63-cred-env' };
        }
        if (src === 'keyless') {
            return { key: 'keyless', label: 'Keyless / Public', cls: 'v63-cred-keyless' };
        }
        if (integ.has_credentials === true) {
            return { key: 'vault', label: 'Encrypted Vault', cls: 'v63-cred-vault' };
        }
        return { key: 'not_configured', label: 'Not Configured', cls: 'v63-cred-none' };
    }

    function classifyRecord(rec) {
        if (rec.discontinued && !rec.integ) {
            return { bucket: 'unconfigured', label: 'Discontinued', cls: 'v63-st-attention', raw: 'DISCONTINUED' };
        }
        if (!rec.integ) return { bucket: 'unconfigured', label: 'Not Configured', cls: 'v63-st-none', raw: 'NOT_CONFIGURED' };
        const st = String(rec.integ.status || 'CONFIGURED').toUpperCase();
        if (rec.integ.enabled === 0 || rec.integ.enabled === false) {
            return { bucket: 'unverified', label: 'Disabled', cls: 'v63-st-none', raw: 'DISABLED' };
        }
        if (st === 'DISCONTINUED') {
            return { bucket: 'attention', label: 'Discontinued', cls: 'v63-st-attention', raw: st };
        }
        if (st === 'CONNECTED') {
            return { bucket: 'verified', label: 'Verified', cls: 'v63-st-verified', raw: st };
        }
        if (st === 'EXPIRED' || st === 'TOKEN_EXPIRED') {
            return { bucket: 'attention', label: 'Expired', cls: 'v63-st-attention', raw: st };
        }
        if (st === 'UNREACHABLE' || st === 'UNAVAILABLE' || st === 'BLOCKED') {
            return { bucket: 'attention', label: 'Unavailable', cls: 'v63-st-attention', raw: st };
        }
        if (st === 'AUTHENTICATION_FAILED') {
            return { bucket: 'attention', label: 'Auth Failed', cls: 'v63-st-attention', raw: st };
        }
        if (st === 'ERROR' || st === 'FAILED') {
            return { bucket: 'attention', label: 'Error', cls: 'v63-st-attention', raw: st };
        }
        if (st === 'DEGRADED' || st === 'RATE_LIMITED') {
            return { bucket: 'attention', label: st === 'RATE_LIMITED' ? 'Rate Limited' : 'Degraded', cls: 'v63-st-degraded', raw: st };
        }
        return { bucket: 'unverified', label: 'Unverified', cls: 'v63-st-unverified', raw: st };
    }

    function buildRows() {
        const integByPid = {};
        for (const i of (STATE.integrations || [])) {
            const key = String(i.provider_id || '').toLowerCase();
            if (!integByPid[key]) integByPid[key] = i;
        }
        const seen = new Set();
        const rows = [];
        for (const p of (STATE.providers || [])) {
            const pid = String(p.provider_id || '').toLowerCase();
            seen.add(pid);
            const integ = integByPid[pid] || null;
            const rec = {
                provider_id: p.provider_id,
                display_name: (integ && integ.display_name) || p.display_name || p.provider_id,
                category: p.category || (integ && integ.category) || 'other',
                description: p.description || '',
                documentation_url: p.documentation_url || '',
                registration_url: p.registration_url || p.documentation_url || '',
                credential_management_url: p.credential_management_url || p.registration_url || '',
                free_tier: p.free_tier || (p.keyless ? 'free_keyless' : 'unknown'),
                subscription_note: p.subscription_note || '',
                deprecated: Boolean(p.deprecated),
                discontinued: Boolean(p.discontinued),
                recommended_replacement: p.recommended_replacement || '',
                docs_checked_at: p.docs_checked_at || '2026-12-30',
                auth_type: p.auth_type || (p.keyless ? 'keyless' : 'unknown'),
                setup_instructions: p.setup_instructions || '',
                required_permissions: Array.isArray(p.required_permissions) ? p.required_permissions : [],
                credential_fields: Array.isArray(p.credential_fields) ? p.credential_fields : [],
                env_vars: Array.isArray(p.env_vars) ? p.env_vars : [],
                safe_probe: p.safe_probe || '',
                limitations: p.limitations || '',
                local_alternative: p.local_alternative || '',
                used_by: (integ && Array.isArray(integ.used_by) && integ.used_by.length)
                    ? integ.used_by
                    : (Array.isArray(p.used_by) ? p.used_by : []),
                integ,
            };
            rec.statusInfo = classifyRecord(rec);
            rec.credInfo = resolveCredentialSource(integ);
            rows.push(rec);
        }
        // Include any configured integration missing from catalog
        for (const i of (STATE.integrations || [])) {
            const pid = String(i.provider_id || '').toLowerCase();
            if (seen.has(pid)) continue;
            const rec = {
                provider_id: i.provider_id,
                display_name: i.display_name || i.provider_id,
                category: i.category || 'other',
                description: '',
                documentation_url: '',
                used_by: Array.isArray(i.used_by) ? i.used_by : [],
                integ: i,
            };
            rec.statusInfo = classifyRecord(rec);
            rec.credInfo = resolveCredentialSource(i);
            rows.push(rec);
        }
        return rows;
    }

    function computeCounts(rows) {
        const c = { all: rows.length, verified: 0, attention: 0, unverified: 0, unconfigured: 0 };
        for (const r of rows) {
            if (c[r.statusInfo.bucket] !== undefined) c[r.statusInfo.bucket]++;
        }
        return c;
    }

    function filterAndSort(rows) {
        const q = STATE.search.trim().toLowerCase();
        const filtered = rows.filter(r => {
            if (STATE.configuredOnly && !r.integ) return false;
            if (STATE.bucket !== 'all' && r.statusInfo.bucket !== STATE.bucket) return false;
            if (STATE.category !== 'all' && r.category !== STATE.category) return false;
            if (STATE.tier !== 'all') {
                if (STATE.tier === 'discontinued') {
                    if (!r.discontinued && r.free_tier !== 'discontinued') return false;
                } else if (STATE.tier === 'legacy') {
                    if ((!r.deprecated || r.discontinued) && r.free_tier !== 'legacy') return false;
                } else if (STATE.tier === 'local_tools') {
                    if (!LOCAL_TOOL_ROUTES[r.provider_id] && r.free_tier !== 'free_local') return false;
                } else if (r.free_tier !== STATE.tier) {
                    return false;
                }
            }
            if (STATE.authType !== 'all' && r.auth_type !== STATE.authType) return false;
            if (q) {
                const hay = `${r.display_name} ${r.provider_id} ${r.category} ${CAT_LABELS[r.category] || ''} ${r.used_by.join(' ')} ${r.credInfo.label}`.toLowerCase();
                if (!hay.includes(q)) return false;
            }
            return true;
        });

        const statusRank = { attention: 0, verified: 1, unverified: 2, unconfigured: 3 };
        filtered.sort((a, b) => {
            if (STATE.sortBy === 'name') return a.display_name.localeCompare(b.display_name);
            if (STATE.sortBy === 'category') return (CAT_LABELS[a.category] || a.category).localeCompare(CAT_LABELS[b.category] || b.category);
            if (STATE.sortBy === 'latency') {
                const la = (a.integ && typeof a.integ.last_latency_ms === 'number') ? a.integ.last_latency_ms : 999999;
                const lb = (b.integ && typeof b.integ.last_latency_ms === 'number') ? b.integ.last_latency_ms : 999999;
                return la - lb;
            }
            const ra = statusRank[a.statusInfo.bucket] ?? 9;
            const rb = statusRank[b.statusInfo.bucket] ?? 9;
            return ra !== rb ? ra - rb : a.display_name.localeCompare(b.display_name);
        });
        return filtered;
    }

    function renderSparkline(pid, latestMs) {
        if (STATE.testingIds.has(pid)) {
            return `<span class="v63-spark-scanning" title="Measuring live latency..."><span class="v63-spark-scanbar"></span><span>Testing</span></span>`;
        }
        const saved = Array.isArray(STATE.latencyHistory[pid]) ? STATE.latencyHistory[pid].slice(-12) : [];
        const arr = saved.slice();
        if (typeof latestMs === 'number' && isFinite(latestMs) && arr[arr.length - 1] !== Math.round(latestMs)) {
            arr.push(Math.round(latestMs));
        }
        if (!arr.length) return '<span class="v63-spark-idle">—</span>';

        const last = Math.round(arr[arr.length - 1]);
        const color = last <= 250 ? '#16e58a' : (last <= 800 ? '#00dfff' : '#ffb640');
        const w = 64, h = 20;
        const gradId = `v63g_${String(pid).replace(/[^a-zA-Z0-9]/g, '_')}`;

        // Plot real points (if only 1 sample exists, draw a short flat baseline to that real measurement)
        const plotArr = arr.length === 1 ? [arr[0], arr[0]] : arr;
        const min = Math.min(...plotArr);
        const max = Math.max(...plotArr);
        const span = Math.max(1, max - min);

        const coords = plotArr.map((v, idx) => {
            const x = ((idx / (plotArr.length - 1)) * (w - 6) + 2);
            const y = max === min
                ? (h / 2)
                : (h - 4 - ((v - min) / span) * (h - 8));
            return [x, y];
        });
        const linePts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
        const areaPath = `M ${coords[0][0].toFixed(1)},${h} L `
            + coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' L ')
            + ` L ${coords[coords.length - 1][0].toFixed(1)},${h} Z`;
        const [lx, ly] = coords[coords.length - 1];

        return `<span class="v63-spark-wrap" style="--v63-spark-color:${color};" title="${arr.length} real observation${arr.length === 1 ? '' : 's'} (latest: ${last} ms)">`
            + `<svg class="v63-spark-svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true">`
            + `<defs><linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">`
            + `<stop offset="0%" stop-color="${color}" stop-opacity="0.32"/>`
            + `<stop offset="100%" stop-color="${color}" stop-opacity="0"/>`
            + `</linearGradient></defs>`
            + `<path class="v63-spark-area" d="${areaPath}" fill="url(#${gradId})"/>`
            + `<polyline class="v63-spark-line" points="${linePts}"/>`
            + `<circle class="v63-spark-pulse" cx="${lx.toFixed(1)}" cy="${ly.toFixed(1)}" r="2.6"/>`
            + `<circle class="v63-spark-dot" cx="${lx.toFixed(1)}" cy="${ly.toFixed(1)}" r="2.2"/>`
            + `</svg>`
            + `<span class="v63-spark-val">${last} ms</span></span>`;
    }

    function ensureShell() {
        const view = document.getElementById('viewApiKeys');
        if (!view) return null;
        let shell = document.getElementById('v63ApiCenterShell');
        if (shell) return shell;

        view.classList.add('v63-mounted');
        shell = document.createElement('div');
        shell.id = 'v63ApiCenterShell';
        shell.className = 'v63-shell';
        shell.innerHTML = `
            <div class="v63-header">
                <div class="v63-header-left">
                    <svg class="v63-vault-3d" viewBox="0 0 114 94" aria-hidden="true">
                        <defs>
                            <linearGradient id="v63Ice" x2=".9" y2="1">
                                <stop stop-color="#c2ffff"/>
                                <stop offset=".36" stop-color="#00aaff"/>
                                <stop offset="1" stop-color="#4634ce"/>
                            </linearGradient>
                            <g id="v63Disk">
                                <path d="M9 38l48-21 48 21v8L57 68 9 46Z" fill="#113777" stroke="#56deff"/>
                                <path d="M57 60v8l48-22v-8" fill="#1458b9"/>
                                <path d="M9 38l48-21 48 21-48 22Z" fill="url(#v63Ice)" stroke="#acfaff"/>
                                <path d="M17 38l40-17 40 17-40 18Z" fill="#073a75"/>
                                <path d="M19 47l16 7" stroke="#55fcff" stroke-width="2"/>
                            </g>
                        </defs>
                        <use href="#v63Disk" y="20"/>
                        <use href="#v63Disk" y="8"/>
                        <g class="v63-vault-float">
                            <use href="#v63Disk" y="-6"/>
                            <path d="M57 5L78 12V29Q77 43 57 52Q37 43 36 29V12Z" fill="#052451" stroke="url(#v63Ice)" stroke-width="4"/>
                            <path d="M50 23v-4a7 7 0 0 1 14 0v4" stroke="#afffff" stroke-width="3" fill="none"/>
                            <rect x="46" y="22" width="22" height="16" rx="4" fill="#68ffff"/>
                            <path d="M57 27v6" stroke="#122775" stroke-width="3"/>
                        </g>
                    </svg>
                    <div>
                        <div class="v63-title-row">
                            <h2 class="v63-title">API Keys &amp; Secrets</h2>
                            <span class="v63-enc-pill">
                                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                                Encrypted at rest
                            </span>
                        </div>
                        <p class="v63-subtitle" id="v63HeroLiveText">Connection health · Live SQLite vault &amp; provider telemetry</p>
                    </div>
                </div>
                <div class="v63-header-right">
                    <span id="v63SyncTs" class="v63-sync-ts"></span>
                    <button type="button" class="v63-btn" id="v63BtnExport" title="Export sanitized health JSON (no secrets)">Export</button>
                    <button type="button" class="v63-btn" id="v63BtnRefresh" title="Refresh providers">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
                        Refresh
                    </button>
                    <button type="button" class="v63-btn v63-btn-primary" id="v63BtnCheckAll">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
                        Check connections
                    </button>
                    <button type="button" class="v63-btn" id="v77ApprovalBtn" title="User Login &amp; Approval Center">
                        Approval Center
                    </button>
                    <button type="button" class="v63-btn" id="v63BtnAdd">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
                        Add provider
                    </button>
                </div>
                <div id="v63HeroProgress" class="v63-hero-progress"></div>
            </div>

            <div id="v63Overview" class="v63-overview" role="tablist" aria-label="Provider status filter"></div>
            <div id="v63AlertBanner"></div>

            <div class="v63-toolbar">
                <div class="v63-toolbar-group">
                    <input id="v63SearchInput" type="search" class="v63-input v63-search" placeholder="Search provider, module, category..." aria-label="Search providers" />
                    <select id="v63CategorySelect" class="v63-select" aria-label="Filter by category">
                        <option value="all">All Categories</option>
                    </select>
                    <select id="v63TierSelect" class="v63-select" aria-label="Filter by pricing tier"><option value="all">All Tiers</option><option value="free_keyless">Free Keyless</option><option value="free_local">Local Free</option><option value="local_tools">Local Tools</option><option value="free_key_required">Free Key</option><option value="freemium">Freemium</option><option value="paid">Paid</option><option value="legacy">Legacy</option><option value="discontinued">Discontinued</option></select>
                    <select id="v63AuthSelect" class="v63-select" aria-label="Filter by authentication type"><option value="all">All Auth Types</option></select>
                    <select id="v63SortSelect" class="v63-select" aria-label="Sort providers">
                        <option value="status">Sort: Status</option>
                        <option value="name">Sort: Name</option>
                        <option value="category">Sort: Category</option>
                        <option value="latency">Sort: Latency</option>
                    </select>
                    <label class="v63-configured-only"><input type="checkbox" id="v63ConfiguredOnly"> Configured only</label>
                    <button type="button" class="v63-btn v63-btn-sm" id="v63ClearFilters" style="display:none;">Clear Filters</button>
                </div>
                <div class="v63-toolbar-group">
                    <span id="v63ResultCount" class="v63-result-count"></span>
                    <div class="v63-view-toggle" role="group" aria-label="View mode">
                        <button type="button" id="v63ViewTable" class="active">Table</button>
                        <button type="button" id="v63ViewGrid">Grid</button>
                    </div>
                </div>
            </div>

            <div id="v63Content"></div>
        `;
        view.insertBefore(shell, view.firstChild);
        const aiBanner = view.querySelector('#activeAiReasonerBanner');
        if (aiBanner) shell.insertBefore(aiBanner, shell.querySelector('.v63-toolbar'));
        const providerCenterBtn = view.querySelector('#showProviderCenter');
        if (providerCenterBtn) {
            providerCenterBtn.classList.add('v63-btn');
            shell.querySelector('.v63-header-right').appendChild(providerCenterBtn);
        }

        // Mount drawer as a body-level portal so it always overlays cleanly across the full viewport
        if (!document.getElementById('v63DrawerBackdrop')) {
            const backdrop = document.createElement('div');
            backdrop.id = 'v63DrawerBackdrop';
            backdrop.className = 'v63-drawer-backdrop';
            backdrop.addEventListener('click', closeDrawer);
            document.body.appendChild(backdrop);
        }
        if (!document.getElementById('v63Drawer')) {
            const drawer = document.createElement('aside');
            drawer.id = 'v63Drawer';
            drawer.className = 'v63-drawer';
            drawer.setAttribute('role', 'dialog');
            drawer.setAttribute('aria-modal', 'true');
            drawer.setAttribute('aria-label', 'Provider management drawer');
            document.body.appendChild(drawer);
        }

        // Bind static toolbar events once
        shell.querySelector('#v63BtnExport').addEventListener('click', async () => {
            try {
                const fetcher = typeof root.apiFetch === 'function' ? root.apiFetch : fetch;
                const res = await fetcher('/api/integrations/health-export');
                if (!res.ok) return;
                const blob = new Blob([JSON.stringify(await res.json(), null, 2)], { type: 'application/json' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a'); a.href = url;
                a.download = `snmk-api-health-${new Date().toISOString().slice(0, 10)}.json`;
                document.body.appendChild(a); a.click(); a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
            } catch (_e) {}
        });
        shell.querySelector('#v63TierSelect').addEventListener('change', (e) => { STATE.tier = e.target.value || 'all'; renderContent(); });
        shell.querySelector('#v63AuthSelect').addEventListener('change', (e) => { STATE.authType = e.target.value || 'all'; renderContent(); });
        shell.querySelector('#v63BtnRefresh').addEventListener('click', () => {
            if (typeof root.loadApiKeysUI === 'function') root.loadApiKeysUI(true);
        });
        shell.querySelector('#v63BtnCheckAll').addEventListener('click', async () => {
            if (STATE.bulkChecking) return;
            STATE.bulkChecking = true;
            shell.classList.add('v63-running');
            const btn = shell.querySelector('#v63BtnCheckAll');
            const prog = shell.querySelector('#v63HeroProgress');
            const liveText = shell.querySelector('#v63HeroLiveText');
            btn.disabled = true;
            btn.textContent = 'Checking…';
            const targets = (STATE.integrations || []).filter(i => i.enabled !== 0 && i.enabled !== false);
            let done = 0;
            try {
                for (const integ of targets) {
                    if (liveText) liveText.textContent = `Checking ${integ.display_name || integ.provider_id} · ${done + 1} of ${targets.length}`;
                    await measureIntegrationTest(integ.provider_id, integ.id, btn);
                    done++;
                    if (prog) prog.style.width = `${Math.round((done / Math.max(1, targets.length)) * 100)}%`;
                }
            } finally {
                STATE.bulkChecking = false;
                shell.classList.remove('v63-running');
                btn.disabled = false;
                btn.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg> Check connections`;
                setTimeout(() => { if (prog) prog.style.width = '0%'; }, 1400);
                renderAll();
        if (root.SNMKApiMcpV76 && typeof root.SNMKApiMcpV76.loadOverview === 'function') {
            root.SNMKApiMcpV76.loadOverview().then(() => { if (STATE.drawerPid) renderDrawer(); });
        }
            }
        });
        const appBtn = shell.querySelector('#v77ApprovalBtn');
        if (appBtn) {
            appBtn.addEventListener('click', () => {
                if (root.SNMKApiMcpV76 && typeof root.SNMKApiMcpV76.openApprovalCenterModal === 'function') {
                    root.SNMKApiMcpV76.openApprovalCenterModal();
                }
            });
        }
        shell.querySelector('#v63BtnAdd').addEventListener('click', () => {
            if (typeof root.openAddApiKeyModal === 'function') root.openAddApiKeyModal();
        });
        shell.querySelector('#v63SearchInput').addEventListener('input', (e) => {
            STATE.search = e.target.value || '';
            renderContent();
        });
        shell.querySelector('#v63CategorySelect').addEventListener('change', (e) => {
            STATE.category = e.target.value || 'all';
            renderContent();
        });
        shell.querySelector('#v63SortSelect').addEventListener('change', (e) => {
            STATE.sortBy = e.target.value || 'status';
            renderContent();
        });
        shell.querySelector('#v63ConfiguredOnly').addEventListener('change', (e) => {
            STATE.configuredOnly = e.target.checked;
            renderContent();
        });
        shell.querySelector('#v63ClearFilters').addEventListener('click', () => {
            STATE.configuredOnly = false;
            shell.querySelector('#v63ConfiguredOnly').checked = false;
            STATE.bucket = 'all';
            STATE.category = 'all';
            STATE.tier = 'all';
            STATE.authType = 'all';
            STATE.search = '';
            shell.querySelector('#v63SearchInput').value = '';
            shell.querySelector('#v63CategorySelect').value = 'all';
            shell.querySelector('#v63TierSelect').value = 'all';
            shell.querySelector('#v63AuthSelect').value = 'all';
            renderAll();
        if (root.SNMKApiMcpV76 && typeof root.SNMKApiMcpV76.loadOverview === 'function') {
            root.SNMKApiMcpV76.loadOverview().then(() => { if (STATE.drawerPid) renderDrawer(); });
        }
        });
        shell.querySelector('#v63ViewTable').addEventListener('click', () => {
            STATE.viewMode = 'table';
            shell.querySelector('#v63ViewTable').classList.add('active');
            shell.querySelector('#v63ViewGrid').classList.remove('active');
            renderContent();
        });
        shell.querySelector('#v63ViewGrid').addEventListener('click', () => {
            STATE.viewMode = 'grid';
            shell.querySelector('#v63ViewGrid').classList.add('active');
            shell.querySelector('#v63ViewTable').classList.remove('active');
            renderContent();
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && STATE.drawerPid) closeDrawer();
        });

        return shell;
    }

    function renderOverview(rows) {
        const el = document.getElementById('v63Overview');
        if (!el) return;
        const c = computeCounts(rows);
        const total = Math.max(1, c.all);
        const pctOf = (n) => Math.round((n / total) * 100);
        const hexIcons = {
            all:          'M13 19l11-5 11 5-11 5zM13 24l11 5 11-5M13 29l11 5 11-5',
            verified:     'M24 13l10 4q0 13-10 18-10-5-10-18zM19 23l4 4 6-7',
            attention:    'M24 13L36 33H12ZM24 21v5M24 29v.5',
            unverified:   'M14 14h20M14 34h20M17 14q0 7 7 10-7 4-7 10M31 14q0 7-7 10 7 4 7 10',
            unconfigured: 'M15 21h18v6a9 9 0 0 1-18 0ZM19 21v-7M29 21v-7M24 36v2',
        };
        const cards = [
            { id: 'all',          label: 'All providers',  val: c.all,          sub: `${STATE.integrations.length} active · ${pctOf(c.all)}%` },
            { id: 'verified',     label: 'Verified',       val: c.verified,     sub: `Checks passed · ${pctOf(c.verified)}%` },
            { id: 'attention',    label: 'Needs attention',val: c.attention,    sub: `Degraded / limited · ${pctOf(c.attention)}%` },
            { id: 'unverified',   label: 'Unverified',     val: c.unverified,   sub: `Awaiting test · ${pctOf(c.unverified)}%` },
            { id: 'unconfigured', label: 'Not configured', val: c.unconfigured, sub: `Ready to connect · ${pctOf(c.unconfigured)}%` },
        ];
        el.innerHTML = cards.map(k => `
            <button type="button" class="v63-stat-card${STATE.bucket === k.id ? ' active' : ''}" data-bucket="${k.id}" role="tab" aria-selected="${STATE.bucket === k.id}">
                <span class="v63-stat-label">${esc(k.label)}</span>
                <span class="v63-stat-val">${k.val}</span>
                <span class="v63-stat-sub">${esc(k.sub)}</span>
                <svg class="v63-stat-hex" viewBox="0 0 48 48" fill="none" stroke="var(--v63-card-accent)" stroke-width="2" aria-hidden="true">
                    <path d="M24 2L44 13V35L24 46L4 35V13Z" fill="var(--v63-card-accent)" opacity=".15"/>
                    <path d="M24 3L43 14V34L24 45L5 34V14Z" opacity=".68"/>
                    <path stroke-linejoin="round" stroke-linecap="round" d="${hexIcons[k.id]}"/>
                </svg>
            </button>
        `).join('');
        el.querySelectorAll('.v63-stat-card').forEach(btn => {
            btn.addEventListener('click', () => {
                STATE.bucket = btn.dataset.bucket;
                renderAll();
        if (root.SNMKApiMcpV76 && typeof root.SNMKApiMcpV76.loadOverview === 'function') {
            root.SNMKApiMcpV76.loadOverview().then(() => { if (STATE.drawerPid) renderDrawer(); });
        }
            });
        });

        const liveText = document.getElementById('v63HeroLiveText');
        if (liveText && !STATE.bulkChecking) {
            liveText.textContent = `Connection health · ${STATE.integrations.length} active profiles · ${c.verified} verified · ${c.attention} issue${c.attention === 1 ? '' : 's'}`;
        }
    }

    function renderAlertBanner(rows) {
        const el = document.getElementById('v63AlertBanner');
        if (!el) return;
        const issues = rows.filter(r => r.statusInfo.bucket === 'attention');
        if (!issues.length) {
            el.innerHTML = `
                <div class="v63-alert-banner ok">
                    <div class="v63-alert-left">
                        <span class="v63-badge v63-st-verified"><span class="v63-badge-dot"></span>Healthy</span>
                        <span>No degraded or failed configured providers detected in the current inventory.</span>
                    </div>
                </div>`;
            return;
        }
        const first = issues[0];
        el.innerHTML = `
            <div class="v63-alert-banner">
                <div class="v63-alert-left">
                    <span class="v63-badge v63-st-degraded"><span class="v63-badge-dot"></span>${issues.length} Issue${issues.length === 1 ? '' : 's'}</span>
                    <span><strong>${esc(first.display_name)}</strong> is reporting <strong>${esc(first.statusInfo.label)}</strong>${issues.length > 1 ? ` (+${issues.length - 1} more)` : ''}.</span>
                </div>
                <button type="button" class="v63-btn v63-btn-sm" id="v63ReviewIssueBtn">Review Issue</button>
            </div>`;
        el.querySelector('#v63ReviewIssueBtn').addEventListener('click', () => openDrawer(first.provider_id, 'diagnostics'));
    }

    function populateCategories(rows) {
        const sel = document.getElementById('v63CategorySelect');
        if (!sel) return;
        const cats = [...new Set(rows.map(r => r.category))].sort((a, b) => (CAT_LABELS[a] || a).localeCompare(CAT_LABELS[b] || b));
        const cur = STATE.category;
        sel.innerHTML = `<option value="all">All Categories (${rows.length})</option>` + cats.map(cat => {
            const cnt = rows.filter(r => r.category === cat).length;
            return `<option value="${esc(cat)}">${esc(CAT_LABELS[cat] || cat)} (${cnt})</option>`;
        }).join('');
        sel.value = cats.includes(cur) ? cur : 'all';
        const authSel = document.getElementById('v63AuthSelect');
        if (authSel) {
            const auths = [...new Set(rows.map(r => r.auth_type).filter(Boolean))].sort();
            const curAuth = STATE.authType;
            authSel.innerHTML = `<option value="all">All Auth Types (${auths.length})</option>` + auths.map(a =>
                `<option value="${esc(a)}">${esc(a.replaceAll('_', ' ').replace(/\b\w/g, c => c.toUpperCase()))} (${rows.filter(r => r.auth_type === a).length})</option>`
            ).join('');
            authSel.value = auths.includes(curAuth) ? curAuth : 'all';
            STATE.authType = authSel.value;
        }
    }

    function renderContent() {
        const host = document.getElementById('v63Content');
        if (!host) return;
        const rows = buildRows();
        const filtered = filterAndSort(rows);

        const countEl = document.getElementById('v63ResultCount');
        if (countEl) countEl.textContent = filtered.length === rows.length ? `${rows.length} providers` : `${filtered.length} of ${rows.length} providers`;

        const clearBtn = document.getElementById('v63ClearFilters');
        if (clearBtn) clearBtn.style.display = (STATE.configuredOnly || STATE.bucket !== 'all' || STATE.category !== 'all' || STATE.tier !== 'all' || STATE.authType !== 'all' || STATE.search.trim()) ? '' : 'none';

        if (!filtered.length) {
            host.innerHTML = `<div class="v63-empty">No providers match your current search or filter criteria.</div>`;
            return;
        }

        if (STATE.viewMode === 'grid') {
            host.innerHTML = `<div class="v63-grid">${filtered.map(r => `
                <div class="v63-card" data-pid="${esc(r.provider_id)}">
                    <div class="v63-card-head">
                        <div style="display:flex;align-items:center;gap:10px;min-width:0;">
                            ${iconHtml(r.provider_id, r.category, 36, r.display_name)}
                            <div style="min-width:0;">
                                <div class="v63-prov-name" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(r.display_name)}</div>
                                <div class="v63-prov-meta">${esc(CAT_LABELS[r.category] || r.category)}</div>
                            </div>
                        </div>
                        <span class="v63-badge ${r.statusInfo.cls}"><span class="v63-badge-dot"></span>${esc(r.statusInfo.label)}</span>
                    </div>
                    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:11.5px;">
                        <span class="v63-cred-pill ${r.credInfo.cls}">${esc(r.credInfo.label)}</span>
                        ${renderSparkline(r.provider_id, r.integ && r.integ.last_latency_ms)}
                    </div>
                    <div>${(r.used_by.slice(0, 3)).map(u => `<span class="v63-chip">${esc(u)}</span>`).join('')}${r.used_by.length > 3 ? `<span class="v63-chip">+${r.used_by.length - 3}</span>` : ''}</div>
                    <div class="v63-card-foot">
                        <button type="button" class="v63-btn v63-btn-sm" data-act="drawer" data-pid="${esc(r.provider_id)}">Manage</button>
                        ${r.provider_id === 'local_security_headers'
                            ? `<button type="button" class="v63-btn v63-btn-sm v63-btn-primary" data-act="open_analyzer" data-pid="${esc(r.provider_id)}">Open Analyzer</button>`
                            : r.discontinued
                                ? `<button type="button" class="v63-btn v63-btn-sm" disabled title="Discontinued API — use Local Security Headers Analyzer">Discontinued</button>`
                                : r.integ
                                    ? `<button type="button" class="v63-btn v63-btn-sm v63-btn-primary" data-act="test" data-iid="${esc(r.integ.id)}" data-pid="${esc(r.provider_id)}">Test</button>`
                                    : (r.discontinued ? `<button type="button" class="v63-btn v63-btn-sm" disabled title="Discontinued API — new key setup disabled">Unavailable</button>` : `<button type="button" class="v63-btn v63-btn-sm v63-btn-primary" data-act="add" data-pid="${esc(r.provider_id)}">Configure</button>`)}
                                                ${LOCAL_TOOL_ROUTES[r.provider_id] ? `<button type="button" class="v63-btn v63-btn-sm" data-act="local" data-route="${esc(LOCAL_TOOL_ROUTES[r.provider_id])}" title="Open built-in offline SNMK Local Tool">Open Local Tool</button>` : ''}
                    </div>
                </div>
            `).join('')}</div>`;
        } else {
            host.innerHTML = `
                <div class="v63-table-wrap">
                    <table class="v63-table">
                        <thead>
                            <tr>
                                <th style="width:32px;"></th>
                                <th>Provider</th>
                                <th>Used By</th>
                                <th>Status</th>
                                <th>Credential Source</th>
                                <th>Latency</th>
                                <th style="text-align:right;">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${filtered.map(r => {
                                const exp = STATE.expanded.has(r.provider_id);
                                const chips = r.used_by.slice(0, 3).map(u => `<span class="v63-chip">${esc(u)}</span>`).join('')
                                    + (r.used_by.length > 3 ? `<span class="v63-chip">+${r.used_by.length - 3}</span>` : '');
                                const rowHtml = `
                                    <tr class="v63-row${exp ? ' expanded' : ''}" data-pid="${esc(r.provider_id)}">
                                        <td><button type="button" class="v63-expand-btn" data-act="expand" data-pid="${esc(r.provider_id)}" aria-expanded="${exp}" aria-label="Toggle details for ${esc(r.display_name)}">${exp ? '▾' : '▸'}</button></td>
                                        <td>
                                            <div class="v63-prov-cell">
                                                ${iconHtml(r.provider_id, r.category, 32, r.display_name)}
                                                <div>
                                                    <div class="v63-prov-name">${esc(r.display_name)}</div>
                                                    <div class="v63-prov-meta">${esc(CAT_LABELS[r.category] || r.category)} · <code>${esc(r.provider_id)}</code> ${(() => { const tm = TIER_LABELS[r.free_tier] || { label: r.free_tier || "—", color: "#94a3b8" }; const tag = r.discontinued ? "Discontinued" : (r.deprecated ? "Legacy" : tm.label); return `<span style="display:inline-block;margin-left:4px;padding:0 5px;border-radius:4px;font-size:9.5px;font-weight:700;color:${tm.color};border:1px solid color-mix(in srgb, ${tm.color} 38%, transparent);">${esc(tag)}</span>`; })()}</div>
                                                </div>
                                            </div>
                                        </td>
                                        <td>${chips || '<span class="v63-prov-meta">—</span>'}</td>
                                        <td><span class="v63-badge ${r.statusInfo.cls}"><span class="v63-badge-dot"></span>${esc(r.statusInfo.label)}</span></td>
                                        <td><span class="v63-cred-pill ${r.credInfo.cls}">${esc(r.credInfo.label)}</span></td>
                                        <td>${renderSparkline(r.provider_id, r.integ && r.integ.last_latency_ms)}</td>
                                        <td style="text-align:right;">
                                            <div class="v63-actions-cell" style="justify-content:flex-end;">
                                                ${r.provider_id === 'local_security_headers'
                                                    ? `<button type="button" class="v63-btn v63-btn-sm v63-btn-primary" data-act="open_analyzer" data-pid="${esc(r.provider_id)}">Open Analyzer</button>`
                                                    : ''}
                                                ${r.discontinued
                                                    ? `<button type="button" class="v63-btn v63-btn-sm" disabled title="Discontinued API — new configuration disabled">Discontinued</button>`
                                                    : r.integ
                                                        ? `<button type="button" class="v63-btn v63-btn-sm" data-act="test" data-iid="${esc(r.integ.id)}" data-pid="${esc(r.provider_id)}">Test</button>`
                                                        : `<button type="button" class="v63-btn v63-btn-sm v63-btn-primary" data-act="add" data-pid="${esc(r.provider_id)}">Configure</button>`}
                                                <button type="button" class="v63-btn v63-btn-sm" data-act="drawer" data-pid="${esc(r.provider_id)}">Details</button>
                                            </div>
                                        </td>
                                    </tr>`;
                                if (!exp) return rowHtml;
                                const lastTested = (r.integ && r.integ.last_tested_at) ? r.integ.last_tested_at.slice(0, 19).replace('T', ' ') : 'Untested';
                                const model = (r.integ && r.integ.config && r.integ.config.default_model) || (r.integ && r.integ.model) || '—';
                                const endpoint = (r.integ && r.integ.endpoint_url) || 'Provider Default';
                                const msg = (r.integ && (r.integ.last_error || r.integ.last_message)) || (r.description || 'No diagnostics recorded yet.');
                                return rowHtml + `
                                    <tr class="v63-expanded-row">
                                        <td colspan="7">
                                            <div class="v63-expand-grid">
                                                <div class="v63-expand-kv"><span class="v63-expand-k">Last Tested</span><span class="v63-expand-v">${esc(lastTested)}</span></div>
                                                <div class="v63-expand-kv"><span class="v63-expand-k">Active Model / Config</span><span class="v63-expand-v"><code>${esc(model)}</code></span></div>
                                                <div class="v63-expand-kv"><span class="v63-expand-k">Endpoint</span><span class="v63-expand-v"><code>${esc(endpoint)}</code></span></div>
                                                <div class="v63-expand-kv"><span class="v63-expand-k">Latest Diagnostic</span><span class="v63-expand-v">${esc(msg)}</span></div>
                                            </div>
                                        </td>
                                    </tr>`;
                            }).join('')}
                        </tbody>
                    </table>
                </div>`;
        }

        // Delegate clicks
        host.querySelectorAll('[data-act]').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                const act = btn.dataset.act;
                const pid = btn.dataset.pid;
                if (act === 'expand') {
                    if (STATE.expanded.has(pid)) STATE.expanded.delete(pid);
                    else STATE.expanded.add(pid);
                    renderContent();
                } else if (act === 'drawer') {
                    openDrawer(pid, 'connection');
                } else if (act === 'open_analyzer') {
                    closeDrawer();
                    if (typeof root.navToView === 'function') root.navToView('web_security_headers');
                } else if (act === 'local') { const rt = btn.dataset.route; if (rt && typeof root.navToView === 'function') root.navToView(rt); } else if (act === 'add') {
                    if (typeof root.openAddApiKeyModal === 'function') root.openAddApiKeyModal(pid);
                } else if (act === 'test') {
                    const iid = btn.dataset.iid;
                    measureIntegrationTest(pid, iid, btn);
                }
            });
        });
        host.querySelectorAll('.v63-row, .v63-card').forEach(el => {
            el.addEventListener('click', () => openDrawer(el.dataset.pid, 'connection'));
        });
    }

    function openDrawer(pid, tab) {
        STATE.lastFocusedEl = document.activeElement;
        STATE.drawerPid = pid;
        if (tab) STATE.drawerTab = tab;
        const backdrop = document.getElementById('v63DrawerBackdrop');
        const drawer = document.getElementById('v63Drawer');
        if (backdrop) backdrop.classList.add('open');
        if (drawer) drawer.classList.add('open');
        renderDrawer();
    }

    function closeDrawer() {
        STATE.drawerPid = null;
        const backdrop = document.getElementById('v63DrawerBackdrop');
        const drawer = document.getElementById('v63Drawer');
        if (backdrop) backdrop.classList.remove('open');
        if (drawer) drawer.classList.remove('open');
        if (STATE.lastFocusedEl && typeof STATE.lastFocusedEl.focus === 'function') {
            STATE.lastFocusedEl.focus();
        }
    }

    function renderDrawer() {
        const drawer = document.getElementById('v63Drawer');
        if (!drawer || !STATE.drawerPid) return;
        const rows = buildRows();
        const r = rows.find(x => x.provider_id === STATE.drawerPid);
        if (!r) { closeDrawer(); return; }
        const integ = r.integ;
        const v76 = (root.SNMKApiMcpV76 && root.SNMKApiMcpV76.getProvider(r.provider_id)) || null;
        const tabs = [
            { id: 'connection', label: 'Connection' },
            { id: 'guide', label: 'Setup Guide' },
        ];
        if (v76 && v76.oauth) tabs.push({ id: 'oauth', label: 'OAuth' });
        if (v76 && v76.mcp) tabs.push({ id: 'mcp', label: 'MCP' });
        tabs.push(
            { id: 'expiry_quota', label: 'Expiry & Quota' },
            { id: 'usage', label: 'Usage' },
            { id: 'diagnostics', label: 'Diagnostics' },
            { id: 'security', label: 'Security' },
            { id: 'used_by', label: 'Used By' },
            { id: 'documentation', label: 'Documentation' },
            { id: 'audit', label: 'Audit History' },
        );
        let body = '';
        if (STATE.drawerTab === 'connection') {
            body = `
                <div class="v63-diag-row"><span>Status</span><span class="v63-badge ${r.statusInfo.cls}"><span class="v63-badge-dot"></span>${esc(r.statusInfo.label)}</span></div>
                <div class="v63-diag-row"><span>Provider ID</span><code>${esc(r.provider_id)}</code></div>
                <div class="v63-diag-row"><span>Category</span><strong>${esc(CAT_LABELS[r.category] || r.category)}</strong></div><div class="v63-diag-row"><span>Pricing Tier</span><strong style="color:${(TIER_LABELS[r.free_tier]||{color:'var(--v63-muted)'}).color};">${esc((TIER_LABELS[r.free_tier]||{label:r.free_tier||'Unknown'}).label)}</strong></div>${r.subscription_note ? `<div class="v63-diag-row"><span>Requirements</span><strong style="max-width:250px;">${esc(r.subscription_note)}</strong></div>` : ''}
                <div class="v63-diag-row"><span>Credential Source</span><span class="v63-cred-pill ${r.credInfo.cls}">${esc(r.credInfo.label)}</span></div>
                <div class="v63-diag-row"><span>Auth Type</span><code>${esc(String(r.auth_type || 'unknown').replaceAll('_', ' '))}</code></div>
                <div class="v63-diag-row"><span>Endpoint</span><code>${esc((integ && integ.endpoint_url) || 'Provider Default')}</code></div>
                <div class="v63-diag-row"><span>Scope</span><strong>${esc((integ && integ.scope) || 'global')}</strong></div>
            `;
        } else if (STATE.drawerTab === 'guide') {
            const tm = TIER_LABELS[r.free_tier] || { label: r.free_tier || 'Unknown', color: 'var(--v63-muted)' };
            const steps = (v76 && v76.registration && Array.isArray(v76.registration.steps) && v76.registration.steps.length)
                ? v76.registration.steps
                : (r.free_tier === 'free_keyless'
                ? ['No API key required — public read-only endpoint.', 'Click Test Connection to verify live reachability.', 'Use dependent modules directly with zero extra setup.']
                : r.free_tier === 'free_local'
                ? ['Install the local open-source service on this host.', 'Verify the local endpoint URL (e.g. 127.0.0.1).', 'Save configuration with no paid key required.', 'Click Test Connection to verify availability.']
                : ['1. Create or sign in via the official Get API Key link below.', '2. Verify your account & review plan eligibility.', '3. Generate a minimal-scope API key or token.', '4. Click Configure / Rotate Key in SNMK and paste the secret.', '5. Save to the encrypted vault (PBKDF2HMAC + Fernet).', '6. Click Test Connection to verify live authentication.']);
            const ctaText = (v76 && v76.registration && v76.registration.cta_label) || 'Get API Key';
            body = `
                ${r.discontinued ? '<div class="v63-diag-row" style="border:1px solid rgba(255,69,100,.4);padding:8px;border-radius:7px;background:rgba(255,69,100,.1);"><strong style="color:#ff4564;text-align:left;">Discontinued API — prefer SNMK local checks.</strong></div>' : ''}
                ${r.deprecated && !r.discontinued ? `<div class="v63-diag-row" style="border:1px solid rgba(255,182,64,.4);padding:8px;border-radius:7px;background:rgba(255,182,64,.1);"><strong style="color:#ffb640;text-align:left;">Legacy provider — prefer ${esc(r.recommended_replacement || 'replacement')}.</strong></div>` : ''}
                <div class="v63-diag-row"><span>Plan Classification</span><strong style="color:${tm.color};">${esc(tm.label)}</strong></div>
                <div class="v63-diag-row"><span>Docs Verified</span><strong>${esc(r.docs_checked_at)}</strong></div>
                <div style="display:flex;flex-direction:column;gap:6px;margin-top:6px;">
                    ${steps.map(s => `<div style="font-size:12px;color:var(--v63-text-2);background:var(--v63-surface-2);padding:7px 10px;border-radius:7px;border:1px solid var(--v63-border);">${esc(s)}</div>`).join('')}
                </div>
                <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;">
                    ${r.registration_url ? `<a href="${esc(r.registration_url)}" target="_blank" rel="noopener" class="v63-btn v63-btn-sm v63-btn-primary" style="text-decoration:none;">${esc(ctaText)} ↗</a>` : ''}
                    ${r.credential_management_url ? `<a href="${esc(r.credential_management_url)}" target="_blank" rel="noopener" class="v63-btn v63-btn-sm" style="text-decoration:none;">Manage Keys ↗</a>` : ''}
                    ${r.documentation_url ? `<a href="${esc(r.documentation_url)}" target="_blank" rel="noopener" class="v63-btn v63-btn-sm" style="text-decoration:none;">Official Docs ↗</a>` : ''}
                </div>
            `;
        } else if (STATE.drawerTab === 'oauth' && root.SNMKApiMcpV76) {
            body = root.SNMKApiMcpV76.renderOAuthTab(r.provider_id, v76);
        } else if (STATE.drawerTab === 'mcp' && root.SNMKApiMcpV76) {
            body = root.SNMKApiMcpV76.renderMCPTab(r.provider_id, v76);
        } else if (STATE.drawerTab === 'expiry_quota' && root.SNMKApiMcpV76) {
            body = root.SNMKApiMcpV76.renderExpiryQuotaTab(r.provider_id, v76);
        } else if (STATE.drawerTab === 'usage') {
            const model = (integ && integ.config && integ.config.default_model) || (integ && integ.model) || 'Not configured';
            body = `
                <div class="v63-diag-row"><span>Active Model</span><code>${esc(model)}</code></div>
                <div class="v63-diag-row"><span>Latest Latency</span>${renderSparkline(r.provider_id, integ && integ.last_latency_ms)}</div>
                <div class="v63-diag-row"><span>Quota / Billing</span><strong>Not reported by provider API</strong></div>
            `;
        } else if (STATE.drawerTab === 'diagnostics') {
            const lastTested = (integ && integ.last_tested_at) ? integ.last_tested_at.slice(0, 19).replace('T', ' ') : 'Untested';
            body = `
                <div class="v63-diag-row"><span>Raw State</span><code>${esc(r.statusInfo.raw)}</code></div>
                <div class="v63-diag-row"><span>Last Tested</span><strong>${esc(lastTested)}</strong></div>
                <div class="v63-diag-row"><span>Message</span><strong>${esc((integ && (integ.last_error || integ.last_message)) || 'No error recorded')}</strong></div>
                <div class="v63-diag-row"><span>Config Version</span><strong>v${(integ && integ.config_version) || 1}</strong></div>
            `;
        } else if (STATE.drawerTab === 'security') {
            const masked = (integ && integ.masked_credentials) ? Object.entries(integ.masked_credentials) : [];
            body = `
                <div class="v63-diag-row"><span>Storage</span><strong>${esc(r.credInfo.label)}</strong></div>
                <div class="v63-diag-row"><span>At-Rest Protection</span><strong>PBKDF2HMAC + Fernet (AES-128-CBC)</strong></div>
                ${masked.length ? masked.map(([k, v]) => `<div class="v63-diag-row"><span>${esc(k)}</span><code>${esc(v)}</code></div>`).join('') : '<div class="v63-diag-row"><span>Credentials</span><strong>None stored</strong></div>'}
                <div class="v63-diag-row"><span>Last Updated</span><strong>${esc((integ && integ.updated_at) ? integ.updated_at.slice(0, 19).replace('T', ' ') : '—')}</strong></div>
            `;
        } else if (STATE.drawerTab === 'used_by') {
            body = r.used_by.length
                ? `<div style="display:flex;flex-wrap:wrap;gap:6px;">${r.used_by.map(u => `<span class="v63-chip" style="padding:4px 9px;font-size:12px;">${esc(u)}</span>`).join('')}</div>`
                : `<div class="v63-prov-meta">No module dependencies listed for this provider.</div>`;
        } else if (STATE.drawerTab === 'documentation') {
            const links = [
                ['Official Registration', r.registration_url],
                ['Credential Management', r.credential_management_url],
                ['API Documentation', r.documentation_url],
            ].filter(([, url]) => url);
            const fields = r.credential_fields.map(f => `${esc(f.label || f.key)}${f.required ? ' (required)' : ' (optional)'}`).join(', ');
            body = `
                <div class="v63-diag-row"><span>Auth Type</span><code>${esc(String(r.auth_type || 'unknown').replaceAll('_', ' '))}</code></div>
                <div class="v63-diag-row"><span>Pricing Tier</span><strong>${esc((TIER_LABELS[r.free_tier] || { label: r.free_tier || 'Unknown' }).label)}</strong></div>
                ${r.subscription_note ? `<div class="v63-diag-row"><span>Subscription</span><strong style="max-width:250px;">${esc(r.subscription_note)}</strong></div>` : ''}
                ${fields ? `<div class="v63-diag-row"><span>Config Fields</span><strong style="max-width:250px;">${fields}</strong></div>` : ''}
                ${r.required_permissions.length ? `<div class="v63-diag-row"><span>Min. Permissions</span><strong style="max-width:250px;">${esc(r.required_permissions.join('; '))}</strong></div>` : ''}
                ${r.env_vars.length ? `<div class="v63-diag-row"><span>Env Vars</span><code>${esc(r.env_vars.join(', '))}</code></div>` : ''}
                ${r.safe_probe ? `<div class="v63-diag-row"><span>Safe Validation</span><strong style="max-width:250px;">${esc(r.safe_probe)}</strong></div>` : ''}
                ${r.limitations ? `<div class="v63-diag-row"><span>Limitations</span><strong style="max-width:250px;">${esc(r.limitations)}</strong></div>` : ''}
                ${r.local_alternative ? `<div class="v63-diag-row"><span>Local Alternative</span><strong style="max-width:250px;">${esc(r.local_alternative)}</strong></div>` : ''}
                ${r.setup_instructions ? `<div class="v63-diag-row"><span>Setup Guide</span><strong style="max-width:250px;white-space:pre-wrap;font-weight:500;">${esc(r.setup_instructions)}</strong></div>` : ''}
                <div class="v63-diag-row"><span>Official Links</span><span style="display:flex;flex-direction:column;gap:6px;align-items:flex-end;">${links.map(([label, url]) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer" style="color:var(--v63-cyan);font-size:12px;text-decoration:none;font-weight:600;">${esc(label)} &#8599;</a>`).join('') || '<strong>Unavailable</strong>'}</span></div>
            `;
        } else {
            body = `
                <div class="v63-prov-meta">Open the Audit Logs workspace to inspect full signed events for <code>${esc(r.provider_id)}</code>.</div>
                <button type="button" class="v63-btn v63-btn-sm" id="v63OpenAuditBtn" style="align-self:flex-start;">View Audit Logs</button>
            `;
        }

        drawer.innerHTML = `
            <div class="v63-drawer-head">
                <div style="display:flex;align-items:center;gap:10px;min-width:0;">
                    ${iconHtml(r.provider_id, r.category, 38, r.display_name)}
                    <div style="min-width:0;">
                        <div style="font-size:15px;font-weight:800;color:var(--v63-text);">${esc(r.display_name)}</div>
                        <div class="v63-prov-meta">${esc(CAT_LABELS[r.category] || r.category)} · ${esc(r.statusInfo.label)}</div>
                        ${v76 && root.SNMKApiMcpV76 ? `<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:4px;">${root.SNMKApiMcpV76.renderMethodAndSubBadges(v76)}</div>` : ''}
                    </div>
                </div>
                <button type="button" class="v63-btn v63-btn-sm" id="v63DrawerClose" aria-label="Close drawer">✕</button>
            </div>
            <div class="v63-drawer-tabs" role="tablist">
                ${tabs.map(t => `<button type="button" class="v63-drawer-tab${STATE.drawerTab === t.id ? ' active' : ''}" data-tab="${t.id}" role="tab" aria-selected="${STATE.drawerTab === t.id}">${t.label}</button>`).join('')}
            </div>
            <div class="v63-drawer-body">${body}</div>
            <div class="v63-drawer-foot">
                <div style="display:flex;gap:12px;flex-wrap:wrap;align-items:center;">
                    ${r.documentation_url ? `<a href="${esc(r.documentation_url)}" target="_blank" rel="noopener noreferrer" style="color:var(--v63-cyan);font-size:12px;text-decoration:none;font-weight:600;">API Docs ↗</a>` : ''}
                    ${r.registration_url ? `<a href="${esc(r.registration_url)}" target="_blank" rel="noopener noreferrer" class="v63-btn v63-btn-sm" style="text-decoration:none;">Get API Key &#8599;</a>` : ''}
                </div>
                <div style="display:flex;gap:8px;flex-wrap:wrap;">
                    ${r.provider_id === 'local_security_headers' ? `<button type="button" class="v63-btn v63-btn-sm v63-btn-primary" id="v63DrawerOpenAnalyzer">Open Analyzer</button>` : ''}
                    ${integ && !r.discontinued ? `<button type="button" class="v63-btn v63-btn-sm" id="v63DrawerRotate">Rotate Key</button>` : ''}
                    ${r.discontinued
                        ? `<button type="button" class="v63-btn v63-btn-sm" disabled title="Discontinued API — new configuration disabled">Discontinued</button>`
                        : integ
                            ? `<button type="button" class="v63-btn v63-btn-sm v63-btn-primary" id="v63DrawerTest">Test Connection</button>`
                            : `<button type="button" class="v63-btn v63-btn-sm v63-btn-primary" id="v63DrawerAdd">Configure</button>`}
                </div>
            </div>
        `;
        drawer.querySelector('#v63DrawerClose').addEventListener('click', closeDrawer);
        drawer.querySelectorAll('.v63-drawer-tab').forEach(btn => {
            btn.addEventListener('click', () => {
                STATE.drawerTab = btn.dataset.tab;
                renderDrawer();
            });
        });
        const analyzerBtn = drawer.querySelector('#v63DrawerOpenAnalyzer');
        if (analyzerBtn) analyzerBtn.addEventListener('click', () => { closeDrawer(); if (typeof root.navToView === 'function') root.navToView('web_security_headers'); });
        const auditBtn = drawer.querySelector('#v63OpenAuditBtn');
        if (auditBtn) auditBtn.addEventListener('click', () => { closeDrawer(); if (typeof root.navToView === 'function') root.navToView('cyber_audit'); });
        const testBtn = drawer.querySelector('#v63DrawerTest');
        if (testBtn && integ) testBtn.addEventListener('click', () => { measureIntegrationTest(r.provider_id, integ.id, testBtn); });
        const rotBtn = drawer.querySelector('#v63DrawerRotate');
        if (rotBtn && integ) rotBtn.addEventListener('click', () => { closeDrawer(); if (typeof root.openAddApiKeyModal === 'function') root.openAddApiKeyModal(r.provider_id); });
        const addBtn = drawer.querySelector('#v63DrawerAdd');
        if (addBtn) addBtn.addEventListener('click', () => { closeDrawer(); if (typeof root.openAddApiKeyModal === 'function') root.openAddApiKeyModal(r.provider_id); });
        if (root.SNMKApiMcpV76) root.SNMKApiMcpV76.bindDrawerTabEvents(drawer, r.provider_id, renderDrawer);
    }

    function renderAll() {
        if (!ensureShell()) return;
        const rows = buildRows();
        const tsEl = document.getElementById('v63SyncTs');
        if (tsEl && STATE.lastSync) tsEl.textContent = `Synced ${STATE.lastSync.toLocaleTimeString()}`;
        renderOverview(rows);
        renderAlertBanner(rows);
        populateCategories(rows);
        renderContent();
        if (STATE.drawerPid) renderDrawer();
    }

    function sync(apiKeysState) {
        if (!apiKeysState) return;
        STATE.providers = Array.isArray(apiKeysState.providers) ? apiKeysState.providers : [];
        STATE.integrations = Array.isArray(apiKeysState.integrations) ? apiKeysState.integrations : [];
        STATE.summary = apiKeysState.summary || null;
        STATE.lastSync = new Date();
        // Sync real latency history straight from SNMK's local SQLite database
        for (const i of STATE.integrations) {
            const pid = i.provider_id;
            if (Array.isArray(i.latency_history) && i.latency_history.length) {
                STATE.latencyHistory[pid] = i.latency_history
                    .filter(v => typeof v === 'number' && isFinite(v) && v >= 0)
                    .map(v => Math.round(v))
                    .slice(-16);
                saveLatencyHistory();
            } else if (typeof i.last_latency_ms === 'number' && isFinite(i.last_latency_ms)) {
                recordLatency(pid, i.last_latency_ms);
            }
        }
        renderAll();
        if (root.SNMKApiMcpV76 && typeof root.SNMKApiMcpV76.loadOverview === 'function') {
            root.SNMKApiMcpV76.loadOverview().then(() => { if (STATE.drawerPid) renderDrawer(); });
        }
    }

    const api = {
        sync,
        renderAll,
        openDrawer,
        closeDrawer,
        resolveCredentialSource,
        classifyRecord,
        buildRows,
        computeCounts,
        filterAndSort,
        _state: STATE,
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    }
    if (root) {
        root.SNMKApiConnectionsV63 = api;
    }
})(typeof window !== 'undefined' ? window : globalThis);
