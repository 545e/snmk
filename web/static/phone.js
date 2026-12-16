/*
 * SNMK - AI Mobile Intelligence Center (frontend controller)
 *
 * Every value rendered here comes from the backend. Missing data is shown as
 * "Unavailable"/"Unsupported", never replaced with a plausible placeholder.
 * The map highlights a country reference area; it never plots a device.
 */
(function () {
    'use strict';

    let miMap = null;
    let miReferenceLayer = null;
    let miTileLayer = null;
    let miDarkTiles = false;
    let miAbort = null;
    let miLastResult = null;
    let miConsentId = null;
    let miSessionId = null;

    // Approximate country bounding boxes used ONLY to highlight a reference
    // area. They are not a position and are labelled as such in the UI.
    const COUNTRY_BOUNDS = {
        IN: [[6.55, 68.1], [35.7, 97.4]],
        US: [[24.4, -125.0], [49.4, -66.9]],
        GB: [[49.9, -8.6], [60.9, 1.8]],
        DE: [[47.3, 5.9], [55.1, 15.0]],
        FR: [[41.3, -5.1], [51.1, 9.6]],
        AU: [[-43.7, 113.2], [-10.7, 153.6]],
        BR: [[-33.8, -73.9], [5.3, -34.8]],
        JP: [[24.0, 123.0], [45.6, 145.9]],
        SG: [[1.16, 103.6], [1.47, 104.1]],
        AE: [[22.6, 51.6], [26.1, 56.4]],
        CA: [[41.7, -141.0], [83.1, -52.6]],
        CN: [[18.2, 73.5], [53.6, 135.1]],
        RU: [[41.2, 19.6], [81.9, -169.0]]
    };

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

    function setStatus(message, kind) {
        const el = $('miStatus');
        if (!el) return;
        el.textContent = message || '';
        el.className = 'mi-status' + (kind ? ' mi-status-' + kind : '');
    }

    function setText(id, value) {
        const el = $(id);
        if (el) el.textContent = value === null || value === undefined || value === '' ? '\u2014' : String(value);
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

    window.initMobileIntelView = function () {
        miInitMap();
        miLoadProviders();
        miLoadHistory();
        miLoadAgents();
    };

    // ---- validation / lookup ------------------------------------------------
    function requestBody() {
        return {
            number: ($('miNumberInput') || {}).value || '',
            region: ($('miRegionSelect') || {}).value || null
        };
    }

    window.miValidate = async function () {
        const body = requestBody();
        if (!body.number.trim()) { setStatus('Enter a phone number first.', 'error'); return; }
        setStatus('Validating locally...', 'info');
        try {
            const data = await api('/api/phone/validate', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
            });
            setText('miValid', data.valid ? 'Yes' : 'No');
            setText('miCountry', data.country_name || 'Unavailable');
            setText('miType', data.number_type);
            setText('miCarrierOriginal', data.original_carrier);
            setText('miTimezone', (data.timezones || []).join(', ') || 'Unavailable');
            setText('miConfidence', '\u2014');
            setText('miRisk', '\u2014');
            setText('miAiStatus', '\u2014');
            setText('miVerification', '\u2014');
            setText('miCarrierCurrent', 'Not looked up');
            setStatus(data.valid
                ? `Valid ${data.number_type} number in ${data.country_name || 'unknown country'} (${data.masked_number}).`
                : `Invalid: ${data.error}`, data.valid ? 'success' : 'error');
            if (data.valid && data.iso_country) miHighlightCountry(data.iso_country);
        } catch (err) {
            setStatus('Validation failed: ' + err.message, 'error');
        }
    };

    window.miLookup = async function () {
        const body = requestBody();
        if (!body.number.trim()) { setStatus('Enter a phone number first.', 'error'); return; }
        if (!($('miAuthConfirm') || {}).checked) { setStatus('Confirm you are authorized to look up this number.', 'error'); return; }
        const authRef = (($('miAuthRef') || {}).value || '').trim();
        if (!authRef) { setStatus('An authorization reference is required.', 'error'); return; }
        const provider = ($('miProviderSelect') || {}).value;
        body.authorization_ref = authRef;
        if (provider) body.providers = [provider];

        miAbort = new AbortController();
        $('miAnalyzeBtn').disabled = true;
        $('miValidateBtn').disabled = true;
        $('miCancelBtn').disabled = false;
        setStatus('Running authorized lookup...', 'info');
        try {
            const data = await api('/api/phone/lookup', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body), signal: miAbort.signal
            });
            miAbort = null;
            if (data.status === 'REJECTED') {
                setStatus('Rejected: ' + (data.error || 'invalid number'), 'error');
                return;
            }
            miLastResult = data;
            miRenderResult(data);
            miLoadHistory();
            miLoadAgents();
            setStatus(`Lookup ${data.lookup_id} completed. Verification: ${(data.verification || {}).status}.`, 'success');
        } catch (err) {
            if (err.name === 'AbortError') setStatus('Lookup cancelled.', 'info');
            else setStatus('Lookup failed: ' + err.message, 'error');
        } finally {
            miAbort = null;
            $('miAnalyzeBtn').disabled = false;
            $('miValidateBtn').disabled = false;
            $('miCancelBtn').disabled = true;
        }
    };

    window.miCancel = function () {
        if (miAbort) { miAbort.abort(); miAbort = null; }
    };

    function miRenderResult(data) {
        setText('miValid', data.country_name ? 'Yes' : '\u2014');
        setText('miCountry', data.country_name || 'Unavailable');
        setText('miType', data.number_type);
        setText('miCarrierOriginal', data.carrier_original || 'Unavailable');
        setText('miCarrierCurrent', data.carrier_current || 'Unavailable');
        setText('miTimezone', data.timezone || 'Unavailable');
        setText('miConfidence', `${data.confidence_level} (${data.confidence_score})`);
        setText('miRisk', data.risk_level);
        setText('miAiStatus', data.ai_status);
        setText('miVerification', (data.verification || {}).status || 'Unavailable');

        const summary = $('miAiSummary');
        if (summary) {
            summary.innerHTML = `<strong>${safe(data.ai_provider || 'Unavailable')}</strong> / ${safe(data.ai_model || '')}`
                + `<div style="margin-top:6px;">${safe(data.ai_summary || 'No summary available.')}</div>`;
        }
        const reasons = $('miConfidenceReasons');
        if (reasons) {
            reasons.innerHTML = (data.confidence_reasons || []).map((r) => `<li>${safe(r)}</li>`).join('')
                || '<li>Unavailable</li>';
        }
        const risk = $('miRiskIndicators');
        if (risk) {
            const items = (data.risk_indicators || []).map((i) =>
                `<li><strong>${safe(i.indicator)}</strong>: ${safe(i.value)} <em>(${safe(i.classification)})</em> - ${safe(i.note)}</li>`);
            (data.unsupported_information || []).forEach((u) => items.push(`<li><em>Unsupported:</em> ${safe(u)}</li>`));
            (data.conflicting_information || []).forEach((c) => items.push(`<li><em>Conflicting:</em> ${safe(c.field)}</li>`));
            risk.innerHTML = items.join('') || '<li>No indicators reported.</li>';
        }
        const tasks = $('miAgentTasks');
        if (tasks) {
            const list = data.agent_tasks || [];
            tasks.innerHTML = list.length
                ? list.map((t) => `<span class="mi-pill">${safe(t.agent_name)}: ${safe(t.status)}</span>`).join(' ')
                : 'No tasks recorded.';
        }
        if (data.iso_country) miHighlightCountry(data.iso_country);
        const geoSource = $('miGeoSource');
        if (geoSource) geoSource.textContent = 'Geographic source: ' + ((data.geolocation || {}).source || 'Unavailable');
    }

    // ---- providers -----------------------------------------------------------
    window.miLoadProviders = async function () {
        const body = $('miProvidersBody');
        try {
            const data = await api('/api/phone/providers');
            const usage = {};
            (data.usage || []).forEach((u) => { usage[u.provider] = (usage[u.provider] || 0) + (u.calls || 0); });
            if (body) {
                body.innerHTML = (data.providers || []).map((p) => {
                    const health = (p.health || {}).status || 'Unknown';
                    const caps = (p.capabilities || []).join(', ');
                    return `<tr>
                        <td><strong>${safe(p.name)}</strong><div class="mi-muted">${safe(p.id)}</div></td>
                        <td>${p.configured ? '<span class="mi-ok">Yes</span>' : '<span class="mi-muted">Not configured</span>'}</td>
                        <td>${safe(health)}<div class="mi-muted">${usage[p.id] ? usage[p.id] + ' calls recorded' : ''}</div></td>
                        <td class="mi-muted">${safe(caps)}</td>
                        <td>${p.cost_per_lookup_usd ? '$' + Number(p.cost_per_lookup_usd).toFixed(4) : 'Free'}</td>
                        <td><button class="btn btn-secondary" style="font-size:11px;padding:3px 8px;" onclick="miTestProvider('${safe(p.id)}')">Test</button></td>
                    </tr>`;
                }).join('') || '<tr><td colspan="6" class="mi-muted">No providers registered.</td></tr>';
            }
            const select = $('miProviderSelect');
            if (select) {
                select.innerHTML = '<option value="">Auto (local first, then configured)</option>'
                    + (data.providers || []).filter((p) => p.configured && p.id !== 'local')
                        .map((p) => `<option value="${safe(p.id)}">${safe(p.name)}</option>`).join('');
            }
        } catch (err) {
            if (body) body.innerHTML = `<tr><td colspan="6" class="mi-muted">Providers unavailable: ${safe(err.message)}</td></tr>`;
        }
    };

    window.miTestProvider = async function (providerId) {
        setStatus(`Testing ${providerId}...`, 'info');
        try {
            const data = await api('/api/phone/providers/test', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider: providerId })
            });
            setStatus(`${providerId}: ${data.status}${data.error_message ? ' - ' + data.error_message : ''}`,
                data.status === 'Connected' ? 'success' : 'error');
            miLoadProviders();
        } catch (err) {
            setStatus('Provider test failed: ' + err.message, 'error');
        }
    };

    // ---- history -------------------------------------------------------------
    window.miLoadHistory = async function () {
        const body = $('miHistoryBody');
        try {
            const search = (($('miHistorySearch') || {}).value || '').trim();
            const query = new URLSearchParams({ limit: '50' });
            if (search) query.set('search', search);
            const data = await api('/api/phone/history?' + query.toString());
            if (body) {
                body.innerHTML = (data.items || []).map((item) => `<tr>
                    <td><code>${safe(item.masked_number)}</code></td>
                    <td>${safe(item.country_name || 'Unavailable')}<div class="mi-muted">${safe(item.region || '')}</div></td>
                    <td>${safe(item.number_type || 'Unavailable')}</td>
                    <td>${safe(item.carrier_current || 'Unavailable')}</td>
                    <td>${safe(item.confidence_level || 'Unknown')}</td>
                    <td>${safe(item.risk_level || 'Unknown')}</td>
                    <td class="mi-muted">${safe((item.created_at || '').replace('T', ' ').slice(0, 19))}</td>
                    <td><button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="miViewLookup('${safe(item.lookup_id)}')">View</button>
                        <button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="miDeleteLookup('${safe(item.lookup_id)}')">Delete</button></td>
                </tr>`).join('') || '<tr><td colspan="8" class="mi-muted">No lookups yet.</td></tr>';
            }
        } catch (err) {
            if (body) body.innerHTML = `<tr><td colspan="8" class="mi-muted">History unavailable: ${safe(err.message)}</td></tr>`;
        }
    };

    window.miViewLookup = async function (lookupId) {
        try {
            const data = await api('/api/phone/results/' + encodeURIComponent(lookupId));
            miRenderResult(data);
            setStatus('Loaded stored result ' + lookupId, 'info');
        } catch (err) {
            setStatus('Could not load result: ' + err.message, 'error');
        }
    };

    window.miDeleteLookup = async function (lookupId) {
        if (!window.confirm('Delete lookup ' + lookupId + '? This cannot be undone.')) return;
        try {
            await api('/api/phone/results/' + encodeURIComponent(lookupId), { method: 'DELETE' });
            setStatus('Deleted ' + lookupId, 'info');
            miLoadHistory();
        } catch (err) {
            setStatus('Delete failed: ' + err.message, 'error');
        }
    };

    // ---- agents ---------------------------------------------------------------
    window.miLoadAgents = async function () {
        try {
            const data = await api('/api/phone/agents/status?limit=50');
            const counts = data.counts || {};
            const summary = Object.keys(counts).map((k) => `${k}=${counts[k]}`).join(', ') || 'no tasks yet';
            const tasks = $('miAgentTasks');
            if (tasks && !miLastResult) tasks.textContent = summary;
        } catch (err) { /* non-fatal */ }
    };

    // ---- map -------------------------------------------------------------------
    function miInitMap() {
        if (miMap || typeof L === 'undefined') return;
        const el = $('miMap');
        if (!el) return;
        miMap = L.map(el, { zoomControl: true, attributionControl: true }).setView([20, 0], 2);
        miTileLayer = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
            maxZoom: 19, attribution: '&copy; OpenStreetMap contributors'
        }).addTo(miMap);
        setTimeout(() => miMap.invalidateSize(), 200);
    }

    window.miHighlightCountry = function (iso) {
        miInitMap();
        if (!miMap) return;
        if (miReferenceLayer) { miMap.removeLayer(miReferenceLayer); miReferenceLayer = null; }
        const bounds = COUNTRY_BOUNDS[String(iso || '').toUpperCase()];
        if (!bounds) {
            const geoSource = $('miGeoSource');
            if (geoSource) geoSource.textContent = 'Geographic source: country reference unavailable for ' + (iso || 'unknown');
            return;
        }
        miReferenceLayer = L.rectangle(bounds, {
            color: '#38bdf8', weight: 1.5, fillColor: '#38bdf8', fillOpacity: 0.12
        }).addTo(miMap).bindPopup(`Country reference area: ${safe(iso)} (approximate boundary, not a position)`);
        miMap.fitBounds(bounds, { padding: [20, 20] });
    };

    window.miResetMap = function () {
        miInitMap();
        if (!miMap) return;
        if (miReferenceLayer) { miMap.removeLayer(miReferenceLayer); miReferenceLayer = null; }
        miMap.setView([20, 0], 2);
        const geoSource = $('miGeoSource');
        if (geoSource) geoSource.textContent = 'Geographic source: \u2014';
    };

    window.miToggleMapFullscreen = function () {
        const el = $('miMap');
        if (!el) return;
        el.classList.toggle('mi-map-fullscreen');
        if (miMap) setTimeout(() => miMap.invalidateSize(), 150);
    };

    window.miToggleMapTheme = function () {
        miDarkTiles = !miDarkTiles;
        const el = $('miMap');
        if (el) el.classList.toggle('mi-map-dark', miDarkTiles);
    };

    // ---- consent-based location sharing ---------------------------------------
    window.miCreateConsent = async function () {
        const subject = (($('miConsentSubject') || {}).value || '').trim();
        if (!subject) { setConsentStatus('Enter who is consenting first.', 'error'); return; }
        try {
            const data = await api('/api/location/consent', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ subject })
            });
            miConsentId = data.consent_id;
            setConsentStatus(`Consent created (${miConsentId}), valid ${data.ttl_minutes} minutes.`, 'success');
        } catch (err) {
            setConsentStatus('Consent unavailable: ' + err.message, 'error');
        }
    };

    window.miShareLocation = function () {
        if (!miConsentId) { setConsentStatus('Create a consent record first.', 'error'); return; }
        if (!navigator.geolocation) { setConsentStatus('Browser geolocation is unavailable.', 'error'); return; }
        setConsentStatus('Requesting browser location permission...', 'info');
        navigator.geolocation.getCurrentPosition(async (pos) => {
            try {
                const data = await api('/api/location/share', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        consent_id: miConsentId,
                        latitude: pos.coords.latitude,
                        longitude: pos.coords.longitude,
                        accuracy: pos.coords.accuracy
                    })
                });
                miSessionId = data.session_id;
                setConsentStatus(`Shared once until ${data.expires_at}. Stop any time with "Stop sharing".`, 'success');
            } catch (err) {
                setConsentStatus('Share failed: ' + err.message, 'error');
            }
        }, (err) => setConsentStatus('Location permission declined: ' + err.message, 'error'),
            { enableHighAccuracy: false, timeout: 8000 });
    };

    window.miRevokeSharing = async function () {
        if (!miConsentId && !miSessionId) { setConsentStatus('Nothing to stop.', 'info'); return; }
        try {
            const data = await api('/api/location/revoke', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ consent_id: miConsentId, session_id: miSessionId })
            });
            miConsentId = null;
            miSessionId = null;
            setConsentStatus(`Sharing stopped (session: ${data.session_revoked}, consent: ${data.consent_revoked}).`, 'success');
        } catch (err) {
            setConsentStatus('Revoke failed: ' + err.message, 'error');
        }
    };

    function setConsentStatus(message, kind) {
        const el = $('miConsentStatus');
        if (!el) return;
        el.textContent = message;
        el.className = 'mi-status' + (kind ? ' mi-status-' + kind : '');
    }
})();
