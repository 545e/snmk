/*
 * SNMK MAP - Mobile Number Information & consent-based geolocation
 *
 * All values come from the backend. Missing metadata is shown as
 * Unavailable/Unknown, never invented. Numbering-plan geography is drawn as a
 * country reference rectangle, never as a device position.
 */
(function () {
    'use strict';

    let mmMap = null;
    let mmTiles = null;
    let mmLayerGroup = null;
    let mmLastMetadata = null;
    let mmLastRecord = null;
    let mmLastGps = null;
    let mmSessionId = null;
    let mmConsentId = null;
    let mmRequestSeq = 0;
    let mmEditingContactId = null;
    let mmFullscreen = false;
    let mmTelegramChallenge = null;

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

    const COUNTRY_BOUNDS = {
        IN: [[6.55, 68.1], [35.7, 97.4]], US: [[24.4, -125.0], [49.4, -66.9]],
        GB: [[49.9, -8.6], [60.9, 1.8]], DE: [[47.3, 5.9], [55.1, 15.0]],
        FR: [[41.3, -5.1], [51.1, 9.6]], AU: [[-43.7, 113.2], [-10.7, 153.6]],
        BR: [[-33.8, -73.9], [5.3, -34.8]], JP: [[24.0, 123.0], [45.6, 145.9]],
        SG: [[1.16, 103.6], [1.47, 104.1]], AE: [[22.6, 51.6], [26.1, 56.4]],
        CA: [[41.7, -141.0], [83.1, -52.6]], CN: [[18.2, 73.5], [53.6, 135.1]],
    };

    function setStatus(text, kind) {
        const el = $('mmStatus');
        if (!el) return;
        el.textContent = text || '';
        el.className = 'mi-status' + (kind ? ' mi-status-' + kind : '');
    }

    function setConsentStatus(text, kind) {
        const el = $('mmConsentStatus');
        if (!el) return;
        el.textContent = text || '';
        el.className = 'mi-status' + (kind ? ' mi-status-' + kind : '');
    }

    function setText(id, value) {
        const el = $(id);
        if (el) el.textContent = (value === null || value === undefined || value === '') ? '\u2014' : String(value);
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

    function currentNumber() {
        return (($('mmNumberInput') || {}).value || '').trim();
    }

    function currentRegion() {
        return ($('mmCountrySelect') || {}).value || 'IN';
    }

    // ---- init / modes ---------------------------------------------------------
    window.mmInit = function () {
        // The map is NOT initialized here: opening Mobile Number must not fetch
        // tiles or run any network work. It is created on the first explicit
        // location action (GPS, shared session, saved place).
        mmLoadProviders();
        mmLoadContacts();
        mmLoadSavedLocations();
    };

    function mmRevealMapCard() {
        const card = $('mmMapCard');
        if (card) card.style.display = '';
        mmInitMap();
        if (mmMap) setTimeout(() => mmMap.invalidateSize(), 150);
    }

    function mmInitMap() {
        if (typeof L === 'undefined') return;
        if (mmMap) { setTimeout(() => mmMap.invalidateSize(), 150); return; }
        const el = $('mmMap');
        if (!el) return;
        mmMap = L.map(el, { zoomControl: true, attributionControl: true }).setView([20, 0], 2);
        mmTiles = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
            maxZoom: 19, attribution: '&copy; OpenStreetMap contributors'
        }).addTo(mmMap);
        mmLayerGroup = L.layerGroup().addTo(mmMap);
        setTimeout(() => mmMap.invalidateSize(), 200);
    }

    window.mmSelectMode = function (mode) {
        document.querySelectorAll('.mm-mode').forEach((b) => {
            const active = b.dataset.mode === mode;
            b.classList.toggle('active', active);
            b.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        // Existing MAP tools are reused instead of being rebuilt.
        if (mode === 'gps' || mode === 'geolocation' || mode === 'coordinates') switchMapTab('geolocation');
        else if (mode === 'ip' || mode === 'organization') switchMapTab('origin');
        else if (mode === 'network') switchMapTab('overview');
        else if (mode === 'contacts') { if ($('mmDirectoryCard')) $('mmDirectoryCard').scrollIntoView({ behavior: 'smooth', block: 'start' }); }
        else switchMapTab('mobile');
    };

    window.mmCountryChanged = function () {
        const select = $('mmCountrySelect');
        const option = select && select.options[select.selectedIndex];
        const input = $('mmNumberInput');
        if (input && option) input.placeholder = `Local number or +${option.dataset.code} ...`;
    };

    // ---- number analysis -------------------------------------------------------
    window.mmAnalyze = async function () {
        const number = currentNumber();
        if (!number) { setStatus('Enter a mobile number first.', 'error'); return; }
        const seq = ++mmRequestSeq;
        const btn = $('mmAnalyzeBtn');
        if (btn) btn.disabled = true;
        setStatus('Analyzing number locally...', 'info');
        try {
            const source = ($('mmDataSource') || {}).value || 'local';
            const path = source === 'local' ? '/api/map/mobile/metadata' : '/api/map/mobile/metadata';
            const data = await api(path, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ number, region: currentRegion() }),
            });
            if (seq !== mmRequestSeq) return;  // a newer request superseded this one
            mmLastMetadata = data;
            mmRenderMetadata(data);
            setStatus(data.valid ? 'Number analyzed. Metadata is numbering-plan information only.'
                : 'Invalid number: ' + (data.error || 'unknown reason'), data.valid ? 'success' : 'error');
            if ($('mmInfoMode') && $('mmInfoMode').value === 'record') mmAuthorizedRecord();
        } catch (err) {
            if (seq === mmRequestSeq) setStatus('Analysis failed: ' + err.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    function mmRenderMetadata(data) {
        setText('mmKpiStatus', data.valid ? 'Valid pattern' : 'Invalid');
        setText('mmKpiCountry', data.country_name ? `${data.country_name} (+${data.country_code})` : 'Unavailable');
        setText('mmKpiType', data.number_type);
        setText('mmKpiCarrier', data.original_carrier);
        setText('mmKpiRegion', data.numbering_plan_region || 'Unavailable');
        setText('mmKpiTimezone', (data.timezones || []).join(', ') || 'Unavailable');
        setText('mmKpiSource', 'Local metadata');
        setText('mmKpiUpdated', new Date().toLocaleString());

        const summary = $('mmSummary');
        if (summary) {
            summary.innerHTML = [
                ['Mobile number', data.e164_masked],
                ['Country', data.country_name],
                ['Calling code', data.country_code ? '+' + data.country_code : 'Unavailable'],
                ['Number type', data.number_type],
                ['Pattern validity', data.valid ? 'Valid numbering pattern' : 'Invalid'],
                ['Original carrier', data.original_carrier],
                ['Metadata region', data.numbering_plan_region || 'Unavailable'],
                ['Time zone', (data.timezones || []).join(', ') || 'Unavailable'],
                ['International format', data.international_format || 'Unavailable'],
                ['National format', data.national_format || 'Unavailable'],
            ].map(([k, v]) => `<div style="display:flex;gap:10px;padding:3px 0;border-bottom:1px solid var(--border);">
                <span class="mi-muted" style="min-width:150px;">${safe(k)}</span><span>${safe(v ?? 'Unavailable')}</span></div>`).join('');
        }
        const quality = $('mmQuality');
        if (quality) {
            quality.innerHTML = `
                <div><span class="mi-pill" style="border:1px solid #22c55e;color:#22c55e;">Local validation</span>
                <span class="mi-pill" style="border:1px solid #38bdf8;color:#38bdf8;">Numbering plan</span>
                <span class="mi-pill" style="border:1px solid #f59e0b;color:#f59e0b;">Approximate region</span></div>
                <div class="mi-muted" style="margin-top:8px;">Source: ${safe(data.metadata_source)} · Checked: ${safe(data.checked_at)}</div>
                <ul class="mi-list">${(data.limitations || []).map((l) => `<li>${safe(l)}</li>`).join('')}</ul>`;
        }
        const geo = $('mmGeoInfo');
        if (geo) {
            geo.innerHTML = `
                <div><strong>Location source:</strong> numbering plan (approximate)</div>
                <div><strong>Country:</strong> ${safe(data.country_name || 'Unavailable')}</div>
                <div><strong>Region:</strong> ${safe(data.numbering_plan_region || 'Unavailable')}</div>
                <div><strong>Time zone:</strong> ${safe((data.timezones || []).join(', ') || 'Unavailable')}</div>
                <div class="mi-muted" style="margin-top:6px;">Numbering-plan country. Current location unknown.</div>`;
        }
    }

    // ---- map -------------------------------------------------------------------
    function mmClearLayers() {
        if (mmLayerGroup) mmLayerGroup.clearLayers();
    }

    function mmShowCountry(iso) {
        mmInitMap();
        if (!mmMap) return;
        mmClearLayers();
        const bounds = COUNTRY_BOUNDS[String(iso || '').toUpperCase()];
        const notice = $('mmMapNotice');
        if (!bounds) {
            if (notice) notice.textContent = 'Numbering-plan country. Current location unknown. (No reference extent available for ' + (iso || 'unknown') + '.)';
            return;
        }
        const rect = L.rectangle(bounds, { color: '#f59e0b', weight: 1.5, fillColor: '#f59e0b', fillOpacity: 0.1 })
            .bindPopup('Numbering-plan country reference area (approximate). Not a device location.');
        mmLayerGroup.addLayer(rect);
        mmMap.fitBounds(bounds, { padding: [20, 20] });
        if (notice) notice.textContent = 'Numbering-plan country. Current location unknown.';
    }

    window.mmViewOnMap = function () {
        if (mmLastGps) { mmRevealMapCard(); mmMap.setView([mmLastGps.latitude, mmLastGps.longitude], 13); return; }
        setStatus('A phone number has no device location to map. Open the GPS Location workspace to map your own location.', 'info');
    };

    window.mmUseMyLocation = function () {
        if (!navigator.geolocation) { setStatus('Geolocation is not supported by this browser.', 'error'); return; }
        if (!window.isSecureContext) { setStatus('Geolocation requires HTTPS or http://127.0.0.1 (insecure context).', 'error'); return; }
        mmRevealMapCard();
        setStatus('Requesting browser location permission...', 'info');
        navigator.geolocation.getCurrentPosition((pos) => {
            mmLastGps = {
                latitude: pos.coords.latitude, longitude: pos.coords.longitude,
                accuracy: pos.coords.accuracy, altitude: pos.coords.altitude,
                heading: pos.coords.heading, speed: pos.coords.speed,
                timestamp: new Date(pos.timestamp).toISOString(),
            };
            mmRenderGps();
            setStatus('Device location acquired (browser GPS).', 'success');
        }, (err) => {
            const reasons = { 1: 'permission denied', 2: 'position unavailable', 3: 'timeout' };
            setStatus('Location unavailable: ' + (reasons[err.code] || err.message), 'error');
        }, { enableHighAccuracy: true, timeout: 8000, maximumAge: 0 });
    };

    window.mmLocateMe = window.mmUseMyLocation;

    function mmRenderGps() {
        const gps = mmLastGps;
        if (!gps) return;
        mmInitMap();
        if (!mmMap) return;
        const marker = L.circleMarker([gps.latitude, gps.longitude], {
            radius: 7, color: '#3b82f6', fillColor: '#3b82f6', fillOpacity: 0.9,
        }).bindPopup('My device location (browser GPS)');
        const circle = L.circle([gps.latitude, gps.longitude], {
            radius: gps.accuracy || 0, color: '#3b82f6', weight: 1, fillColor: '#3b82f6', fillOpacity: 0.08,
        });
        mmLayerGroup.addLayer(marker);
        mmLayerGroup.addLayer(circle);
        mmMap.setView([gps.latitude, gps.longitude], 14);
        setText('mmKpiLocation', 'Device GPS');
        setText('mmKpiAccuracy', gps.accuracy ? `\u00b1${Math.round(gps.accuracy)} m` : 'Unavailable');
        const geo = $('mmGeoInfo');
        if (geo) {
            geo.insertAdjacentHTML('beforeend', `<div style="margin-top:8px;border-top:1px solid var(--border);padding-top:6px;">
                <div><strong>Device GPS:</strong> ${gps.latitude.toFixed(6)}, ${gps.longitude.toFixed(6)}</div>
                <div><strong>Accuracy:</strong> ${gps.accuracy ? Math.round(gps.accuracy) + ' m' : 'Unavailable'}</div>
                ${gps.altitude !== null ? `<div><strong>Altitude:</strong> ${gps.altitude} m</div>` : ''}
                ${gps.heading !== null ? `<div><strong>Heading:</strong> ${gps.heading}°</div>` : ''}
                ${gps.speed !== null ? `<div><strong>Speed:</strong> ${gps.speed} m/s</div>` : ''}
                <div><strong>Timestamp:</strong> ${safe(gps.timestamp)}</div></div>`);
        }
    }

    window.mmCenterMap = function () {
        if (!mmMap) return;
        if (mmLastGps) mmMap.setView([mmLastGps.latitude, mmLastGps.longitude], mmMap.getZoom());
        else if (mmLayerGroup && mmLayerGroup.getLayers().length) {
            const bounds = L.featureGroup(mmLayerGroup.getLayers()).getBounds();
            if (bounds.isValid()) mmMap.fitBounds(bounds, { padding: [20, 20] });
        }
    };

    window.mmMapZoom = function (delta) { if (mmMap) mmMap.setZoom(mmMap.getZoom() + delta); };

    window.mmToggleFullscreen = function () {
        const el = $('mmMap');
        if (!el || !mmMap) return;
        mmFullscreen = !mmFullscreen;
        el.classList.toggle('mi-map-fullscreen', mmFullscreen);
        setTimeout(() => mmMap.invalidateSize(), 150);
    };

    window.mmCopyCoordinates = async function () {
        if (!mmLastGps) { setStatus('No device coordinates yet.', 'error'); return; }
        const text = `${mmLastGps.latitude}, ${mmLastGps.longitude}`;
        try { await navigator.clipboard.writeText(text); setStatus('Coordinates copied.', 'success'); }
        catch (e) { setStatus('Clipboard unavailable: ' + text, 'info'); }
    };

    window.mmClearLocation = function () {
        mmLastGps = null;
        if (mmLayerGroup) mmLayerGroup.clearLayers();
        setText('mmKpiLocation', '\u2014');
        setText('mmKpiAccuracy', '\u2014');
        const geo = $('mmGeoInfo');
        if (geo) geo.textContent = 'Location cleared.';
        setStatus('Location cleared from the map.', 'info');
    };

    // ---- results / exports ------------------------------------------------------
    window.mmClearResults = function () {
        mmRequestSeq += 1;  // invalidates in-flight responses
        mmLastMetadata = null;
        mmLastRecord = null;
        mmEditingContactId = null;
        mmClearLocation();
        ['mmKpiStatus', 'mmKpiCountry', 'mmKpiType', 'mmKpiCarrier', 'mmKpiRegion', 'mmKpiTimezone',
         'mmKpiRecord', 'mmKpiSource', 'mmKpiLocation', 'mmKpiAccuracy', 'mmKpiConsent', 'mmKpiUpdated']
            .forEach((id) => setText(id, '\u2014'));
        if ($('mmSummary')) $('mmSummary').textContent = 'No number analyzed yet.';
        if ($('mmProfile')) $('mmProfile').textContent = 'No authorized record loaded.';
        if ($('mmQuality')) $('mmQuality').textContent = 'No data yet.';
        if ($('mmGeoInfo')) $('mmGeoInfo').textContent = 'No geographic data yet.';
        const edit = $('mmEditBtn'); if (edit) edit.disabled = true;
        const remove = $('mmRemoveBtn'); if (remove) remove.disabled = true;
        setStatus('Results cleared.', 'info');
    };

    window.mmRefresh = function () { if (mmLastMetadata) mmAnalyze(); else setStatus('Nothing to refresh yet.', 'info'); };

    window.mmCopySummary = async function () {
        if (!mmLastMetadata) { setStatus('Analyze a number first.', 'error'); return; }
        const m = mmLastMetadata;
        const text = [
            `Mobile number: ${m.e164_masked}`, `Country: ${m.country_name} (+${m.country_code})`,
            `Type: ${m.number_type}`, `Original carrier: ${m.original_carrier}`,
            `Region: ${m.numbering_plan_region || 'Unavailable'}`, `Time zone: ${(m.timezones || []).join(', ') || 'Unavailable'}`,
            'Note: numbering-plan information only; not a current device location.',
        ].join('\n');
        try { await navigator.clipboard.writeText(text); setStatus('Summary copied.', 'success'); }
        catch (e) { setStatus('Clipboard unavailable.', 'error'); }
    };

    window.mmGenerateReport = function (fmt) { mmExport(fmt || 'json'); };

    window.mmExport = async function (fmt) {
        const number = currentNumber();
        if (!number) { setStatus('Enter the number to include in the report.', 'error'); return; }
        setStatus(`Generating ${fmt.toUpperCase()} report...`, 'info');
        try {
            const response = await apiFetch('/api/map/mobile/report', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ number, region: currentRegion(), fmt,
                    include_authorized_record: !!mmLastRecord }),
            });
            if (!response.ok) throw new Error('HTTP ' + response.status);
            const blob = await response.blob();
            const link = document.createElement('a');
            link.href = URL.createObjectURL(blob);
            link.download = `snmk_mobile_report.${fmt}`;
            document.body.appendChild(link);
            link.click();
            link.remove();
            URL.revokeObjectURL(link.href);
            setStatus(`${fmt.toUpperCase()} report downloaded (redacted).`, 'success');
        } catch (err) {
            setStatus('Report failed: ' + err.message, 'error');
        }
    };

    // ---- authorized record ---------------------------------------------------------
    window.mmAuthorizedRecord = async function () {
        const number = currentNumber();
        if (!number) { setStatus('Enter a number first.', 'error'); return; }
        try {
            const data = await api('/api/map/mobile/authorized-record', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ number, region: currentRegion() }),
            });
            mmLastRecord = data.found ? data.record : null;
            setText('mmKpiRecord', data.found ? 'Authorized record' : 'No record');
            setText('mmKpiConsent', data.found ? (data.consent || 'granted') : (data.consent || 'not applicable'));
            const profile = $('mmProfile');
            if (profile) {
                profile.innerHTML = data.found
                    ? Object.entries(data.record).filter(([k, v]) => v !== null && v !== '' && k !== 'id').map(([k, v]) =>
                        `<div style="display:flex;gap:10px;padding:3px 0;border-bottom:1px solid var(--border);">
                            <span class="mi-muted" style="min-width:150px;">${safe(k.replace(/_/g, ' '))}</span>
                            <span>${safe(Array.isArray(v) ? v.join(', ') : v)}</span></div>`).join('')
                        + (data.reveal_requires_admin ? '<div class="mi-muted" style="margin-top:6px;">Sensitive fields are masked; revealing them requires the admin role.</div>' : '')
                    : `<div class="mi-muted">${safe(data.message || 'No authorized record.')}</div>`;
            }
            const edit = $('mmEditBtn'); if (edit) edit.disabled = !data.found;
            const remove = $('mmRemoveBtn'); if (remove) remove.disabled = !data.found;
            setStatus(data.found ? 'Authorized record loaded (masked).'
                : 'No authorized record is available for this request.', data.found ? 'success' : 'info');
        } catch (err) {
            setStatus('Record lookup failed: ' + err.message, 'error');
        }
    };

    // ---- directory -------------------------------------------------------------------
    window.mmLoadContacts = async function () {
        const body = $('mmContactsBody');
        try {
            const data = await api('/api/map/contacts');
            if (!body) return;
            body.innerHTML = (data.contacts || []).map((c) => `<tr>
                <td><code>${safe(c.id)}</code></td>
                <td>${safe(c.primary_phone_masked)}</td>
                <td>${safe(c.organization || '\u2014')}</td>
                <td>${safe(c.consent_status || '\u2014')}</td>
                <td class="mi-muted">${safe((c.updated_at || '').replace('T', ' ').slice(0, 19))}</td>
                <td><button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="mmEditContact('${safe(c.id)}')">Edit</button>
                    <button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="mmDeleteContact('${safe(c.id)}')">Remove</button></td>
            </tr>`).join('') || '<tr><td colspan="6" class="mi-muted">No authorized records. The directory may be disabled.</td></tr>';
        } catch (err) {
            if (body) body.innerHTML = `<tr><td colspan="6" class="mi-muted">Directory unavailable: ${safe(err.message)}</td></tr>`;
        }
    };

    window.mmCreateContact = async function () {
        const number = currentNumber();
        if (!number) { setStatus('Enter the mobile number for this record first.', 'error'); return; }
        const payload = {
            number, region: currentRegion(),
            full_name: (($('mmContactName') || {}).value || '').trim() || null,
            email: (($('mmContactEmail') || {}).value || '').trim() || null,
            organization: (($('mmContactOrg') || {}).value || '').trim() || null,
            consent_status: 'GRANTED',
            consent_expiry: (($('mmContactExpiry') || {}).value || '') ? $('mmContactExpiry').value + 'T23:59:59+00:00' : null,
        };
        try {
            if (mmEditingContactId) {
                const updates = { full_name: payload.full_name, email: payload.email,
                    organization: payload.organization, consent_status: 'GRANTED',
                    consent_expiry: payload.consent_expiry };
                await api('/api/map/contacts/' + encodeURIComponent(mmEditingContactId), {
                    method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(updates),
                });
                setStatus('Authorized record updated.', 'success');
            } else {
                await api('/api/map/contacts', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
                });
                setStatus('Authorized record saved.', 'success');
            }
            mmEditingContactId = null;
            mmLoadContacts();
        } catch (err) {
            setStatus('Save failed: ' + err.message, 'error');
        }
    };

    window.mmSaveRecord = window.mmCreateContact;

    window.mmEditRecord = function () {
        if (!mmLastRecord) { setStatus('Load an authorized record first.', 'error'); return; }
        mmEditContact(mmLastRecord.id);
    };

    window.mmEditContact = function (contactId) {
        mmEditingContactId = contactId;
        const name = $('mmContactName');
        if (name) name.focus();
        setStatus('Editing record ' + contactId + ': fill the fields and press Save Authorized Record.', 'info');
    };

    window.mmDeleteContact = async function (contactId) {
        if (!window.confirm('Remove authorized record ' + contactId + '? It is soft-deleted and can be audited.')) return;
        try {
            await api('/api/map/contacts/' + encodeURIComponent(contactId), { method: 'DELETE' });
            setStatus('Record removed.', 'success');
            mmLoadContacts();
        } catch (err) {
            setStatus('Remove failed: ' + err.message, 'error');
        }
    };

    window.mmRemoveSavedRecord = function () {
        if (mmLastRecord) mmDeleteContact(mmLastRecord.id);
        else setStatus('No saved record selected.', 'error');
    };

    // ---- consent sharing -----------------------------------------------------------------
    window.mmManageConsent = function () {
        const card = $('mmConsentCard');
        if (card) card.scrollIntoView({ behavior: 'smooth', block: 'start' });
    };

    window.mmShareLocation = function () {
        if (!navigator.geolocation) { setConsentStatus('Geolocation is not supported.', 'error'); return; }
        const duration = Number((($('mmShareDuration') || {}).value) || 0);
        const precision = ($('mmPrecision') || {}).value || 'exact';
        setConsentStatus('Requesting browser location permission...', 'info');
        navigator.geolocation.getCurrentPosition(async (pos) => {
            let lat = pos.coords.latitude, lon = pos.coords.longitude, accuracy = pos.coords.accuracy;
            if (precision === 'city') { lat = Math.round(lat * 100) / 100; lon = Math.round(lon * 100) / 100; accuracy = Math.max(accuracy || 0, 5000); }
            try {
                const data = await api('/api/map/location/share', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ latitude: lat, longitude: lon, accuracy, duration_seconds: duration }),
                });
                mmSessionId = data.session_id;
                mmConsentId = data.consent_id;
                setConsentStatus(`Shared once. Session expires at ${data.expires_at}. You can stop sharing at any time.`, 'success');
                setText('mmKpiLocation', 'Consented share');
                setText('mmKpiAccuracy', accuracy ? `\u00b1${Math.round(accuracy)} m` : 'Unavailable');
                setText('mmKpiConsent', 'Granted (temporary)');
                mmShowSharedSession();
            } catch (err) {
                setConsentStatus('Sharing failed: ' + err.message, 'error');
            }
        }, (err) => setConsentStatus('Location permission declined or unavailable: ' + err.message, 'error'),
            { enableHighAccuracy: false, timeout: 8000 });
    };

    async function mmShowSharedSession() {
        if (!mmSessionId) return;
        try {
            const session = await api('/api/map/location/sessions/' + encodeURIComponent(mmSessionId));
            mmRevealMapCard();
            if (!mmMap) return;
            const marker = L.circleMarker([session.latitude, session.longitude], {
                radius: 7, color: '#22c55e', fillColor: '#22c55e', fillOpacity: 0.9,
            }).bindPopup('Consented shared location (expires ' + safe(session.expires_at) + ')');
            mmLayerGroup.addLayer(marker);
            mmMap.setView([session.latitude, session.longitude], 14);
        } catch (err) {
            setConsentStatus('Session unavailable: ' + err.message, 'error');
        }
    }

    window.mmStopSharing = async function () {
        if (!mmSessionId) { setConsentStatus('No active sharing session.', 'info'); return; }
        try {
            await api('/api/map/location/sessions/' + encodeURIComponent(mmSessionId), { method: 'DELETE' });
            mmSessionId = null;
            setConsentStatus('Sharing stopped and session revoked.', 'success');
            setText('mmKpiConsent', 'Revoked');
        } catch (err) {
            setConsentStatus('Stop failed: ' + err.message, 'error');
        }
    };

    window.mmRevokeAccess = async function () {
        await mmStopSharing();
        mmConsentId = null;
        setConsentStatus('Access revoked. No further location updates will be accepted.', 'success');
    };

    // ---- saved locations ----------------------------------------------------------------
    window.mmLoadSavedLocations = async function () {
        try {
            const data = await api('/api/map/locations');
            const container = $('mmSavedLocations');
            if (!container) return;
            container.innerHTML = (data.locations || []).map((l) => `<div style="display:flex;gap:8px;align-items:center;padding:2px 0;">
                <span class="mi-pill" style="border:1px solid #8b5cf6;color:#8b5cf6;">Saved</span>
                <span>${safe(l.label)}</span>
                <span class="mi-muted">${safe(l.latitude)}, ${safe(l.longitude)}</span>
                <button class="btn btn-secondary" style="font-size:10px;padding:1px 6px;" onclick="mmShowSavedLocation(${safe(l.latitude)}, ${safe(l.longitude)}, '${safe(l.label)}')">Show</button>
            </div>`).join('') || '<span class="mi-muted">No saved locations.</span>';
        } catch (err) { /* non-fatal */ }
    };

    window.mmShowSavedLocation = function (lat, lon, label) {
        mmRevealMapCard();
        if (!mmMap) return;
        const marker = L.circleMarker([lat, lon], { radius: 7, color: '#8b5cf6', fillColor: '#8b5cf6', fillOpacity: 0.9 })
            .bindPopup('Authorized saved location: ' + safe(label));
        mmLayerGroup.addLayer(marker);
        mmMap.setView([lat, lon], 13);
    };

    window.mmSaveCurrentLocation = async function () {
        const label = (($('mmSavedLabel') || {}).value || '').trim();
        if (!label) { setStatus('Enter a label for the saved location.', 'error'); return; }
        if (!mmLastGps) { setStatus('Use My Location first: only real device coordinates can be saved.', 'error'); return; }
        try {
            await api('/api/map/locations', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ label, latitude: mmLastGps.latitude, longitude: mmLastGps.longitude, accuracy: mmLastGps.accuracy }),
            });
            setStatus('Location saved for ' + label + '.', 'success');
            mmLoadSavedLocations();
        } catch (err) {
            setStatus('Save location failed: ' + err.message, 'error');
        }
    };

    // ---- Telegram linking --------------------------------------------------------------
    window.mmTelegramStatus = async function () {
        const line = $('mmTelegramStatus');
        const detail = $('mmTelegramDetail');
        try {
            const data = await api('/api/map/telegram/link/status');
            if (line) {
                line.textContent = `Status: enabled=${data.enabled}, linked=${data.linked}, mode=${data.mode}, `
                    + `bot token=${data.bot_token_configured ? 'configured' : 'missing'}`
                    + (data.linked ? `, chat ${data.chat_id_masked}` : '');
            }
            const confirmBtn = $('mmTelegramConfirmBtn');
            if (confirmBtn) confirmBtn.disabled = !data.pending_challenge;
        } catch (err) {
            if (detail) detail.textContent = 'Status failed: ' + err.message;
        }
    };

    window.mmTelegramTest = async function () {
        const detail = $('mmTelegramDetail');
        try {
            const data = await api('/api/map/telegram/test', { method: 'POST' });
            if (detail) detail.textContent = `Test: ${data.status}`
                + (data.detail ? ' - ' + data.detail : '')
                + (data.bot_username ? ` (@${data.bot_username})` : '');
        } catch (err) {
            if (detail) detail.textContent = 'Test failed: ' + err.message;
        }
    };

    window.mmTelegramConnect = async function () {
        const detail = $('mmTelegramDetail');
        try {
            const data = await api('/api/map/telegram/link/start', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ purpose: 'map_mobile_link' }),
            });
            mmTelegramChallenge = data.challenge_id;
            if (detail) {
                detail.innerHTML = `In a private chat with the SNMK bot send <code>/connect ${safe(data.start_parameter)}</code> `
                    + `(expires in ${safe(data.ttl_seconds)} s), then press Confirm Link.`;
            }
            const confirmBtn = $('mmTelegramConfirmBtn');
            if (confirmBtn) confirmBtn.disabled = false;
        } catch (err) {
            if (detail) detail.textContent = 'Connect failed: ' + err.message;
        }
    };

    window.mmTelegramConfirm = async function () {
        const detail = $('mmTelegramDetail');
        if (!mmTelegramChallenge) { if (detail) detail.textContent = 'Start a connection first.'; return; }
        try {
            await api('/api/map/telegram/link/confirm', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ challenge_id: mmTelegramChallenge }),
            });
            mmTelegramChallenge = null;
            if (detail) detail.textContent = 'Telegram chat linked.';
            mmTelegramStatus();
        } catch (err) {
            if (detail) detail.textContent = 'Confirm failed: ' + err.message;
        }
    };

    window.mmTelegramUnlink = async function () {
        const detail = $('mmTelegramDetail');
        try {
            const data = await api('/api/map/telegram/link', { method: 'DELETE' });
            if (detail) detail.textContent = data.unlinked ? 'Telegram unlinked.' : 'No active link.';
            mmTelegramStatus();
        } catch (err) {
            if (detail) detail.textContent = 'Disconnect failed: ' + err.message;
        }
    };

    window.mmLoadProviders = async function () {        try {
            const data = await api('/api/map/mobile/providers/status');
            const select = $('mmDataSource');
            if (select) {
                const external = (data.external || []).filter((p) => p.configured);
                select.innerHTML = '<option value="local">Local Number Metadata</option>'
                    + (data.directory && data.directory.enabled ? '<option value="directory">Authorized Directory</option>' : '')
                    + external.map((p) => `<option value="provider">${safe(p.name)}</option>`).join('')
                    + '<option value="shared">User-Shared GPS</option>';
            }
        } catch (err) { /* non-fatal */ }
    };
})();
