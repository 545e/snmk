/*
 * SNMK MAP - Public OSINT controller (organizations and geographic places).
 *
 * The query is independent from every other MAP workflow. It is never
 * prefilled, never stored in the URL and never combined with a phone number,
 * email, Telegram identity or coordinates.
 */
(function () {
    'use strict';

    let osintSeq = 0;
    let osintAbort = null;
    let statusLoaded = false;

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

    function setStatus(message, kind) {
        const el = $('osintStatus');
        if (!el) return;
        el.textContent = message || '';
        el.className = 'mi-status' + (kind ? ' mi-status-' + kind : '');
    }

    async function request(path, options) {
        const response = await apiFetch(path, options);
        const text = await response.text();
        let payload = null;
        try { payload = text ? JSON.parse(text) : null; } catch (e) { payload = { detail: text }; }
        if (!response.ok) {
            const detail = payload && payload.detail;
            throw new Error(typeof detail === 'string' ? detail : (detail && detail.message) || ('HTTP ' + response.status));
        }
        return payload;
    }

    window.osintInit = function () {
        const input = $('osintQueryInput');
        if (input && !input.dataset.osintBound) {
            input.dataset.osintBound = '1';
            input.addEventListener('input', osintInvalidate);
        }
        if (!statusLoaded) {
            statusLoaded = true;
            osintLoadStatus();
        }
    };

    function osintInvalidate() {
        osintSeq += 1;
        if (osintAbort) { osintAbort.abort(); osintAbort = null; }
        const results = $('osintResults');
        if (results) results.textContent = 'No public query run yet.';
        const org = $('osintOrgBtn');
        const geo = $('osintGeoBtn');
        if (org) org.disabled = false;
        if (geo) geo.disabled = false;
    }

    async function osintLoadStatus() {
        try {
            const data = await request('/api/map/osint/status');
            const el = $('osintProviders');
            if (!el) return;
            const w = data.wikidata || {};
            const g = data.geonames || {};
            el.innerHTML = `<div><strong>Providers before submission:</strong> Wikidata (${w.enabled ? 'enabled' : 'disabled'}), GeoNames (${g.enabled ? 'enabled' : 'disabled'})</div>
                <div><strong>Outgoing fields:</strong> your query text only. No phone number, email, contact, coordinate or Telegram identity.</div>
                <div class="mi-muted" style="margin-top:4px;">${safe(data.note || '')}</div>`;
        } catch (err) {
            const el = $('osintProviders');
            if (el) el.textContent = 'Provider status unavailable: ' + err.message;
        }
    }

    window.osintSearch = async function (kind) {
        const input = $('osintQueryInput');
        const query = (input ? input.value : '').trim();
        if (!query) { setStatus('Enter a public organization, official reference or place.', 'error'); return; }
        const seq = ++osintSeq;
        if (osintAbort) osintAbort.abort();
        osintAbort = new AbortController();
        const org = $('osintOrgBtn');
        const geo = $('osintGeoBtn');
        if (org) org.disabled = true;
        if (geo) geo.disabled = true;
        setStatus('Searching allowlisted public sources...', 'info');
        try {
            const data = await request(`/api/map/osint/${kind === 'geography' ? 'geography' : 'organization'}`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ query, providers: [] }),
                signal: osintAbort.signal,
            });
            if (seq !== osintSeq) return;
            osintRender(data);
            const count = (data.results || []).length;
            setStatus(count ? `${count} public record(s) returned. Review each source.` : 'No public records matched in the enabled sources.', count ? 'success' : 'info');
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (seq === osintSeq) setStatus('Search failed: ' + err.message, 'error');
        } finally {
            if (seq === osintSeq) {
                osintAbort = null;
                if (org) org.disabled = false;
                if (geo) geo.disabled = false;
            }
        }
    };

    function factCard(fact) {
        return `<div class="mi-card" style="margin-top:8px;">
            <div class="mi-card-title">${safe(fact.subject || 'Unavailable')}</div>
            <div>${safe(fact.value || 'Unavailable')}</div>
            <div class="mi-muted" style="margin-top:4px;">Provider: ${safe(fact.provider)} &middot; Query type: ${safe(fact.query_type)} &middot; Retrieved: ${safe(fact.retrieved_at)}</div>
            <div class="mi-muted">Verification basis: ${safe(fact.verification_basis)} &middot; Retention: ${safe(fact.retention)}</div>
            <div style="margin-top:4px;"><a href="${safe(fact.source_url)}" target="_blank" rel="noopener noreferrer">Open the provider record</a></div>
        </div>`;
    }

    function osintRender(data) {
        const el = $('osintResults');
        if (!el) return;
        const results = data.results || [];
        if (!results.length) {
            el.innerHTML = `<div>No public records matched. This is limited to the enabled providers and their coverage.</div>
                <div class="mi-muted" style="margin-top:6px;">${safe(data.attribution || '')}</div>`;
            return;
        }
        // Providers are listed side by side so conflicting facts stay visible.
        const grouped = {};
        results.forEach((fact) => { (grouped[fact.provider] = grouped[fact.provider] || []).push(fact); });
        el.innerHTML = Object.keys(grouped).map((provider) =>
            `<div style="margin-top:10px;"><strong>${safe(provider)}</strong>${grouped[provider].map(factCard).join('')}</div>`
        ).join('') + `<div class="mi-muted" style="margin-top:10px;">${safe(data.attribution || '')}</div>
            <ul class="mi-list">${(data.limitations || []).map((l) => `<li>${safe(l)}</li>`).join('')}</ul>`;
    }

    window.osintClear = function () {
        osintInvalidate();
        const input = $('osintQueryInput');
        if (input) input.value = '';
        setStatus('Cleared.', 'info');
    };
})();
