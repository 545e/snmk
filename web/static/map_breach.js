/*
 * SNMK MAP - Breach Exposure controller.
 *
 * Public incident notices are fetched only after an explicit refresh. Account
 * and domain checks are disabled unless the server reports a verified subject
 * and provider capability. No email, phone number, password, coordinate or
 * Telegram identity is ever accepted as a breach-check input here.
 */
(function () {
    'use strict';

    let incidents = [];
    let fetchedAt = null;
    let statusLoaded = false;
    let accountState = null;

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

    function setStatus(id, message, kind) {
        const el = $(id);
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
            const message = typeof detail === 'string'
                ? detail
                : (detail && (detail.message || detail.status)) || ('HTTP ' + response.status);
            const err = new Error(message);
            err.status = response.status;
            err.code = detail && detail.code;
            err.retryAfter = response.headers.get('retry-after');
            throw err;
        }
        return payload;
    }

    window.breachInit = function () {
        if (!statusLoaded) {
            statusLoaded = true;
            breachLoadStatus();
            breachLoadAccount();
        }
    };

    async function breachLoadStatus() {
        try {
            const data = await request('/api/map/breaches/status');
            const self = data.self_check || {};
            const domain = data.domain_summary || {};
            const catalogue = data.catalogue || {};

            const refresh = $('breachRefreshBtn');
            if (refresh) refresh.disabled = !catalogue.enabled;

            const selfState = $('breachSelfState');
            if (selfState) {
                selfState.textContent = self.enabled
                    ? 'A verified mailbox is required before this action can be enabled.'
                    : 'Unavailable: ' + (self.reason || 'not configured');
            }
            const selfBtn = $('breachSelfBtn');
            if (selfBtn) selfBtn.disabled = true;
            const selfConfirm = $('breachSelfConfirm');
            if (selfConfirm) selfConfirm.disabled = true;

            const domainState = $('breachDomainState');
            if (domainState) {
                domainState.textContent = domain.enabled
                    ? 'Only server-listed, locally authorized domains can be reviewed.'
                    : 'Unavailable: ' + (domain.reason || 'not configured');
            }
            const domainBtn = $('breachDomainBtn');
            if (domainBtn) domainBtn.disabled = true;

            const meta = $('breachMeta');
            if (meta && !fetchedAt) {
                meta.textContent = (data.attribution || '') + (data.cached_catalogue_fetched_at
                    ? ` Last public catalogue refresh: ${data.cached_catalogue_fetched_at}.` : ' Catalogue not loaded. Nothing was requested.');
            }
        } catch (err) {
            setStatus('breachStatus', 'Capabilities unavailable: ' + err.message, 'error');
        }
    }

    async function breachLoadAccount() {
        try {
            accountState = await request('/api/map/email/me');
            const verified = accountState.verification_status === 'verified' && accountState.registered_email_masked;
            if (verified) {
                const selfConfirm = $('breachSelfConfirm');
                if (selfConfirm) selfConfirm.disabled = false;
                const selfBtn = $('breachSelfBtn');
                if (selfBtn) selfBtn.disabled = true;  // enabled only after confirmation + provider capability
            }
        } catch (err) {
            accountState = null;
        }
    }

    window.breachRefreshCatalogue = async function () {
        const btn = $('breachRefreshBtn');
        if (btn) btn.disabled = true;
        setStatus('breachStatus', 'Requesting the public breach catalogue (no account data is sent)...', 'info');
        try {
            const data = await request('/api/map/breaches/catalogue/refresh', { method: 'POST' });
            incidents = Array.isArray(data.incidents) ? data.incidents : [];
            fetchedAt = data.fetched_at || null;
            const meta = $('breachMeta');
            if (meta) {
                meta.textContent = `${data.attribution || ''} Retrieved ${fetchedAt || 'unknown time'} UTC. ${data.incident_count || 0} public incidents; ${data.incidents_reporting_phone_numbers || 0} report phone numbers as a category. ${data.notice || ''}`;
            }
            breachRenderList();
            setStatus('breachStatus', 'Public catalogue refreshed. No account was checked.', 'success');
        } catch (err) {
            const suffix = err.retryAfter ? ` Retry after ${err.retryAfter}s.` : '';
            setStatus('breachStatus', `Catalogue unavailable (${err.code || err.status || 'error'}): ${err.message}.${suffix}`, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    function incidentCard(item) {
        const categories = (item.data_classes || []).map((c) => `<span class="mi-pill">${safe(c)}</span>`).join(' ');
        const verified = item.is_verified ? 'Provider-verified incident' : 'Not verified by provider';
        return `<div class="mi-card" style="margin-top:10px;">
            <div class="mi-card-title">${safe(item.title || item.name || 'Details unavailable')}</div>
            <div class="mi-muted">Service: ${safe(item.name || 'Details unavailable')} &middot; Domain: ${safe(item.domain || 'Details unavailable')}</div>
            <div class="mi-muted">Breach date: ${safe(item.breach_date || 'Details unavailable')} &middot; Added: ${safe(item.added_date || 'Details unavailable')} &middot; Modified: ${safe(item.modified_date || 'Details unavailable')}</div>
            <div class="mi-muted">${safe(verified)}${item.is_sensitive ? ' &middot; Marked sensitive by the provider' : ''}</div>
            <div style="margin-top:6px;">${categories || '<span class="mi-muted">Reported data categories: Details unavailable</span>'}</div>
            <div class="mi-muted" style="margin-top:8px;">${safe(item.description || 'Summary unavailable.')}</div>
            ${item.reports_phone_numbers ? '<div class="mi-notice mi-notice-small">This incident involved phone numbers as a reported category. The provider has not confirmed which fields applied to any particular account.</div>' : ''}
        </div>`;
    }

    window.breachRenderList = function () {
        const container = $('breachList');
        if (!container) return;
        if (!incidents.length) {
            container.innerHTML = '<div class="mi-muted" style="margin-top:10px;">No public catalogue is loaded. Nothing was requested automatically.</div>';
            return;
        }
        const query = (($('breachFilterInput') || {}).value || '').trim().toLowerCase();
        const category = (($('breachCategorySelect') || {}).value || '').trim();
        const filtered = incidents.filter((item) => {
            if (category === 'phone' && !item.reports_phone_numbers) return false;
            if (!query) return true;
            return [item.name, item.title, item.domain, item.breach_date, (item.data_classes || []).join(' ')]
                .join(' ').toLowerCase().includes(query);
        });
        const shown = filtered.slice(0, 200);
        container.innerHTML = `<div class="mi-muted" style="margin-top:8px;">Showing ${shown.length} of ${filtered.length} matching public incidents (${incidents.length} loaded).</div>`
            + shown.map(incidentCard).join('');
    };

    window.breachSelfCheck = async function () {
        const confirm = $('breachSelfConfirm');
        if (!confirm || !confirm.checked) {
            setStatus('breachSelfStatus', 'Confirm that the check is for your verified mailbox first.', 'error');
            return;
        }
        setStatus('breachSelfStatus', 'Submitting an explicit check for the account-resolved mailbox...', 'info');
        try {
            await request('/api/map/breaches/self/check', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ confirm: true }),
            });
            setStatus('breachSelfStatus', 'The provider returned a result. Review it in the response above.', 'success');
        } catch (err) {
            setStatus('breachSelfStatus', `Not checked (${err.code || err.status || 'error'}): ${err.message}`, 'error');
        }
    };

    window.breachDomainSummary = function () {
        // No eligible domain is offered by the server, so no arbitrary domain
        // value is ever sent.
        setStatus('breachDomainStatus', 'No locally authorized domain is available for this workspace. Nothing was sent.', 'info');
    };

    // The confirmation checkbox is only a local gate; the server re-checks the
    // verified subject, authorization and confirmation.
    document.addEventListener('change', (event) => {
        if (event.target && event.target.id === 'breachSelfConfirm') {
            const btn = $('breachSelfBtn');
            if (btn) btn.disabled = !(event.target.checked && accountState
                && accountState.verification_status === 'verified');
        }
    });
})();
