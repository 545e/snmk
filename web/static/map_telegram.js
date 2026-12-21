/*
 * SNMK MAP - Telegram bot linking controller.
 *
 * A link proves control of a private chat for this interaction. It is never
 * treated as identity, number ownership, presence or location consent. The
 * one-time start parameter is kept in memory only and is never logged.
 */
(function () {
    'use strict';

    let pendingChallenge = null;
    let initialized = false;

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

    function setStatus(message, kind) {
        const el = $('tgStatus');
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

    window.tgInit = function () {
        if (initialized) return;
        initialized = true;
        tgLoadStatus();
    };

    window.tgLoadStatus = async function () {
        try {
            const data = await request('/api/map/telegram/link/status');
            const state = $('tgState');
            if (state) {
                state.innerHTML = [
                    ['Configured', data.enabled ? 'Yes' : 'No (TELEGRAM_ENABLED=false)'],
                    ['Bot token', data.bot_token_configured ? 'Configured' : 'Not configured'],
                    ['Delivery mode', data.mode || 'Unavailable'],
                    ['Webhook', data.webhook_configured ? 'Configured' : 'Not configured'],
                    ['Linked chat', data.linked ? (data.chat_id_masked || 'Linked') : 'Not linked'],
                    ['Linked at', data.linked_at || 'Unavailable'],
                    ['Pending challenge', data.pending_challenge ? data.pending_challenge.id : 'None'],
                ].map(([k, v]) => `<div style="display:flex;gap:10px;padding:3px 0;border-bottom:1px solid var(--border);">
                    <span class="mi-muted" style="min-width:150px;">${safe(k)}</span><span>${safe(v)}</span></div>`).join('')
                    + `<div class="mi-muted" style="margin-top:8px;">${safe(data.note || '')}</div>`;
            }
            const confirm = $('tgConfirmBtn');
            if (confirm) confirm.disabled = !(pendingChallenge && data.pending_challenge);
            if (!data.pending_challenge) pendingChallenge = null;
        } catch (err) {
            setStatus('Status unavailable: ' + err.message, 'error');
        }
    };

    window.tgTest = async function () {
        setStatus('Testing the configured bot with getMe...', 'info');
        try {
            const data = await request('/api/map/telegram/test', { method: 'POST' });
            const detail = data.status === 'Connected'
                ? `Connected as @${data.bot_username || 'unknown'} (bot id ${data.bot_id || 'unknown'}).`
                : `${data.status}: ${data.detail || ''}`;
            setStatus(detail, data.status === 'Connected' ? 'success' : 'error');
        } catch (err) {
            setStatus('Test failed: ' + err.message, 'error');
        }
    };

    window.tgStartLink = async function () {
        setStatus('Creating a one-time link challenge...', 'info');
        try {
            const data = await request('/api/map/telegram/link/start', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ purpose: 'map_mobile_link' }),
            });
            pendingChallenge = data.challenge_id;
            const instructions = $('tgInstructions');
            if (instructions) {
                instructions.innerHTML = `<div>Challenge expires at ${safe(data.expires_at)} (${safe(data.ttl_seconds)} seconds).</div>
                    <div class="mi-muted" style="margin-top:6px;">In a private chat with the SNMK bot, send:</div>
                    <code style="display:block;margin-top:4px;overflow-wrap:anywhere;">/connect ${safe(data.start_parameter)}</code>
                    <div class="mi-muted" style="margin-top:6px;">Then press Confirm Pending Link in this signed-in account.</div>`;
            }
            const deepLink = $('tgDeepLink');
            if (deepLink) {
                deepLink.innerHTML = data.deep_link
                    ? `<a class="btn btn-secondary" href="${safe(data.deep_link)}" target="_blank" rel="noopener noreferrer">Open SNMK bot in Telegram</a>`
                    : '<span class="mi-muted">Bot username is not configured; send the command manually in your private chat.</span>';
            }
            const confirm = $('tgConfirmBtn');
            if (confirm) confirm.disabled = false;
            setStatus('Challenge created. The full start parameter is shown once in this panel.', 'success');
        } catch (err) {
            setStatus('Link could not start: ' + err.message, 'error');
        }
    };

    window.tgConfirm = async function () {
        if (!pendingChallenge) { setStatus('No pending challenge in this page.', 'error'); return; }
        try {
            await request('/api/map/telegram/link/confirm', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ challenge_id: pendingChallenge }),
            });
            pendingChallenge = null;
            setStatus('Link confirmed. The chat is now linked to this account.', 'success');
            tgLoadStatus();
        } catch (err) {
            setStatus('Confirmation refused: ' + err.message, 'error');
        }
    };

    window.tgDisconnect = async function () {
        try {
            const data = await request('/api/map/telegram/link', { method: 'DELETE' });
            pendingChallenge = null;
            setStatus(data.unlinked ? 'Telegram chat unlinked and pending challenges cleared.' : 'No active link was present.', 'success');
            tgLoadStatus();
        } catch (err) {
            setStatus('Disconnect failed: ' + err.message, 'error');
        }
    };
})();
