/*
 * SNMK MAP - Email workflow controller.
 *
 * Only local syntax checking is performed. The typed address is transient: it
 * is never written to the URL, browser storage, logs, reports or any provider.
 * The account panel shows the signed-in account's server-resolved mailbox state
 * and never accepts a typed address as proof of ownership.
 */
(function () {
    'use strict';

    let emailRequestSeq = 0;
    let emailAbort = null;
    let emailAccountLoaded = false;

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

    async function api(path, options) {
        const response = await apiFetch(path, options);
        const text = await response.text();
        let payload = null;
        try { payload = text ? JSON.parse(text) : null; } catch (e) { payload = { detail: text }; }
        if (!response.ok) {
            const detail = (payload && (payload.detail || payload.error)) || ('HTTP ' + response.status);
            throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
        }
        return payload;
    }

    window.emailInit = function () {
        const input = $('emailInput');
        if (input && !input.dataset.emailBound) {
            input.dataset.emailBound = '1';
            input.addEventListener('input', emailInvalidate);
        }
        if (!emailAccountLoaded) emailLoadAccount();
    };

    function emailInvalidate() {
        emailRequestSeq += 1;
        if (emailAbort) { emailAbort.abort(); emailAbort = null; }
        const result = $('emailResult');
        if (result) result.textContent = 'No address analyzed yet.';
        const btn = $('emailAnalyzeBtn');
        if (btn) btn.disabled = false;
    }

    window.emailAnalyze = async function () {
        const input = $('emailInput');
        const address = (input ? input.value : '').trim();
        if (!address) { setStatus('emailStatus', 'Enter an email address first.', 'error'); return; }
        const seq = ++emailRequestSeq;
        if (emailAbort) emailAbort.abort();
        emailAbort = new AbortController();
        const btn = $('emailAnalyzeBtn');
        if (btn) btn.disabled = true;
        setStatus('emailStatus', 'Checking syntax locally...', 'info');
        try {
            const data = await api('/api/map/email/validate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: address }),
                signal: emailAbort.signal,
            });
            if (seq !== emailRequestSeq) return;
            emailRenderResult(data);
            setStatus('emailStatus', data.syntax_valid
                ? 'Syntax is valid. No email was sent and no domain was contacted.'
                : 'Address is not valid: ' + (data.error || 'unknown reason'),
                data.syntax_valid ? 'success' : 'error');
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (seq === emailRequestSeq) setStatus('emailStatus', 'Check failed: ' + err.message, 'error');
        } finally {
            if (seq === emailRequestSeq) {
                emailAbort = null;
                if (btn) btn.disabled = false;
            }
        }
    };

    function row(label, value) {
        return `<div style="display:flex;gap:10px;padding:3px 0;border-bottom:1px solid var(--border);">
            <span class="mi-muted" style="min-width:170px;">${safe(label)}</span><span>${safe(value ?? 'Unavailable')}</span></div>`;
    }

    function emailRenderResult(data) {
        const el = $('emailResult');
        if (!el) return;
        el.innerHTML = [
            row('Masked address', data.masked_email || 'Unavailable'),
            row('Syntax status', data.syntax_valid ? 'Valid mailbox syntax' : 'Invalid'),
            row('Normalized domain', data.normalized_domain || 'Unavailable'),
            row('ASCII domain', data.ascii_domain || 'Unavailable'),
            row('Internationalized mailbox', data.internationalized_mailbox_required ? 'Required' : 'Not required'),
            row('Plus tag', data.plus_tag_present ? 'Present (preserved)' : 'Not present'),
            row('Local-part case', data.local_part_case_preserved ? 'Uppercase letters preserved' : 'No uppercase letters'),
            row('Source', data.source),
            row('Checked at', data.checked_at),
            row('Not checked', (data.not_checked || []).join(', ') || 'Unavailable'),
        ].join('') + `<div class="mi-muted" style="margin-top:8px;">A syntax result says nothing about whether the mailbox exists, who owns it or where they are.</div>`;
    }

    window.emailClear = function () {
        emailInvalidate();
        const input = $('emailInput');
        if (input) input.value = '';
        setStatus('emailStatus', 'Cleared.', 'info');
    };

    // ---- My account email ------------------------------------------------------
    async function emailLoadAccount() {
        try {
            const data = await api('/api/map/email/me');
            emailAccountLoaded = true;
            emailRenderAccount(data);
        } catch (err) {
            const state = $('emailAccountState');
            if (state) state.textContent = 'Account email state unavailable: ' + err.message;
        }
    }

    function emailRenderAccount(data) {
        const state = $('emailAccountState');
        const labels = {
            verified: 'Verified',
            verification_required: 'Verification required',
            no_registered_email: 'No registered email',
        };
        if (state) {
            state.innerHTML = [
                row('Registered mailbox', data.registered_email_masked || 'None'),
                row('Verification', labels[data.verification_status] || data.verification_status || 'Unavailable'),
                row('Verified on', data.verified_at || 'Not verified'),
                row('Breach check', data.breach_check_available ? 'Available after confirmation' : 'Unavailable'),
            ].join('') + (data.reason ? `<div class="mi-muted" style="margin-top:8px;">${safe(data.reason)}</div>` : '');
        }
        const verify = $('emailVerifyBtn');
        if (verify) verify.disabled = !data.verification_available;
        const resend = $('emailResendBtn');
        if (resend) resend.disabled = !data.resend_available;
    }

    window.emailVerifyMine = function () {
        setStatus('emailAccountStatus', 'Email verification is unavailable: this account has no registered mailbox and no authenticated mail transport is configured.', 'info');
    };

    window.emailResendMine = function () {
        setStatus('emailAccountStatus', 'Nothing to resend: no verification challenge exists for this account.', 'info');
    };

    window.emailOpenBreach = function () {
        if ($('tabBtn_breach')) {
            switchMapTab('breach');
        } else {
            setStatus('emailAccountStatus', 'Breach Exposure is not enabled in this workspace. No lookup was performed.', 'info');
        }
    };
})();
