/*
 * SNMK - VAPT Projects (frontend controller)
 *
 * Every value is rendered from the backend. Fields the current data model
 * does not link (project-scoped assets/findings) are stated as such instead
 * of being faked.
 */
(function () {
    'use strict';

    let pjProjects = [];
    let pjFiltered = [];
    let pjDetailProject = null;
    let pjCurrentTab = 'overview';

    const $ = (id) => document.getElementById(id);
    const safe = (value) => (typeof escapeHtml === 'function'
        ? escapeHtml(String(value ?? ''))
        : String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

    const STATUSES = ['DRAFT', 'PLANNING', 'IN_PROGRESS', 'UNDER_REVIEW', 'COMPLETED', 'ARCHIVED'];

    function normalizeStatus(value) {
        const upper = String(value || 'IN_PROGRESS').toUpperCase().replace(/\s+/g, '_');
        return STATUSES.includes(upper) ? upper : upper;
    }

    function statusLabel(value) {
        return normalizeStatus(value).toLowerCase().replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
    }

    function normalizeProject(p) {
        const out = { ...p };
        for (const key of ['authorized_domains', 'team']) {
            if (typeof out[key] === 'string') {
                try { out[key] = JSON.parse(out[key]); } catch (e) { out[key] = []; }
            }
            if (!Array.isArray(out[key])) out[key] = [];
        }
        if (typeof out.risk_summary === 'string') {
            try { out.risk_summary = JSON.parse(out.risk_summary); } catch (e) { out.risk_summary = {}; }
        }
        out.status = normalizeStatus(out.status);
        out.progress = Number(out.progress) || 0;
        return out;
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

    function setFormStatus(text, kind) {
        const el = $('pjFormStatus');
        if (!el) return;
        el.textContent = text || '';
        el.className = 'mi-status' + (kind ? ' mi-status-' + kind : '');
    }

    window.pjInit = function () {
        pjLoadProjects();
    };

    window.pjLoadProjects = async function () {
        const body = $('pjTableBody');
        try {
            const payload = await api('/api/v1/projects');
            pjProjects = (payload.data || []).map(normalizeProject);
            pjRenderKpis();
            pjApplyFilters();
        } catch (err) {
            if (body) body.innerHTML = `<tr><td colspan="9" class="mi-muted">Projects unavailable: ${safe(err.message)}</td></tr>`;
        }
    };

    function pjRenderKpis() {
        const set = (id, v) => { const el = $(id); if (el) el.textContent = v; };
        set('pjTotal', pjProjects.length);
        set('pjActive', pjProjects.filter((p) => ['PLANNING', 'IN_PROGRESS', 'UNDER_REVIEW'].includes(p.status)).length);
        set('pjCritical', pjProjects.filter((p) => String(p.business_criticality || '').toUpperCase() === 'CRITICAL').length);
        const avg = pjProjects.length
            ? Math.round(pjProjects.reduce((sum, p) => sum + (p.progress || 0), 0) / pjProjects.length)
            : 0;
        set('pjAvgProgress', avg + '%');
    }

    window.pjApplyFilters = function () {
        const search = (($('pjSearch') || {}).value || '').trim().toLowerCase();
        const status = ($('pjStatusFilter') || {}).value || '';
        const criticality = ($('pjCriticalityFilter') || {}).value || '';
        pjFiltered = pjProjects.filter((p) => {
            if (status && p.status !== status) return false;
            if (criticality && String(p.business_criticality || '').toUpperCase() !== criticality) return false;
            if (!search) return true;
            const haystack = [
                p.name, p.client_name, p.owner, p.assessment_type, p.id,
                (p.authorized_domains || []).join(' '),
            ].join(' ').toLowerCase();
            return haystack.includes(search);
        });
        pjRenderTable();
    };

    window.pjResetFilters = function () {
        ['pjSearch', 'pjStatusFilter', 'pjCriticalityFilter'].forEach((id) => { const el = $(id); if (el) el.value = ''; });
        pjApplyFilters();
    };

    function pjRenderTable() {
        const body = $('pjTableBody');
        if (!body) return;
        body.innerHTML = pjFiltered.map((p) => {
            const dates = [p.start_date, p.end_date].filter(Boolean).join(' \u2192 ') || '\u2014';
            return `<tr>
                <td><strong>${safe(p.name)}</strong><div class="mi-muted">${safe(p.id)}</div></td>
                <td>${safe(p.client_name || '\u2014')}</td>
                <td>${safe(p.assessment_type || 'VAPT')}</td>
                <td>${safe(statusLabel(p.status))}</td>
                <td>${safe(p.business_criticality || '\u2014')}</td>
                <td>${safe(p.owner || '\u2014')}</td>
                <td style="min-width:110px;"><div class="ws-progress" style="height:5px;"><div class="ws-progress-bar" style="width:${Math.max(0, Math.min(100, p.progress))}%;"></div></div><span class="mi-muted">${p.progress}%</span></td>
                <td class="mi-muted">${safe(dates)}</td>
                <td style="white-space:nowrap;">
                    <button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="pjOpenDetail('${safe(p.id)}')">Open</button>
                    <button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="pjOpenEdit('${safe(p.id)}')">Edit</button>
                    <button class="btn btn-secondary" style="font-size:11px;padding:2px 7px;" onclick="pjArchive('${safe(p.id)}')">Archive</button>
                </td>
            </tr>`;
        }).join('') || '<tr><td colspan="9" class="mi-muted">No projects match the filters.</td></tr>';
    }

    // ---- create / edit -------------------------------------------------------
    function pjFillForm(p) {
        const values = {
            pjName: p.name || '', pjWorkspace: p.workspace_id || 'ws_default', pjClient: p.client_name || '',
            pjOwner: p.owner || 'Security Team', pjType: p.assessment_type || 'VAPT',
            pjStatus: normalizeStatus(p.status), pjCriticality: p.business_criticality || 'HIGH',
            pjStart: p.start_date || '', pjEnd: p.end_date || '', pjProgress: p.progress || 0,
            pjScope: (p.authorized_domains || []).join(', '), pjTeam: (p.team || []).join(', '),
            pjDescription: p.description || '',
        };
        Object.entries(values).forEach(([id, value]) => { const el = $(id); if (el) el.value = value; });
    }

    window.pjOpenCreate = function () {
        pjFillForm({});
        $('pjEditId').value = '';
        $('pjFormTitle').textContent = 'New Project';
        $('pjFormCard').style.display = '';
        setFormStatus('', null);
        $('pjName').focus();
    };

    window.pjOpenEdit = function (projectId) {
        const project = pjProjects.find((p) => p.id === projectId);
        if (!project) return;
        pjFillForm(project);
        $('pjEditId').value = projectId;
        $('pjFormTitle').textContent = 'Edit Project - ' + project.name;
        $('pjFormCard').style.display = '';
        setFormStatus('', null);
        $('pjName').focus();
    };

    window.pjCloseForm = function () {
        $('pjFormCard').style.display = 'none';
    };

    window.pjSaveProject = async function () {
        const name = (($('pjName') || {}).value || '').trim();
        if (!name) { setFormStatus('Project name is required.', 'error'); return; }
        const progress = Number((($('pjProgress') || {}).value) || 0);
        if (!(progress >= 0 && progress <= 100)) { setFormStatus('Progress must be 0-100.', 'error'); return; }
        const split = (value) => value.split(',').map((s) => s.trim()).filter(Boolean);
        const payload = {
            name,
            description: (($('pjDescription') || {}).value || '').trim(),
            client_name: (($('pjClient') || {}).value || '').trim() || null,
            assessment_type: ($('pjType') || {}).value || 'VAPT',
            status: ($('pjStatus') || {}).value || 'IN_PROGRESS',
            start_date: (($('pjStart') || {}).value) || null,
            end_date: (($('pjEnd') || {}).value) || null,
            progress,
            owner: (($('pjOwner') || {}).value || '').trim() || 'Security Team',
            business_criticality: ($('pjCriticality') || {}).value || 'HIGH',
            authorized_domains: split(($('pjScope') || {}).value || ''),
            team: split(($('pjTeam') || {}).value || ''),
        };
        const editId = ($('pjEditId') || {}).value;
        $('pjSaveBtn').disabled = true;
        try {
            if (editId) {
                await api('/api/v1/projects/' + encodeURIComponent(editId), {
                    method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
                });
            } else {
                payload.workspace_id = (($('pjWorkspace') || {}).value || 'ws_default').trim() || 'ws_default';
                payload.target_scope = payload.authorized_domains[0] || null;
                await api('/api/v1/projects', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
                });
            }
            setFormStatus('Project saved.', 'success');
            pjCloseForm();
            pjLoadProjects();
        } catch (err) {
            setFormStatus('Save failed: ' + err.message, 'error');
        } finally {
            $('pjSaveBtn').disabled = false;
        }
    };

    // ---- detail ---------------------------------------------------------------
    window.pjOpenDetail = async function (projectId) {
        try {
            const payload = await api('/api/v1/projects/' + encodeURIComponent(projectId));
            pjDetailProject = normalizeProject(payload.data || {});
            pjCurrentTab = 'overview';
            $('pjDetail').style.display = '';
            $('pjDetailTitle').textContent = pjDetailProject.name;
            document.querySelectorAll('.pj-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === 'overview'));
            pjRenderDetail();
        } catch (err) {
            $('pjDetailBody').textContent = 'Could not load project: ' + err.message;
        }
    };

    window.pjCloseDetail = function () {
        pjDetailProject = null;
        $('pjDetail').style.display = 'none';
    };

    window.pjDetailTab = function (tab) {
        pjCurrentTab = tab;
        document.querySelectorAll('.pj-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
        pjRenderDetail();
    };

    function pjRow(label, value) {
        return `<div style="display:flex; gap:10px; padding:4px 0; border-bottom:1px solid var(--border);">
            <span class="mi-muted" style="min-width:150px;">${safe(label)}</span>
            <span>${safe(value === null || value === undefined || value === '' ? '\u2014' : value)}</span></div>`;
    }

    function pjRenderDetail() {
        const body = $('pjDetailBody');
        const p = pjDetailProject;
        if (!body || !p) return;
        if (pjCurrentTab === 'overview') {
            body.innerHTML = [
                pjRow('Project ID', p.id), pjRow('Client', p.client_name), pjRow('Assessment type', p.assessment_type),
                pjRow('Status', statusLabel(p.status)), pjRow('Phase', p.phase), pjRow('Criticality', p.business_criticality),
                pjRow('Owner', p.owner), pjRow('Start date', p.start_date), pjRow('End date', p.end_date),
                pjRow('Progress', p.progress + '%'), pjRow('Description', p.description),
                pjRow('Created', p.created_at), pjRow('Updated', p.updated_at),
            ].join('');
        } else if (pjCurrentTab === 'scope') {
            const domains = p.authorized_domains || [];
            body.innerHTML = domains.length
                ? '<ul class="mi-list">' + domains.map((d) => `<li><code>${safe(d)}</code></li>`).join('') + '</ul>'
                : '<p class="mi-muted">No authorized scope recorded for this project.</p>';
        } else if (pjCurrentTab === 'team') {
            const team = p.team || [];
            body.innerHTML = pjRow('Owner', p.owner)
                + (team.length
                    ? '<ul class="mi-list">' + team.map((t) => `<li>${safe(t)}</li>`).join('') + '</ul>'
                    : '<p class="mi-muted">No team members recorded.</p>');
        } else if (pjCurrentTab === 'linked') {
            body.innerHTML = `<p>The current data model does not link assets or findings to a project, so none are shown here rather than displaying unrelated data.</p>
                <div class="mi-form-row"><button class="btn btn-secondary" onclick="navToView('assets')">Open Asset Inventory</button>
                <button class="btn btn-secondary" onclick="navToView('vulnerabilities')">Open Vulnerabilities</button></div>`;
        } else {
            body.innerHTML = pjRow('Created', p.created_at) + pjRow('Last updated', p.updated_at)
                + '<p class="mi-muted">Only stored timestamps are shown; the platform does not keep a per-project change log.</p>';
        }
    }

    // ---- archive ----------------------------------------------------------------
    window.pjArchive = async function (projectId) {
        if (!window.confirm('Archive project ' + projectId + '? It is soft-deleted and its data is preserved.')) return;
        try {
            await api('/api/v1/projects/' + encodeURIComponent(projectId), { method: 'DELETE' });
            if (pjDetailProject && pjDetailProject.id === projectId) pjCloseDetail();
            pjLoadProjects();
        } catch (err) {
            window.alert('Archive failed: ' + err.message);
        }
    };
})();
