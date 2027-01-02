/* ============================================================================
 * SNMK V6.2 — Premium AI Models Control Center Controller
 * Search, provider/capability/status/deployment filters, sorting, and details drawer.
 * ============================================================================ */
(function () {
  'use strict';

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  const state = {
    allModels: [],
    search: '',
    provider: 'all',
    capability: 'all',
    status: 'all',
    deployment: 'all',
    sort: 'default',
  };

  function statusClass(raw) {
    const s = String(raw || 'CONFIGURED').toUpperCase();
    if (s === 'CONNECTED' || s === 'INFERENCE_VERIFIED') return 'am-st-ok';
    if (s === 'MODEL_INSTALLED' || s === 'AVAILABLE') return 'am-st-info';
    if (s === 'CONFIGURED') return 'am-st-blue';
    if (s === 'NON_CHAT') return 'am-st-purple';
    if (s === 'NOT_CONFIGURED' || s === 'MODEL_MISSING' || s === 'RATE_LIMITED' || s === 'TIMEOUT') return 'am-st-warn';
    if (s.includes('FAIL') || s.includes('ERROR') || s === 'UNAVAILABLE' || s === 'UNREACHABLE') return 'am-st-err';
    return 'am-st-muted';
  }

  function applyFilters(models) {
    const q = state.search.trim().toLowerCase();
    const icons = window.AIModelIcons;
    const filtered = (models || []).filter(m => {
      const prov = String(m.provider || '').toLowerCase();
      const st = String(m.status || 'CONFIGURED').toUpperCase();
      const cap = icons ? icons.inferCapability(m) : 'Chat';
      const local = icons ? icons.isLocalModel(m) : prov === 'ollama';
      const fam = icons ? icons.resolveIcon(m).family : '';

      if (state.provider !== 'all' && prov !== state.provider) return false;
      if (state.capability !== 'all' && cap.toLowerCase() !== state.capability) return false;
      if (state.status !== 'all' && st !== state.status) return false;
      if (state.deployment === 'local' && !local) return false;
      if (state.deployment === 'cloud' && local) return false;
      if (q) {
        const hay = `${m.display_name || ''} ${m.model_id || ''} ${prov} ${fam} ${cap} ${m.description || ''} ${local ? 'local' : 'cloud'}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      if (state.sort === 'name_asc') return String(a.display_name || '').localeCompare(String(b.display_name || ''));
      if (state.sort === 'name_desc') return String(b.display_name || '').localeCompare(String(a.display_name || ''));
      if (state.sort === 'provider') return String(a.provider || '').localeCompare(String(b.provider || ''));
      if (state.sort === 'status') return String(a.status || '').localeCompare(String(b.status || ''));
      if (Boolean(a.is_default) !== Boolean(b.is_default)) return a.is_default ? -1 : 1;
      return String(a.provider || '').localeCompare(String(b.provider || ''));
    });

    return filtered;
  }

  function updateToolbarOptions() {
    const provSel = document.getElementById('amProviderFilter');
    if (provSel) {
      const counts = {};
      for (const m of state.allModels) {
        const p = String(m.provider || 'unknown').toLowerCase();
        counts[p] = (counts[p] || 0) + 1;
      }
      const prev = state.provider;
      provSel.innerHTML = `<option value="all">All Providers (${state.allModels.length})</option>` +
        Object.keys(counts).sort().map(p =>
          `<option value="${esc(p)}"${prev === p ? ' selected' : ''}>${esc(p.toUpperCase())} (${counts[p]})</option>`
        ).join('');
    }
  }

  function openDetails(modelId) {
    const m = state.allModels.find(x => String(x.id) === String(modelId));
    if (!m) return;
    let backdrop = document.getElementById('amDetailsBackdrop');
    if (!backdrop) {
      backdrop = document.createElement('div');
      backdrop.id = 'amDetailsBackdrop';
      backdrop.className = 'am-drawer-backdrop';
      backdrop.innerHTML = '<div class="am-drawer" role="dialog" aria-modal="true" aria-labelledby="amDrawerTitle" id="amDetailsDrawer"></div>';
      backdrop.addEventListener('click', (e) => { if (e.target === backdrop) closeDetails(); });
      document.body.appendChild(backdrop);
    }
    const icons = window.AIModelIcons;
    const ico = icons ? icons.resolveIcon(m) : { family: 'AI Model', svg: '' };
    const cap = icons ? icons.inferCapability(m) : 'Chat';
    const local = icons ? icons.isLocalModel(m) : false;
    const drawer = document.getElementById('amDetailsDrawer');
    drawer.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;gap:10px;">
        <div style="display:flex;align-items:center;gap:10px;min-width:0;">
          ${ico.svg}
          <div>
            <h3 id="amDrawerTitle" style="margin:0;font-size:15px;color:#F1F7FF;">${esc(m.display_name)}</h3>
            <div style="font-size:11px;color:#00E5FF;font-weight:700;text-transform:uppercase;">${esc(m.provider)}</div>
          </div>
        </div>
        <button type="button" class="am-btn" id="amDrawerClose" aria-label="Close model details">&times;</button>
      </div>
      <div class="am-drawer-kv"><span>Model ID</span><span>${esc(m.model_id)}</span></div>
      <div class="am-drawer-kv"><span>Model Family</span><span>${esc(ico.family)}</span></div>
      <div class="am-drawer-kv"><span>Hosting Provider</span><span>${esc(m.provider)}</span></div>
      <div class="am-drawer-kv"><span>Deployment</span><span>${local ? 'Local' : 'Cloud'}</span></div>
      <div class="am-drawer-kv"><span>Capability</span><span>${esc(cap)}</span></div>
      <div class="am-drawer-kv"><span>Status</span><span>${esc(m.status || 'CONFIGURED')}</span></div>
      <div class="am-drawer-kv"><span>Default</span><span>${m.is_default ? 'Yes' : 'No'}</span></div>
      <div class="am-drawer-kv"><span>Context Window</span><span>${m.context_window ? Number(m.context_window).toLocaleString() : 'Not reported'}</span></div>
      <div class="am-drawer-kv"><span>Max Output Tokens</span><span>${m.max_tokens ? Number(m.max_tokens).toLocaleString() : 'Not reported'}</span></div>
      <div class="am-drawer-kv"><span>Temperature</span><span>${esc(m.temperature ?? 'Not reported')}</span></div>
      <div class="am-drawer-kv"><span>Last Tested</span><span>${esc(m.last_tested_at || 'Not reported')}</span></div>
      <div class="am-drawer-kv"><span>Last Error</span><span>${esc(m.last_error || 'None')}</span></div>
      ${m.description ? `<p style="font-size:12px;color:#A9BDD5;line-height:1.5;margin-top:14px;">${esc(m.description)}</p>` : ''}
    `;
    backdrop.classList.add('is-open');
    const closeBtn = document.getElementById('amDrawerClose');
    if (closeBtn) {
      closeBtn.onclick = closeDetails;
      closeBtn.focus();
    }
  }

  function closeDetails() {
    const backdrop = document.getElementById('amDetailsBackdrop');
    if (backdrop) backdrop.classList.remove('is-open');
  }

  function render(models) {
    if (Array.isArray(models)) state.allModels = models;
    const grid = document.getElementById('aiModelsGrid');
    if (!grid) return;
    grid.classList.add('am-v62-grid');
    updateToolbarOptions();

    const filtered = applyFilters(state.allModels);
    const countEl = document.getElementById('amCountBadge');
    if (countEl) {
      countEl.textContent = filtered.length === state.allModels.length
        ? `${state.allModels.length} model${state.allModels.length === 1 ? '' : 's'}`
        : `${filtered.length} of ${state.allModels.length} models`;
    }

    if (filtered.length === 0) {
      grid.innerHTML = `<div style="grid-column:1/-1;text-align:center;padding:30px;background:#071528;border:1px dashed #254460;border-radius:12px;color:#849AB5;font-size:13px;">
        No AI models match your current search or filters.
        <div style="margin-top:10px;"><button type="button" class="am-btn" onclick="window.AIModelsV62.clearFilters()">Clear all filters</button></div>
      </div>`;
      return;
    }

    const icons = window.AIModelIcons;
    grid.innerHTML = filtered.map(m => {
      const isDef = Boolean(m.is_default);
      const regexBlocked = m.enabled === false || m.enabled === 0 || m.status === 'NON_CHAT' ||
        /whisper|orpheus|playai|prompt-guard|safeguard|llama-guard|embed|tts|transcribe|moderation/i.test(
          String(m.model_id || '').replace(/_/g, '-'));
      const blocked = m.copilot_eligible === false || regexBlocked;
      const blockedReason = m.copilot_ineligible_reason || (blocked ? 'Specialty or disabled model cannot be set as the default Copilot model.' : '');
      const st = String(m.status || 'CONFIGURED').toUpperCase();
      const ico = icons ? icons.resolveIcon(m) : { family: 'AI Model', svg: '' };
      const cap = icons ? icons.inferCapability(m) : 'Chat';
      const local = icons ? icons.isLocalModel(m) : false;
      const safeId = esc(m.id);
      return `
        <article class="am-card${isDef ? ' is-default' : ''}" data-model-id="${safeId}">
          <div>
            <div class="am-card-top">
              <button type="button" class="am-icon-btn" onclick="window.AIModelsV62.openDetails(this.closest('.am-card').dataset.modelId)" title="View details for ${esc(m.display_name)}" aria-label="Details for ${esc(m.display_name)}">${ico.svg}</button>
              <div class="am-top-meta">
                <div class="am-provider-row">
                  <span class="am-provider-label">${esc(m.provider)}</span>
                  ${local ? '<span class="am-local-pill">LOCAL</span>' : ''}
                </div>
                <div class="am-badges">
                  <span class="am-badge ${statusClass(st)}">${esc(st)}</span>
                  ${isDef ? '<span class="am-badge am-st-ok">&#9733; DEFAULT</span>' : ''}
                </div>
              </div>
            </div>
            <div style="margin-top:10px;">
              <button type="button" class="am-card-title" onclick="window.AIModelsV62.openDetails(this.closest('.am-card').dataset.modelId)" title="${esc(m.display_name)}">${esc(m.display_name)}</button>
              <div class="am-model-id" title="${esc(m.model_id)}">${esc(m.model_id)}</div>
              <span class="am-cap-pill">${esc(cap)}</span>
            </div>
          </div>
          <div>
            <div class="am-meta-grid">
              <div>Max: <strong>${m.max_tokens ? Number(m.max_tokens) : '—'}</strong></div>
              <div>Temp: <strong>${esc(m.temperature ?? '—')}</strong></div>
            </div>
            <div class="am-card-actions" style="margin-top:8px;">
              <button type="button" class="am-btn" onclick="testAIModelAction(this.closest('.am-card').dataset.modelId)">Test</button>
              <button type="button" class="am-btn" onclick="setDefaultAIModelAction(this.closest('.am-card').dataset.modelId)"${isDef || blocked ? ' disabled' : ''}${blockedReason ? ` title="${esc(blockedReason)}" aria-label="${esc(blockedReason)}"` : ''}>${isDef ? 'Default' : 'Set Default'}</button>
              <button type="button" class="am-btn am-btn-del" onclick="deleteAIModelAction(this.closest('.am-card').dataset.modelId)" title="Remove model profile" aria-label="Remove ${esc(m.display_name)}">&#128465;</button>
            </div>
          </div>
        </article>
      `;
    }).join('');
  }

  function clearFilters() {
    state.search = '';
    state.provider = 'all';
    state.capability = 'all';
    state.status = 'all';
    state.deployment = 'all';
    state.sort = 'default';
    const ids = {
      amSearchInput: '',
      amProviderFilter: 'all',
      amCapFilter: 'all',
      amStatusFilter: 'all',
      amDeployFilter: 'all',
      amSortFilter: 'default',
    };
    for (const [id, val] of Object.entries(ids)) {
      const el = document.getElementById(id);
      if (el) el.value = val;
    }
    const clr = document.getElementById('amSearchClear');
    if (clr) clr.classList.remove('is-visible');
    render();
  }

  function bindToolbar() {
    const search = document.getElementById('amSearchInput');
    const clr = document.getElementById('amSearchClear');
    if (search) {
      search.addEventListener('input', () => {
        state.search = search.value;
        if (clr) clr.classList.toggle('is-visible', Boolean(search.value.trim()));
        render();
      });
    }
    if (clr && search) {
      clr.addEventListener('click', () => {
        search.value = '';
        state.search = '';
        clr.classList.remove('is-visible');
        search.focus();
        render();
      });
    }
    const bindSel = (id, key) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener('change', () => { state[key] = el.value; render(); });
    };
    bindSel('amProviderFilter', 'provider');
    bindSel('amCapFilter', 'capability');
    bindSel('amStatusFilter', 'status');
    bindSel('amDeployFilter', 'deployment');
    bindSel('amSortFilter', 'sort');

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeDetails();
    });
  }

  window.AIModelsV62 = {
    render,
    applyFilters,
    openDetails,
    closeDetails,
    clearFilters,
    getState: () => Object.assign({}, state),
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindToolbar);
  } else {
    bindToolbar();
  }
})();
