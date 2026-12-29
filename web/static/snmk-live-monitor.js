/* ============================================================================
 * SNMK V6.2 — Live VAPT Assessment Monitor Controller
 * Single authoritative monitor state driven strictly by real backend telemetry.
 * ============================================================================ */
(function () {
  'use strict';

  const RING_CIRCUMFERENCE = 2 * Math.PI * 72; // r=72 -> 452.389

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatDuration(totalSeconds) {
    if (!Number.isFinite(totalSeconds) || totalSeconds < 0) return '00:00:00';
    const s = Math.floor(totalSeconds);
    const hh = String(Math.floor(s / 3600)).padStart(2, '0');
    const mm = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const ss = String(s % 60).padStart(2, '0');
    return `${hh}:${mm}:${ss}`;
  }

  function parseTimestampMs(val) {
    if (!val) return null;
    const ms = Date.parse(val);
    return Number.isFinite(ms) ? ms : null;
  }

  /** Exact dynamic progress colour specification. */
  function getProgressColor(pct, status) {
    const st = String(status || 'IDLE').toUpperCase();
    if (st === 'FAILED') return '#FF304F';
    if (st === 'CANCELLED' || st === 'PAUSED' || st === 'STALLED') return '#FFB640';
    if (st === 'COMPLETED' && pct === 100) return '#00E6A0'; // Emerald green ONLY on confirmed COMPLETED
    if (pct === null || !Number.isFinite(pct)) return '#428BFF';
    if (pct <= 25) return '#428BFF';   // Neon blue
    if (pct <= 50) return '#00E5FF';   // Electric cyan
    if (pct <= 75) return '#A855F7';   // Electric purple
    return '#1AE2CB';                  // Turquoise (76%–99%, or RUNNING at 100%)
  }

  function normalizeState(rawStatus) {
    const s = String(rawStatus || '').toUpperCase();
    if (!s || s === 'IDLE' || s === 'READY') return 'IDLE';
    if (s === 'INITIALIZING' || s === 'INITIALIZED') return 'INITIALIZING';
    if (s === 'PENDING' || s === 'QUEUED') return 'QUEUED';
    if (s === 'RUNNING' || s === 'IN_PROGRESS') return 'RUNNING';
    if (s === 'PAUSED') return 'PAUSED';
    if (s === 'FINALIZING') return 'FINALIZING';
    if (s === 'COMPLETED' || s === 'COMPLETE') return 'COMPLETED';
    if (s === 'FAILED' || s === 'ERROR') return 'FAILED';
    if (s === 'CANCELLED' || s === 'CANCELED') return 'CANCELLED';
    if (s === 'STALLED') return 'STALLED';
    if (s === 'DISCONNECTED') return 'DISCONNECTED';
    return 'UNKNOWN';
  }

  function stateLabel(state) {
    switch (state) {
      case 'IDLE': return 'Ready to scan';
      case 'INITIALIZING': return 'Initializing';
      case 'QUEUED': return 'Queued';
      case 'RUNNING': return 'Scanning';
      case 'PAUSED': return 'Paused';
      case 'FINALIZING': return 'Finalizing';
      case 'COMPLETED': return 'Completed';
      case 'FAILED': return 'Failed';
      case 'CANCELLED': return 'Cancelled';
      case 'STALLED': return 'Stalled';
      case 'DISCONNECTED': return 'Reconnecting';
      default: return 'Unknown';
    }
  }

  const state = {
    tab: 'radar',
    scanId: null,
    status: 'IDLE',
    progress: null,
    phase: 'Awaiting assessment',
    target: '—',
    startedAtMs: null,
    completedAtMs: null,
    findings: { critical: null, high: null, medium: null, low: null },
    lifecycleStages: [],
    agents: [],
    errorText: '',
    timerHandle: null,
  };

  function getEl(id) {
    return document.getElementById(id);
  }

  function buildTicks() {
    const g = getEl('lmTicksGroup');
    if (!g || g.childNodes.length > 0) return;
    const ns = 'http://www.w3.org/2000/svg';
    for (let i = 0; i < 36; i++) {
      const deg = i * 10;
      const major = i % 3 === 0;
      const r1 = major ? 81 : 83;
      const r2 = 87;
      const rad = (deg * Math.PI) / 180;
      const line = document.createElementNS(ns, 'line');
      line.setAttribute('x1', (90 + r1 * Math.cos(rad)).toFixed(2));
      line.setAttribute('y1', (90 + r1 * Math.sin(rad)).toFixed(2));
      line.setAttribute('x2', (90 + r2 * Math.cos(rad)).toFixed(2));
      line.setAttribute('y2', (90 + r2 * Math.sin(rad)).toFixed(2));
      line.setAttribute('stroke', major ? 'rgba(172,192,214,0.55)' : 'rgba(124,149,178,0.28)');
      line.setAttribute('stroke-width', major ? '1.5' : '1');
      g.appendChild(line);
    }
  }

  function stopTimer() {
    if (state.timerHandle) {
      clearInterval(state.timerHandle);
      state.timerHandle = null;
    }
  }

  function renderTimer() {
    const timerEl = getEl('lmElapsedTimer');
    if (!timerEl) return;
    if (!state.startedAtMs) {
      timerEl.textContent = '00:00:00';
      return;
    }
    const endMs = state.completedAtMs || Date.now();
    timerEl.textContent = formatDuration((endMs - state.startedAtMs) / 1000);
  }

  function ensureTimer() {
    stopTimer();
    const isActive = state.status === 'RUNNING' || state.status === 'INITIALIZING' || state.status === 'FINALIZING';
    renderTimer();
    if (isActive && state.startedAtMs) {
      state.timerHandle = setInterval(() => {
        if (!document.hidden) renderTimer();
      }, 1000);
    }
  }

  function renderFindings() {
    const map = [
      ['lmCountCritical', state.findings.critical, 'lmBoxCritical'],
      ['lmCountHigh', state.findings.high, null],
      ['lmCountMedium', state.findings.medium, null],
      ['lmCountLow', state.findings.low, null],
    ];
    for (const [id, val, boxId] of map) {
      const el = getEl(id);
      if (el) el.textContent = val === null || val === undefined ? '—' : String(val);
      if (boxId) {
        const box = getEl(boxId);
        if (box) box.classList.toggle('has-crit', typeof val === 'number' && val > 0);
      }
    }
  }

  function renderRadar() {
    const root = getEl('snmkLiveMonitor');
    if (!root) return;
    buildTicks();

    const color = getProgressColor(state.progress, state.status);
    root.style.setProperty('--lm-accent', color);
    root.dataset.state = state.status;
    root.dataset.sweeping = (state.status === 'RUNNING' || state.status === 'INITIALIZING' || state.status === 'FINALIZING') ? 'true' : 'false';

    const ring = getEl('lmProgressRing');
    const pctEl = getEl('lmProgressPct');
    const subEl = getEl('lmProgressSub');
    const pillEl = getEl('lmStatePill');
    const phaseEl = getEl('lmPhaseText');
    const targetEl = getEl('lmTargetText');
    const heroTargetEl = getEl('v6HeroTarget');
    const activeAgentsEl = getEl('lmActiveAgentsCount');
    const cancelBtn = getEl('lmCancelBtn');
    const reportBtn = getEl('lmViewReportBtn');

    if (ring) {
      if (state.status === 'INITIALIZING') {
        ring.style.strokeDasharray = '120 340';
        ring.style.strokeDashoffset = '0';
      } else if (state.progress === null) {
        ring.style.strokeDasharray = `${RING_CIRCUMFERENCE.toFixed(2)}`;
        ring.style.strokeDashoffset = `${RING_CIRCUMFERENCE.toFixed(2)}`;
      } else {
        const clamped = Math.max(0, Math.min(100, state.progress));
        const offset = RING_CIRCUMFERENCE * (1 - clamped / 100);
        ring.style.strokeDasharray = `${RING_CIRCUMFERENCE.toFixed(2)}`;
        ring.style.strokeDashoffset = `${offset.toFixed(2)}`;
      }
    }

    if (pctEl) {
      if (state.status === 'COMPLETED' && state.progress === 100) {
        pctEl.textContent = '100%';
        pctEl.classList.remove('is-indeterminate');
      } else if (state.progress === null) {
        pctEl.textContent = state.status === 'IDLE' ? '0%' : '—';
        pctEl.classList.toggle('is-indeterminate', state.status !== 'IDLE');
      } else {
        pctEl.textContent = `${Math.round(state.progress)}%`;
        pctEl.classList.remove('is-indeterminate');
      }
    }

    if (subEl) subEl.textContent = stateLabel(state.status);
    if (pillEl) pillEl.textContent = stateLabel(state.status);
    if (phaseEl) {
      const txt = state.errorText && state.status === 'FAILED' ? state.errorText : state.phase;
      phaseEl.textContent = txt || 'Awaiting assessment';
      phaseEl.title = phaseEl.textContent;
    }
    if (targetEl) {
      targetEl.textContent = state.target || '—';
      targetEl.title = targetEl.textContent;
    }
    if (heroTargetEl) heroTargetEl.textContent = state.target || 'No assessment selected';

    if (activeAgentsEl) {
      const runningCount = state.agents.filter(a => String(a.state).toUpperCase() === 'RUNNING').length;
      if (state.status === 'RUNNING' && runningCount > 0) activeAgentsEl.textContent = `${runningCount} active`;
      else if (state.status === 'RUNNING') activeAgentsEl.textContent = 'Executing';
      else if (state.status === 'IDLE') activeAgentsEl.textContent = '0 active';
      else activeAgentsEl.textContent = '—';
    }

    if (cancelBtn) {
      const canCancel = Boolean(state.scanId) && ['INITIALIZING', 'QUEUED', 'RUNNING', 'FINALIZING'].includes(state.status);
      cancelBtn.disabled = !canCancel;
    }
    if (reportBtn) {
      reportBtn.disabled = state.status !== 'COMPLETED';
    }

    // ARIA progressbar semantics
    const barWrap = getEl('lmProgressBarRole');
    if (barWrap) {
      barWrap.setAttribute('aria-valuemin', '0');
      barWrap.setAttribute('aria-valuemax', '100');
      if (state.progress === null) barWrap.removeAttribute('aria-valuenow');
      else barWrap.setAttribute('aria-valuenow', String(Math.round(state.progress)));
      barWrap.setAttribute('aria-valuetext', `${stateLabel(state.status)}${state.progress !== null ? `, ${Math.round(state.progress)}%` : ''}`);
    }
  }

  function renderTimeline() {
    const list = getEl('lmTimelineList');
    if (!list) return;
    if (!state.lifecycleStages.length) {
      list.innerHTML = '<div class="lm-empty">No recorded lifecycle stages for the selected assessment.</div>';
      return;
    }
    const accent = getProgressColor(state.progress, state.status);
    list.innerHTML = state.lifecycleStages.map(st => {
      const s = String(st.state || 'pending').toLowerCase();
      let color = '#7C95B2';
      let pct = 0;
      if (s === 'completed') { color = '#00E6A0'; pct = 100; }
      else if (s === 'current' || s === 'running') { color = accent; pct = state.progress === null ? 40 : state.progress; }
      else if (s === 'failed') { color = '#FF304F'; pct = 100; }
      else if (s === 'cancelled') { color = '#FFB640'; pct = 100; }
      const label = st.name || st.stage || 'Stage';
      const detail = st.detail || st.status_label || s;
      return `
        <div class="lm-stage-row">
          <div class="lm-row-top">
            <span class="lm-row-name">${esc(label)}</span>
            <span class="lm-row-state" style="color:${color}">${esc(s)}</span>
          </div>
          <div class="lm-row-bar"><div class="lm-row-bar-fill" style="width:${pct}%;background:${color}"></div></div>
          <div class="lm-row-sub"><span>${esc(detail)}</span><span>${st.completed_at ? esc(st.completed_at) : ''}</span></div>
        </div>
      `;
    }).join('');
  }

  function renderAgents() {
    const list = getEl('lmAgentsList');
    if (!list) return;
    if (!state.agents.length) {
      list.innerHTML = '<div class="lm-empty">No live per-agent execution telemetry recorded yet. Registered agents are not counted as active until executing.</div>';
      return;
    }
    list.innerHTML = state.agents.map(a => {
      const st = String(a.state || 'WAITING').toUpperCase();
      let color = '#7C95B2';
      if (st === 'RUNNING') color = '#A855F7';
      else if (st === 'COMPLETED') color = '#00E6A0';
      else if (st === 'FAILED') color = '#FF304F';
      else if (st === 'CANCELLED') color = '#FFB640';
      const pct = typeof a.progress === 'number' ? Math.max(0, Math.min(100, a.progress)) : (st === 'COMPLETED' ? 100 : 0);
      return `
        <div class="lm-agent-row">
          <div class="lm-row-top">
            <span class="lm-row-name">${esc(a.name || 'Engine')}</span>
            <span class="lm-row-state" style="color:${color}">${esc(st)}</span>
          </div>
          <div class="lm-row-bar"><div class="lm-row-bar-fill" style="width:${pct}%;background:${color}"></div></div>
          <div class="lm-row-sub"><span>${esc(a.assignment || '')}</span><span>${typeof a.progress === 'number' ? Math.round(a.progress) + '%' : ''}</span></div>
        </div>
      `;
    }).join('');
  }

  function renderAll() {
    renderRadar();
    renderFindings();
    renderTimeline();
    renderAgents();
    ensureTimer();
  }

  function setTab(tabName) {
    const valid = ['radar', 'agents', 'timeline'].includes(tabName) ? tabName : 'radar';
    state.tab = valid;
    document.querySelectorAll('#snmkLiveMonitor .lm-tab').forEach(btn => {
      const active = btn.dataset.lmTab === valid;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('#snmkLiveMonitor .lm-panel').forEach(panel => {
      panel.classList.toggle('is-active', panel.dataset.lmPanel === valid);
    });
  }

  function bindEvents() {
    const tabs = Array.from(document.querySelectorAll('#snmkLiveMonitor .lm-tab'));
    tabs.forEach((btn, idx) => {
      btn.addEventListener('click', () => setTab(btn.dataset.lmTab));
      btn.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          const next = e.key === 'ArrowRight' ? (idx + 1) % tabs.length : (idx - 1 + tabs.length) % tabs.length;
          tabs[next].focus();
          setTab(tabs[next].dataset.lmTab);
        }
      });
    });

    const cancelBtn = getEl('lmCancelBtn');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', () => {
        if (typeof window.cancelActiveScan === 'function') window.cancelActiveScan();
      });
    }

    const reportBtn = getEl('lmViewReportBtn');
    if (reportBtn) {
      reportBtn.addEventListener('click', () => {
        if (typeof window.navToView === 'function') window.navToView('reports');
      });
    }

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) renderTimer();
    });
  }

  const API = {
    getProgressColor,
    normalizeState,
    setTab,
    getState() {
      return Object.assign({}, state);
    },
    setInitializing(targetUrl) {
      state.scanId = null;
      state.status = 'INITIALIZING';
      state.progress = null;
      state.phase = 'Validating authorization & creating assessment job';
      state.target = targetUrl || '—';
      state.startedAtMs = Date.now();
      state.completedAtMs = null;
      state.errorText = '';
      state.findings = { critical: null, high: null, medium: null, low: null };
      state.lifecycleStages = [];
      state.agents = [];
      renderAll();
    },
    setConnectionLost() {
      if (!state.scanId) return;
      state.status = 'DISCONNECTED';
      state.phase = 'Reconnecting to backend telemetry';
      renderAll();
    },
    updateFromScan(scan) {
      if (!scan) {
        API.reset();
        return;
      }
      const nextStatus = normalizeState(scan.status);
      let pct = null;
      if (typeof scan.progress_percent === 'number' && Number.isFinite(scan.progress_percent)) {
        pct = Math.max(0, Math.min(100, scan.progress_percent));
      } else if (nextStatus === 'COMPLETED') {
        pct = 100;
      }

      state.scanId = scan.id || null;
      state.status = nextStatus;
      state.progress = pct;
      state.phase = scan.current_phase || (nextStatus === 'COMPLETED' ? 'Assessment completed' : stateLabel(nextStatus));
      state.target = scan.target_url || '—';
      state.errorText = scan.error_message ? String(scan.error_message) : '';
      state.startedAtMs = parseTimestampMs(scan.started_at) || parseTimestampMs(scan.created_at);
      if (['COMPLETED', 'FAILED', 'CANCELLED'].includes(nextStatus)) {
        state.completedAtMs = parseTimestampMs(scan.completed_at) || parseTimestampMs(scan.updated_at) || Date.now();
      } else {
        state.completedAtMs = null;
      }

      if (typeof scan.critical_count === 'number') {
        state.findings.critical = scan.critical_count;
      }
      if (typeof scan.high_count === 'number') {
        state.findings.high = scan.high_count;
      }
      if (typeof scan.medium_count === 'number') {
        state.findings.medium = scan.medium_count;
      }
      if (typeof scan.low_count === 'number') {
        state.findings.low = scan.low_count;
      }

      renderAll();
    },
    updateFromLifecycle(data) {
      if (!data) return;
      if (data.scan_id && state.scanId && data.scan_id !== state.scanId) return; // Reject stale response
      const phases = Array.isArray(data.phases) ? data.phases : [];
      state.lifecycleStages = phases;
      // Derive truthful read-only engine rows from recorded lifecycle stages when per-agent rows aren't provided
      if (Array.isArray(data.agents) && data.agents.length > 0) {
        state.agents = data.agents;
      } else {
        state.agents = phases.map(p => ({
          name: p.name || 'Stage',
          state: p.state === 'current' ? 'RUNNING' : (p.state || 'WAITING').toUpperCase(),
          assignment: p.detail || '',
          progress: p.state === 'completed' ? 100 : (p.state === 'current' ? state.progress : null),
        }));
      }
      renderTimeline();
      renderAgents();
      renderRadar();
    },
    updateFindings(findingsList, scanId) {
      if (scanId && state.scanId && scanId !== state.scanId) return; // Ignore stale scan findings
      if (!Array.isArray(findingsList)) return;
      const seen = new Set();
      const counts = { critical: 0, high: 0, medium: 0, low: 0 };
      for (const f of findingsList) {
        const key = f.id || `${f.title}|${f.endpoint}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const sev = String((f.severity && f.severity.value) || f.severity || '').toLowerCase();
        if (sev === 'critical') counts.critical++;
        else if (sev === 'high') counts.high++;
        else if (sev === 'medium') counts.medium++;
        else if (sev === 'low') counts.low++;
      }
      state.findings = counts;
      renderFindings();
    },
    reset() {
      stopTimer();
      state.scanId = null;
      state.status = 'IDLE';
      state.progress = 0;
      state.phase = 'Awaiting assessment';
      state.target = 'No assessment selected';
      state.startedAtMs = null;
      state.completedAtMs = null;
      state.errorText = '';
      state.findings = { critical: null, high: null, medium: null, low: null };
      state.lifecycleStages = [];
      state.agents = [];
      renderAll();
    },
  };

  window.SNMKLiveMonitor = API;

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      bindEvents();
      renderAll();
    });
  } else {
    bindEvents();
    renderAll();
  }
})();
