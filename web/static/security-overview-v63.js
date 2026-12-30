/* SNMK V6.3 — Security Overview 14-Day Trend Widget
 * Driven strictly by real /api/findings records from SNMK's local SQLite DB.
 * Zero fabricated/demo numbers. Preserves #snmkLiveMonitor untouched.
 */
(function (root) {
    'use strict';

    const STATE = {
        findings: [],
        tab: 'open',      // open | overdue | fixed
        replayIdx: null,  // null = show all 14 days
        replayTimer: null,
        loaded: false,
    };

    const FIXED_STATES = new Set(['FIXED', 'RESOLVED', 'REMEDIATED', 'CLOSED', 'VERIFIED_FIXED']);
    const DAY_MS = 86400000;

    function esc(v) {
        return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
    }

    function fmtDay(d) {
        const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
        return `${String(d.getUTCDate()).padStart(2, '0')} ${months[d.getUTCMonth()]}`;
    }

    function parseDate(s) {
        if (!s) return null;
        const d = new Date(s);
        return isNaN(d.getTime()) ? null : d;
    }

    function isFixed(f) {
        const r = String(f.remediation_status || '').toUpperCase();
        const l = String(f.lifecycle_status || '').toUpperCase();
        return FIXED_STATES.has(r) || FIXED_STATES.has(l);
    }

    function buildSeries(findings, tab) {
        const now = new Date();
        const todayStart = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
        const days = 14;
        const cur = [];
        const prev = [];
        const labels = [];

        for (let i = days - 1; i >= 0; i--) {
            const dStart = todayStart - i * DAY_MS;
            const dEnd = dStart + DAY_MS;
            const pStart = dStart - days * DAY_MS;
            const pEnd = pStart + DAY_MS;
            labels.push(fmtDay(new Date(dStart)));

            let cCount = 0;
            let pCount = 0;
            for (const f of findings) {
                const dt = parseDate(f.created_at);
                if (!dt) continue;
                const ts = dt.getTime();
                const fixed = isFixed(f);

                if (tab === 'fixed') {
                    if (!fixed) continue;
                    const fdt = parseDate(f.last_status_change) || dt;
                    const fts = fdt.getTime();
                    if (fts >= dStart && fts < dEnd) cCount++;
                    if (fts >= pStart && fts < pEnd) pCount++;
                } else if (tab === 'overdue') {
                    if (fixed) continue;
                    // Count open findings aged > 14 days as of each bucket day
                    if (ts < dEnd - days * DAY_MS) cCount++;
                    if (ts < pEnd - days * DAY_MS) pCount++;
                } else {
                    // Open findings created inside each day window (rolling cumulative count of open findings in 14d window? Use daily active window so curve reflects real motion)
                    if (fixed) continue;
                    if (ts >= dStart && ts < dEnd) cCount++;
                    if (ts >= pStart && ts < pEnd) pCount++;
                }
            }
            cur.push(cCount);
            prev.push(pCount);
        }

        const totalCur = tab === 'overdue' ? cur[cur.length - 1] : cur.reduce((a, b) => a + b, 0);
        const totalPrev = tab === 'overdue' ? prev[prev.length - 1] : prev.reduce((a, b) => a + b, 0);
        return { cur, prev, labels, totalCur, totalPrev };
    }

    function pickPriorityFinding(findings) {
        const open = findings.filter(f => !isFixed(f));
        if (!open.length) return null;
        const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
        open.sort((a, b) => {
            const ra = rank[String(a.severity || '').toUpperCase()] ?? 9;
            const rb = rank[String(b.severity || '').toUpperCase()] ?? 9;
            if (ra !== rb) return ra - rb;
            return (parseDate(b.created_at)?.getTime() || 0) - (parseDate(a.created_at)?.getTime() || 0);
        });
        return open[0];
    }

    // Smooth Catmull-Rom / monotone cubic path generator for fluid area charts
    function smoothPath(coords) {
        if (!coords.length) return '';
        if (coords.length === 1) return `M ${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
        let d = `M ${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
        for (let i = 0; i < coords.length - 1; i++) {
            const p0 = coords[Math.max(0, i - 1)];
            const p1 = coords[i];
            const p2 = coords[i + 1];
            const p3 = coords[Math.min(coords.length - 1, i + 2)];
            const cp1x = p1[0] + (p2[0] - p0[0]) / 6;
            const cp1y = p1[1] + (p2[1] - p0[1]) / 6;
            const cp2x = p2[0] - (p3[0] - p1[0]) / 6;
            const cp2y = p2[1] - (p3[1] - p1[1]) / 6;
            d += ` C ${cp1x.toFixed(1)},${cp1y.toFixed(1)} ${cp2x.toFixed(1)},${cp2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
        }
        return d;
    }

    function buildChartSvg(series, replayIdx) {
        const W = 340, H = 112, padL = 26, padR = 10, padT = 10, padB = 20;
        const plotW = W - padL - padR;
        const plotH = H - padT - padB;
        const n = series.cur.length;
        const maxShow = replayIdx !== null ? Math.max(1, Math.min(n, replayIdx + 1)) : n;

        const maxVal = Math.max(4, ...series.cur, ...series.prev);
        const niceMax = Math.ceil(maxVal / 5) * 5 || 5;
        const xOf = idx => padL + (idx / Math.max(1, n - 1)) * plotW;
        const yOf = val => padT + plotH - Math.max(0, val / niceMax) * plotH;

        const prevCoords = series.prev.map((v, i) => [xOf(i), yOf(v)]);
        const prevD = smoothPath(prevCoords);

        const curSlice = series.cur.slice(0, maxShow);
        const curCoords = curSlice.map((v, i) => [xOf(i), yOf(v)]);
        const curD = smoothPath(curCoords);
        const areaPath = curCoords.length
            ? `${curD} L ${curCoords[curCoords.length - 1][0].toFixed(1)},${(padT + plotH).toFixed(1)} L ${curCoords[0][0].toFixed(1)},${(padT + plotH).toFixed(1)} Z`
            : '';

        const lastIdx = curCoords.length - 1;
        const [lx, ly] = curCoords[lastIdx] || [padL, padT + plotH];

        const yTicks = [0, Math.round(niceMax / 2), niceMax];
        const xTicks = [0, Math.floor((n - 1) / 3), Math.floor(((n - 1) * 2) / 3), n - 1];
        const bandW = plotW / Math.max(1, n - 1);

        return `
            <div class="so-tooltip" id="soTooltip" aria-hidden="true"></div>
            <svg class="so-chart-svg" viewBox="0 0 ${W} ${H}" aria-label="14-day security trend chart">
                <defs>
                    <linearGradient id="soAreaGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stop-color="var(--so-cyan)" stop-opacity="0.38"/>
                        <stop offset="100%" stop-color="var(--so-cyan)" stop-opacity="0.02"/>
                    </linearGradient>
                </defs>
                ${yTicks.map(t => {
                    const y = yOf(t).toFixed(1);
                    return `<line class="so-grid-line" x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}"/>`
                         + `<text class="so-chart-axis" x="${padL - 6}" y="${Number(y) + 3}" text-anchor="end">${t}</text>`;
                }).join('')}
                ${xTicks.map(i => `<text class="so-chart-axis" x="${xOf(i).toFixed(1)}" y="${H - 4}" text-anchor="${i === 0 ? 'start' : (i === n - 1 ? 'end' : 'middle')}">${esc(series.labels[i])}</text>`).join('')}
                <path class="so-prev-line" d="${prevD}"/>
                <path class="so-area" d="${areaPath}" fill="url(#soAreaGrad)"/>
                <path class="so-cur-line" pathLength="100" d="${curD}"/>
                ${curCoords.map(([x, y], i) => i === lastIdx ? '' : `<circle class="so-pt" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.2"/>`).join('')}
                <line x1="${lx.toFixed(1)}" y1="${ly.toFixed(1)}" x2="${lx.toFixed(1)}" y2="${(padT + plotH).toFixed(1)}" stroke="var(--so-cyan)" stroke-width="1" stroke-dasharray="2 2" opacity="0.55"/>
                <circle class="so-pt-pulse" cx="${lx.toFixed(1)}" cy="${ly.toFixed(1)}" r="4.2"/>
                <circle class="so-pt-live" cx="${lx.toFixed(1)}" cy="${ly.toFixed(1)}" r="3.5"/>
                ${series.labels.map((lbl, i) => `<rect class="so-hit-band" data-so-idx="${i}" x="${(xOf(i) - bandW / 2).toFixed(1)}" y="${padT}" width="${bandW.toFixed(1)}" height="${plotH}"/>`).join('')}
            </svg>
        `;
    }

    function render() {
        const host = document.getElementById('snmkSecOverviewCard');
        if (!host) return;

        const targetEl = document.getElementById('v6HeroTarget');
        const targetText = (targetEl && targetEl.textContent && targetEl.textContent.trim())
            ? targetEl.textContent.trim()
            : 'All authorized assessments';

        const series = buildSeries(STATE.findings, STATE.tab);
        const kpiVal = STATE.replayIdx !== null
            ? (STATE.tab === 'overdue'
                ? series.cur[Math.min(STATE.replayIdx, series.cur.length - 1)]
                : series.cur.slice(0, STATE.replayIdx + 1).reduce((a, b) => a + b, 0))
            : series.totalCur;

        const delta = series.totalCur - series.totalPrev;
        const deltaGood = STATE.tab === 'fixed' ? delta >= 0 : delta <= 0;
        const deltaCls = delta === 0 ? 'flat' : (deltaGood ? 'good' : 'bad');
        const deltaArrow = delta === 0 ? '•' : (delta < 0 ? '↓' : '↑');
        const kpiLabel = STATE.tab === 'fixed' ? 'FIXED FINDINGS' : (STATE.tab === 'overdue' ? 'OVERDUE (>14D)' : 'OPEN FINDINGS (14D)');
        const compText = `${series.labels[0]}–${series.labels[series.labels.length - 1]}`;

        const top = pickPriorityFinding(STATE.findings);
        let alertHtml = '';
        if (top) {
            const sev = String(top.severity || 'HIGH').toUpperCase();
            const isCrit = sev === 'CRITICAL';
            const dt = parseDate(top.created_at);
            const ageDays = dt ? Math.max(0, Math.floor((Date.now() - dt.getTime()) / DAY_MS)) : 0;
            const dateStr = dt ? fmtDay(dt) : '—';
            alertHtml = `
                <div class="so-alert${isCrit ? ' is-critical' : ''}">
                    <div class="so-alert-left">
                        <svg class="so-alert-shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                            <path d="M12 2l8 4v6c0 5-3.4 9.4-8 10-4.6-.6-8-5-8-10V6l8-4z"/>
                            <path d="M12 8v4m0 4h.01"/>
                        </svg>
                        <div style="min-width:0;">
                            <div class="so-alert-title"><span class="so-alert-sev">${esc(sev)}</span>${esc(top.title || 'Priority security finding')}</div>
                            <div class="so-alert-meta">${esc(dateStr)} · ${ageDays}d open${top.affected_asset ? ` · ${esc(top.affected_asset)}` : ''}</div>
                        </div>
                    </div>
                    <button type="button" class="so-review-btn" id="soReviewBtn">Review →</button>
                </div>`;
        } else {
            alertHtml = `
                <div class="so-alert" style="border-left-color:var(--so-green);border-color:rgba(22,229,138,0.4);background:rgba(22,229,138,0.1);">
                    <div class="so-alert-left">
                        <div class="so-alert-title" style="color:var(--so-green);">No open findings recorded in current window</div>
                    </div>
                </div>`;
        }

        host.innerHTML = `
            <div class="so-head">
                <div class="so-title-wrap">
                    <span class="so-icon-badge" aria-hidden="true">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                            <polyline points="3 7 9 13 13 9 21 17"/><polyline points="16 17 21 17 21 12"/>
                        </svg>
                    </span>
                    <div style="min-width:0;">
                        <h1 class="so-title">Security overview</h1>
                        <div class="so-sub">${esc(targetText)} · Live SQLite data</div>
                    </div>
                </div>
                <div class="so-tabs" role="tablist" aria-label="Finding trend view">
                    <button type="button" class="so-tab${STATE.tab === 'open' ? ' is-active' : ''}" data-so-tab="open" role="tab" aria-selected="${STATE.tab === 'open'}">Open</button>
                    <button type="button" class="so-tab${STATE.tab === 'overdue' ? ' is-active' : ''}" data-so-tab="overdue" role="tab" aria-selected="${STATE.tab === 'overdue'}">Overdue</button>
                    <button type="button" class="so-tab${STATE.tab === 'fixed' ? ' is-active' : ''}" data-so-tab="fixed" role="tab" aria-selected="${STATE.tab === 'fixed'}">Fixed</button>
                </div>
            </div>

            <div class="so-body">
                <div class="so-kpi">
                    <span class="so-kpi-label">${kpiLabel}</span>
                    <div class="so-kpi-row">
                        <span class="so-kpi-val">${kpiVal}</span>
                        <span class="so-delta ${deltaCls}">${deltaArrow} ${Math.abs(delta)}</span>
                    </div>
                    <span class="so-kpi-sub">${esc(compText)}</span>
                </div>
                <div class="so-chart-wrap">
                    <div class="so-legend">
                        <span class="so-legend-item"><span class="so-legend-line"></span>Last 14d</span>
                        <span class="so-legend-item"><span class="so-legend-line prev"></span>Prior 14d</span>
                    </div>
                    ${buildChartSvg(series, STATE.replayIdx)}
                </div>
            </div>

            ${alertHtml}

            <div class="so-foot">
                <button type="button" class="so-replay-btn" id="soReplayBtn">
                    <span>${STATE.replayTimer ? `■ Replaying day ${Math.min(14, (STATE.replayIdx || 0) + 1)}/14` : '▷ Replay 14 days'}</span>
                </button>
                <div class="so-foot-right">
                    <button type="button" class="so-btn" id="soMapBtn">Asset map</button>
                    <button type="button" class="so-btn so-btn-primary" id="soReportBtn">View report ↗</button>
                </div>
            </div>
        `;

        host.querySelectorAll('[data-so-tab]').forEach(btn => {
            btn.addEventListener('click', () => {
                stopReplay();
                STATE.tab = btn.dataset.soTab;
                render();
            });
        });
        const replayBtn = host.querySelector('#soReplayBtn');
        if (replayBtn) replayBtn.addEventListener('click', toggleReplay);
        const revBtn = host.querySelector('#soReviewBtn');
        if (revBtn) revBtn.addEventListener('click', () => { if (typeof root.navToView === 'function') root.navToView('vulnerabilities'); });
        const mapBtn = host.querySelector('#soMapBtn');
        if (mapBtn) mapBtn.addEventListener('click', () => { if (typeof root.navToView === 'function') root.navToView('map'); });
        const repBtn = host.querySelector('#soReportBtn');
        if (repBtn) repBtn.addEventListener('click', () => { if (typeof root.navToView === 'function') root.navToView('reports'); });

        // Interactive hover tooltip across all 14 days
        const tip = host.querySelector('#soTooltip');
        const chartWrap = host.querySelector('.so-chart-wrap');
        if (tip && chartWrap) {
            host.querySelectorAll('.so-hit-band').forEach(band => {
                band.addEventListener('mouseenter', () => {
                    const i = Number(band.dataset.soIdx);
                    const pct = (i / Math.max(1, series.labels.length - 1)) * 78 + 14;
                    tip.style.left = `${pct}%`;
                    tip.innerHTML = `<strong>${esc(series.labels[i])}</strong> · Cur: <b>${series.cur[i]}</b> · Prior: ${series.prev[i]}`;
                    tip.classList.add('show');
                });
                band.addEventListener('mouseleave', () => tip.classList.remove('show'));
            });
        }
    }

    function stopReplay() {
        if (STATE.replayTimer) {
            clearInterval(STATE.replayTimer);
            STATE.replayTimer = null;
        }
        STATE.replayIdx = null;
    }

    function toggleReplay() {
        if (STATE.replayTimer) {
            stopReplay();
            render();
            return;
        }
        STATE.replayIdx = 0;
        render();
        STATE.replayTimer = setInterval(() => {
            if (STATE.replayIdx === null || STATE.replayIdx >= 13) {
                stopReplay();
                render();
                return;
            }
            STATE.replayIdx++;
            render();
        }, 180);
    }

    async function load() {
        try {
            const fetcher = typeof root.apiFetch === 'function' ? root.apiFetch : fetch;
            const res = await fetcher('/api/findings?limit=500');
            if (res && res.ok) {
                const data = await res.json();
                if (Array.isArray(data)) STATE.findings = data;
                else if (data && Array.isArray(data.findings)) STATE.findings = data.findings;
            }
        } catch (_e) { /* render honest empty state on network error */ }
        STATE.loaded = true;
        render();
    }

    function init() {
        if (!document.getElementById('snmkSecOverviewCard')) return;
        render();
        load();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        setTimeout(init, 60);
    }

    root.SNMKSecurityOverviewV63 = { init, load, render, buildSeries, _state: STATE };
})(typeof window !== 'undefined' ? window : globalThis);
