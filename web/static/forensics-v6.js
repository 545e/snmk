/* SNMK V6.0 Independent Digital Forensics Workspace Controller */
(function () {
    'use strict';

    const state = {
        initialized: false,
        activeSubMode: 'all',
        selectedFile: null,
        lastResult: null,
        history: [],
        forensicState: 'READY',
        abortController: null,
    };

    const SUBMODE_MAP = {
        'forensics': 'all',
        'forensics_image': 'image',
        'forensics_video': 'video',
        'forensics_audio': 'audio',
        'forensics_document': 'document',
        'forensics_email': 'email',
        'forensics_pcap': 'pcap',
        'forensics_evidence': 'evidence',
        'forensics_archive': 'archive',
        'forensics_logs': 'logs',
        'forensics_reports': 'reports',
    };

    function esc(v) {
        return String(v == null ? '' : v)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function setForensicState(st) {
        state.forensicState = st || 'READY';
        const ws = document.getElementById('snmk-forensics-workspace');
        if (ws) ws.setAttribute('data-forensic-state', state.forensicState);
        const badge = document.getElementById('forStateBadge');
        if (badge) badge.textContent = state.forensicState;
    }

    function setSubMode(mode) {
        state.activeSubMode = mode || 'all';
        document.querySelectorAll('#snmk-forensics-workspace .for-tab-btn').forEach(b => {
            b.classList.toggle('active', b.dataset.forTab === state.activeSubMode);
        });
        if (state.activeSubMode === 'pcap') {
            const note = document.getElementById('forModeHint');
            if (note) note.innerHTML = 'PCAP Forensics mode active. <button type="button" class="btn btn-xs btn-secondary" onclick="navToView(\'pcap_analyzer\')">Open Full PCAP Analyzer</button>';
        } else if (state.activeSubMode === 'evidence') {
            const note = document.getElementById('forModeHint');
            if (note) note.innerHTML = 'Evidence Management mode active. <button type="button" class="btn btn-xs btn-secondary" onclick="navToView(\'evidence\')">Open Full Evidence Ledger</button>';
        } else {
            const note = document.getElementById('forModeHint');
            if (note) note.textContent = `Active module: ${state.activeSubMode.toUpperCase()} — Static non-executing metadata inspection.`;
        }
    }

    async function refreshStats() {
        try {
            const r = await fetch('/api/metadata/history?limit=25');
            if (r.ok) {
                const d = await r.json();
                state.history = d.items || d.analyses || [];
            }
        } catch (_) {}
        const fe = document.getElementById('forKpiFiles');
        if (fe) fe.textContent = String(state.history.length);
        renderHistory();
    }

    function renderHistory() {
        const tbody = document.getElementById('forHistoryBody');
        if (!tbody) return;
        if (!state.history.length) {
            tbody.innerHTML = '<tr><td colspan="5" style="color:#8297B2;">No forensic examinations recorded in this session yet.</td></tr>';
            return;
        }
        tbody.innerHTML = state.history.slice(0, 10).map(item => `
            <tr>
                <td><code>${esc(item.filename || item.target || 'file')}</code></td>
                <td>${esc(item.file_type || item.mime_type || 'unknown')}</td>
                <td><code>${esc((item.sha256 || '').slice(0, 16))}…</code></td>
                <td>${esc(item.has_gps ? 'GPS Present' : 'No GPS')}</td>
                <td>${esc((item.created_at || '').slice(0, 19))}</td>
            </tr>
        `).join('');
    }

    function renderResult() {
        const box = document.getElementById('forResultPanel');
        if (!box) return;
        const r = state.lastResult;
        if (!r) {
            box.innerHTML = `
                <div style="font-weight:700;font-size:14px;margin-bottom:6px;">Examination Details (<span id="forStateBadge">${esc(state.forensicState)}</span>)</div>
                <div style="font-size:12.5px;color:#A8BCD4;">Upload an authorized file to inspect EXIF, document properties, media streams, or integrity hashes. Completed metadata inspection is separate from malware verdicts.</div>
            `;
            return;
        }
        const gps = r.gps || (r.location && r.location.lat != null ? r.location : null);
        const gpsHtml = gps && (gps.lat != null || gps.latitude != null)
            ? `<div style="margin-top:8px;padding:8px;border-radius:8px;background:rgba(23,223,137,0.12);border:1px solid #17DF89;font-size:12px;">
                 <strong>Location metadata available:</strong> ${esc(gps.lat ?? gps.latitude)}, ${esc(gps.lon ?? gps.lng ?? gps.longitude)}
                 <div style="margin-top:6px;"><button type="button" class="btn btn-xs btn-primary" onclick="window._forViewOnMap(${Number(gps.lat ?? gps.latitude)}, ${Number(gps.lon ?? gps.lng ?? gps.longitude)})">View on MAP</button></div>
               </div>`
            : `<div style="margin-top:8px;font-size:12px;color:#8297B2;">No embedded location metadata available.</div>`;

        const metaEntries = Object.entries(r.metadata || r.exif || {}).slice(0, 12);
        box.innerHTML = `
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                <strong style="font-size:14px;">${esc(r.filename || 'Examined File')}</strong>
                <span id="forStateBadge" style="font-size:11px;font-weight:700;color:#00DFFF;">${esc(state.forensicState)}</span>
            </div>
            <div style="font-size:12px;color:#A8BCD4;line-height:1.6;">
                <div><strong>Type:</strong> ${esc(r.mime_type || r.file_type || 'Unknown')}</div>
                <div><strong>Size:</strong> ${esc(r.file_size || 0)} bytes</div>
                <div><strong>SHA-256:</strong> <code>${esc(r.sha256 || 'N/A')}</code></div>
            </div>
            ${gpsHtml}
            <div style="margin-top:10px;display:flex;flex-wrap:wrap;gap:6px;">
                <button type="button" class="btn btn-xs btn-secondary" onclick="window._forOpenInMalware()">Open in Malware Analysis</button>
                <button type="button" class="btn btn-xs btn-secondary" onclick="window._forExportJson()">Export JSON</button>
            </div>
            ${metaEntries.length ? `<table class="for-table" style="margin-top:10px;"><tbody>${metaEntries.map(([k, v]) => `<tr><td>${esc(k)}</td><td><code>${esc(String(v).slice(0, 80))}</code></td></tr>`).join('')}</tbody></table>` : ''}
        `;
    }

    async function runExamination() {
        if (!state.selectedFile) return;
        setForensicState('EXAMINING');
        state.abortController = new AbortController();
        try {
            const fd = new FormData();
            fd.append('file', state.selectedFile);
            let data = null;
            const isImg = /\.(jpg|jpeg|png|webp|gif|bmp|tif|tiff)$/i.test(state.selectedFile.name || '');
            if (isImg) {
                const upRes = await fetch('/api/metadata/upload', {
                    method: 'POST',
                    body: fd,
                    signal: state.abortController.signal,
                });
                const upData = await upRes.json();
                if (!upRes.ok) throw new Error(upData.detail || `Upload HTTP ${upRes.status}`);
                const aid = upData.analysis_id || upData.id;
                data = upData;
                if (aid) {
                    const anRes = await fetch(`/api/metadata/analyze/${encodeURIComponent(aid)}`, {
                        method: 'POST',
                        signal: state.abortController.signal,
                    });
                    const anData = await anRes.json();
                    if (!anRes.ok) throw new Error(anData.detail || `Analyze HTTP ${anRes.status}`);
                    const fi = anData.file_info || upData.file_info || {};
                    data = {
                        ...anData,
                        filename: fi.original_filename || state.selectedFile.name,
                        mime_type: fi.mime_type || fi.format || 'image',
                        file_size: fi.size_bytes || state.selectedFile.size,
                        sha256: fi.sha256 || '',
                        gps: anData.gps || anData.location || null,
                        metadata: anData.exif || anData.metadata || fi,
                    };
                }
            } else {
                fd.append('skip_external', 'true');
                const mRes = await fetch('/api/malware/analyze/file', {
                    method: 'POST',
                    body: fd,
                    signal: state.abortController.signal,
                });
                const mData = await mRes.json();
                if (!mRes.ok) throw new Error(mData.detail || `Inspect HTTP ${mRes.status}`);
                data = {
                    filename: state.selectedFile.name,
                    mime_type: mData.metadata?.magic?.mime_type || 'application/octet-stream',
                    file_size: mData.file_size || state.selectedFile.size,
                    sha256: mData.target_hash_sha256 || '',
                    gps: null,
                    metadata: mData.metadata?.pdf || mData.metadata?.archive || mData.metadata?.pe || mData.metadata?.magic || {},
                };
            }
            state.lastResult = data;
            state.history.unshift({
                filename: state.selectedFile.name,
                file_type: data.mime_type || data.file_type || 'unknown',
                sha256: data.sha256 || '',
                has_gps: Boolean(data.gps && data.gps.lat != null),
                created_at: new Date().toISOString(),
            });
            setForensicState('COMPLETED');
            renderResult();
            await refreshStats();
        } catch (err) {
            if (err.name === 'AbortError') setForensicState('CANCELLED');
            else {
                setForensicState('FAILED');
                if (typeof showToast === 'function') showToast(`Forensic examination error: ${err.message}`, 'error');
            }
        } finally {
            state.abortController = null;
        }
    }

    window._forViewOnMap = function (lat, lon) {
        sessionStorage.setItem('snmk_forensic_return', '1');
        sessionStorage.setItem('snmk_forensic_coords', JSON.stringify({ lat, lon, source: 'Embedded File Metadata' }));
        navToView('map');
    };

    window._forOpenInMalware = function () {
        navToView('malware_analysis');
    };

    window._forExportJson = function () {
        if (!state.lastResult) return;
        const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `snmk-forensics-${Date.now()}.json`;
        a.click();
        URL.revokeObjectURL(url);
    };

    function bindEvents() {
        document.querySelectorAll('#snmk-forensics-workspace .for-tab-btn').forEach(btn => {
            btn.addEventListener('click', () => setSubMode(btn.dataset.forTab));
        });
        const dz = document.getElementById('forDropzone');
        const fi = document.getElementById('forFileInput');
        const br = document.getElementById('forBrowseBtn');
        if (br && fi) br.addEventListener('click', (e) => { e.stopPropagation(); fi.click(); });
        if (dz && fi) {
            dz.addEventListener('click', () => fi.click());
            dz.addEventListener('dragover', (e) => e.preventDefault());
            dz.addEventListener('drop', (e) => {
                e.preventDefault();
                if (e.dataTransfer?.files?.length) {
                    state.selectedFile = e.dataTransfer.files[0];
                    document.getElementById('forSelectedName').textContent = `${state.selectedFile.name} (${state.selectedFile.size} bytes)`;
                    setForensicState('FILE_SELECTED');
                }
            });
            fi.addEventListener('change', () => {
                if (fi.files?.length) {
                    state.selectedFile = fi.files[0];
                    document.getElementById('forSelectedName').textContent = `${state.selectedFile.name} (${state.selectedFile.size} bytes)`;
                    setForensicState('FILE_SELECTED');
                }
            });
        }
        document.getElementById('forExamineBtn')?.addEventListener('click', runExamination);
        document.getElementById('forCancelBtn')?.addEventListener('click', () => {
            if (state.abortController) state.abortController.abort();
            setForensicState('CANCELLED');
        });
        document.getElementById('forClearBtn')?.addEventListener('click', () => {
            state.selectedFile = null;
            state.lastResult = null;
            if (fi) fi.value = '';
            document.getElementById('forSelectedName').textContent = 'No file selected.';
            setForensicState('READY');
            renderResult();
        });
    }

    function initForensicsWorkspace(routeKey) {
        if (!document.getElementById('snmk-forensics-workspace')) return;
        if (!state.initialized) {
            bindEvents();
            state.initialized = true;
        }
        const sub = SUBMODE_MAP[routeKey] || 'all';
        setSubMode(sub);
        renderResult();
        refreshStats();
    }

    window.initForensicsWorkspace = initForensicsWorkspace;
})();
