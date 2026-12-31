/* SNMK V7.5 — 3D Glass Icon System & Floating Pedestal Shield
 * Matches the approved SNMK V7.5 Combined visual design (zero external CDNs).
 */
(function (root) {
    'use strict';

    const STATUS_COLORS = {
        idle:        '#5AA2FF',
        pending:     '#6D8CB3',
        running:     '#28DFFF',
        passed:      '#24E1B1',
        warning:     '#FFB84D',
        failed:      '#FF526D',
        paused:      '#A68BFF',
        blocked:     '#FFB84D',
        skipped:     '#8BA3BE',
        cancelled:   '#8BA3BE',
        unavailable: '#7B90A8',
        stale:       '#E5A94C',
        all:         '#28DFFF',
    };

    const GLYPHS = {
        health_shield: '<path d="M12 2.5l7.5 3.4v5.7c0 4.9-3.2 9.1-7.5 10.4-4.3-1.3-7.5-5.5-7.5-10.4V5.9L12 2.5z"/><polyline points="7.5 12.2 9.9 12.2 11.2 9.2 13 15.2 14.4 11.4 16.5 12.2"/>',
        heartbeat:     '<polyline points="2.5 12 6.5 12 8.8 6.5 12 17.5 14.8 9.2 17 12 21.5 12"/>',
        fastapi:       '<polyline points="2.5 12 6.5 12 8.8 6.5 12 17.5 14.8 9.2 17 12 21.5 12"/>',
        api:           '<rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><line x1="8" y1="7" x2="8.01" y2="7"/><line x1="8" y1="17" x2="8.01" y2="17"/>',
        frontend:      '<rect x="3" y="4" width="18" height="16" rx="2.5"/><line x1="3" y1="8.8" x2="21" y2="8.8"/><circle cx="6.2" cy="6.4" r=".7"/><circle cx="8.8" cy="6.4" r=".7"/><path d="M7.5 13h4.5M7.5 16h9"/>',
        providers:     '<path d="M12 2v5M9 7h6v4a3 3 0 0 1-6 0V7zM12 14v7"/><line x1="9" y1="4" x2="9" y2="7"/><line x1="15" y1="4" x2="15" y2="7"/>',
        deps_map:      '<circle cx="5.5" cy="6.5" r="2.2"/><circle cx="18.5" cy="6.5" r="2.2"/><circle cx="12" cy="17.5" r="2.2"/><path d="M7.7 6.5h8.6M6.8 8.4l4.1 7.1M17.2 8.4l-4.1 7.1"/>',
        database:      '<ellipse cx="12" cy="6" rx="7.5" ry="2.8"/><path d="M4.5 6v6c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8V6"/><path d="M4.5 12v6c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8v-6"/>',
        ai:            '<rect x="6.5" y="6.5" width="11" height="11" rx="2.5"/><rect x="9.8" y="9.8" width="4.4" height="4.4" rx="1"/><path d="M9.5 3.2v3.3M14.5 3.2v3.3M9.5 17.5v3.3M14.5 17.5v3.3M3.2 9.5h3.3M3.2 14.5h3.3M17.5 9.5h3.3M17.5 14.5h3.3"/>',
        tools:         '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.1-3.1a5.4 5.4 0 0 1-7.2 7.2l-6.4 6.4a2 2 0 0 1-2.8-2.8l6.4-6.4a5.4 5.4 0 0 1 7.2-7.2l-3.3 2.9z"/>',
        map:           '<polygon points="3 6.2 9 3.5 15 6.2 21 3.5 21 17.8 15 20.5 9 17.8 3 20.5 3 6.2"/><line x1="9" y1="3.5" x2="9" y2="17.8"/><line x1="15" y1="6.2" x2="15" y2="20.5"/>',
        forensics:     '<circle cx="10.5" cy="10.5" r="6.2"/><line x1="15.2" y1="15.2" x2="20.5" y2="20.5"/><path d="M8.5 10.5h4M10.5 8.5v4"/>',
        malware:       '<path d="M12 2.5l7.5 3.4v5.7c0 4.9-3.2 9.1-7.5 10.4-4.3-1.3-7.5-5.5-7.5-10.4V5.9L12 2.5z"/><path d="M9 12l2 2 4-4"/>',
        integrity:     '<path d="M14 2.8H6.5a2 2 0 0 0-2 2v14.4a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8.2L14 2.8z"/><polyline points="14 2.8 14 8.2 19.5 8.2"/><polyline points="9 14.2 11.2 16.4 15.5 12"/>',
        security:      '<path d="M12 2.5l7.5 3.4v5.7c0 4.9-3.2 9.1-7.5 10.4-4.3-1.3-7.5-5.5-7.5-10.4V5.9L12 2.5z"/><polyline points="9 12 11 14 15 10"/>',
        workers:       '<circle cx="12" cy="12" r="3.4"/><path d="M12 2.8v2.8M12 18.4v2.8M4.9 4.9l2 2M17.1 17.1l2 2M2.8 12h2.8M18.4 12h2.8M4.9 19.1l2-2M17.1 6.9l2-2"/>',
        reports:       '<path d="M14 2.8H6.5a2 2 0 0 0-2 2v14.4a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8.2L14 2.8z"/><line x1="8.2" y1="12.5" x2="15.8" y2="12.5"/><line x1="8.2" y1="16.2" x2="13.2" y2="16.2"/>',
        deps:          '<rect x="4" y="4" width="6.5" height="6.5" rx="1.2"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.2"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.2"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.2"/>',
        perf:          '<path d="M4 16.5a8 8 0 1 1 16 0"/><line x1="12" y1="16" x2="16.2" y2="10.4"/><circle cx="12" cy="16" r="1.5"/>',
        passed:        '<circle cx="12" cy="12" r="8.5"/><polyline points="8.5 12.2 10.9 14.6 15.6 9.8"/>',
        warning:       '<path d="M12 3.5l8.8 15.6a1.1 1.1 0 0 1-.96 1.65H4.16a1.1 1.1 0 0 1-.96-1.65L12 3.5z"/><line x1="12" y1="9.5" x2="12" y2="13.8"/><circle cx="12" cy="17" r=".75"/>',
        failed:        '<circle cx="12" cy="12" r="8.5"/><line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/>',
        all_checks:    '<rect x="4.5" y="4.5" width="6" height="6" rx="1.2"/><rect x="13.5" y="4.5" width="6" height="6" rx="1.2"/><rect x="4.5" y="13.5" width="6" height="6" rx="1.2"/><rect x="13.5" y="13.5" width="6" height="6" rx="1.2"/>',
    };

    function escapeAttr(val) {
        return String(val || '').replace(/[&<>"']/g, function (ch) {
            return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch];
        });
    }

    function renderGlassIcon(key, opts) {
        const options = opts || {};
        const size = Number(options.size) || 34;
        const status = String(options.status || 'idle').toLowerCase();
        const shape = options.shape === 'orb' ? 'orb' : 'tile';
        const accent = options.accent || STATUS_COLORS[status] || STATUS_COLORS.idle;
        const glyph = GLYPHS[key] || GLYPHS.health_shield;
        const inner = Math.round(size * 0.52);
        const label = escapeAttr(options.label || key);
        const flashCls = options.flash ? ' hc-has-flash' : '';
        const styleAttr = `style="--hc-accent:${accent};width:${size}px;height:${size}px;${options.flashDelay ? `--hc-flash-delay:${options.flashDelay};` : ''}"`;

        return `<span class="hc-glass-icon hc-glass-${shape} hc-st-${escapeAttr(status)}${flashCls}" ${styleAttr} aria-hidden="true" title="${label}">
            <svg class="hc-glass-glyph" width="${inner}" height="${inner}" viewBox="0 0 24 24" fill="none" stroke="${accent}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${glyph}</svg>
            <span class="hc-glass-sweep"></span>
        </span>`;
    }

    function renderHeroShield(size) {
        const px = Number(size) || 44;
        return `<span class="hc-hero-shield hc-has-flash" style="width:${px}px;height:${px}px;" aria-hidden="true">
            <svg width="${Math.round(px * 0.6)}" height="${Math.round(px * 0.6)}" viewBox="0 0 24 24" fill="none" stroke="#28DFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 2.5l7.5 3.4v5.7c0 4.9-3.2 9.1-7.5 10.4-4.3-1.3-7.5-5.5-7.5-10.4V5.9L12 2.5z" fill="rgba(40,223,255,0.12)"/>
                <polyline points="7.5 12.2 9.9 12.2 11.2 9.2 13 15.2 14.4 11.4 16.5 12.2"/>
            </svg>
            <span class="hc-glass-sweep"></span>
        </span>`;
    }

    /* Realistic 3D Floating Shield on Layered Metallic Pedestal (matches SNMK V7.5 Combined reference) */
    let shieldSequence = 0;
    function renderFloatingShield(status, size) {
        const px = Number(size) || 148;
        const st = String(status || 'idle').toLowerCase();
        const accent = STATUS_COLORS[st] || STATUS_COLORS.all;
        const uid = 'hcfs' + (++shieldSequence).toString(36);
        return `<div class="hc-float-shield-wrap hc-st-${escapeAttr(st)}" role="button" tabindex="0" aria-label="Inspect 3D security shield status" title="Click to inspect 3D security shield">
            <div class="hc-float-shield hc-has-flash" style="width:${px}px;height:${Math.round(px * 0.94)}px;--hc-accent:${accent};">
                <svg width="${px}" height="${Math.round(px * 0.94)}" viewBox="0 0 180 168" fill="none">
                    <defs>
                        <linearGradient id="${uid}pedTop" x1="0" y1="0" x2="1" y2="1">
                            <stop offset="0%" stop-color="#35587B" stop-opacity="0.96"/>
                            <stop offset="50%" stop-color="#1A3552" stop-opacity="0.98"/>
                            <stop offset="100%" stop-color="#0D1E34" stop-opacity="0.99"/>
                        </linearGradient>
                        <linearGradient id="${uid}pedSide" x1="0" y1="0" x2="1" y2="0">
                            <stop offset="0%" stop-color="#132944"/>
                            <stop offset="50%" stop-color="#4B7AA6"/>
                            <stop offset="100%" stop-color="#0A1728"/>
                        </linearGradient>
                        <linearGradient id="${uid}frame" x1="0" y1="0" x2="1" y2="1">
                            <stop offset="0%" stop-color="#E6F8FF" stop-opacity="0.96"/>
                            <stop offset="40%" stop-color="#6DD5F7" stop-opacity="0.88"/>
                            <stop offset="100%" stop-color="#20466B" stop-opacity="0.96"/>
                        </linearGradient>
                        <linearGradient id="${uid}glass" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stop-color="#204770" stop-opacity="0.93"/>
                            <stop offset="55%" stop-color="#0C223D" stop-opacity="0.96"/>
                            <stop offset="100%" stop-color="#061224" stop-opacity="0.99"/>
                        </linearGradient>
                        <linearGradient id="${uid}gloss" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.34"/>
                            <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0"/>
                        </linearGradient>
                    </defs>
                    <!-- Layered isometric pedestal base -->
                    <polygon points="90,158 26,128 26,120 90,150 154,120 154,128" fill="url(#${uid}pedSide)" opacity="0.9"/>
                    <polygon points="90,150 26,120 90,92 154,120" fill="url(#${uid}pedTop)" stroke="#67B8E6" stroke-opacity="0.45" stroke-width="1.3"/>
                    <polygon points="90,141 40,118 90,97 140,118" fill="none" stroke="#85DCFF" stroke-opacity="0.35" stroke-width="1.1"/>
                    <ellipse cx="90" cy="116" rx="30" ry="11" fill="${accent}" fill-opacity="0.22"/>
                    <!-- Floating 3D metallic-bevelled glass shield -->
                    <g class="hc-shield-body">
                        <path d="M90 12L134 29V61C134 89 115.5 113.5 90 122.5C64.5 113.5 46 89 46 61V29L90 12Z" fill="url(#${uid}glass)" stroke="url(#${uid}frame)" stroke-width="3.2"/>
                        <path d="M90 19.5L127 33.8V60.5C127 84.5 111 105.5 90 113.5C69 105.5 53 84.5 53 60.5V33.8L90 19.5Z" fill="none" stroke="#84E3FF" stroke-opacity="0.42" stroke-width="1.3"/>
                        <path d="M90 21L124.5 34.5V51C109 45 71 45 55.5 51V34.5L90 21Z" fill="url(#${uid}gloss)"/>
                        <ellipse cx="90" cy="100" rx="22" ry="5" fill="${accent}" fill-opacity="0.28"/>
                        <!-- Glowing heartbeat pulse -->
                        <polyline points="62 63 75 63 81 47 89.5 81 97.5 55 103.5 63 118 63" stroke="${accent}" stroke-width="5.2" stroke-linecap="round" stroke-linejoin="round" opacity="0.45"/>
                        <polyline points="62 63 75 63 81 47 89.5 81 97.5 55 103.5 63 118 63" stroke="#F4FBFF" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
                    </g>
                </svg>
                <span class="hc-glass-sweep"></span>
            </div>
        </div>`;
    }

    function renderProviderLogo(providerId, category, label, state) {
        if (root.SNMKProviderIcons && typeof root.SNMKProviderIcons.renderProviderIconHtml === 'function') {
            return root.SNMKProviderIcons.renderProviderIconHtml(providerId, category, 30, label, state);
        }
        return renderGlassIcon('providers', { size: 30, status: state || 'idle', label: label });
    }

    root.SNMKHealthIcons = {
        STATUS_COLORS,
        renderGlassIcon,
        renderHeroShield,
        renderFloatingShield,
        renderProviderLogo,
    };
})(window);
