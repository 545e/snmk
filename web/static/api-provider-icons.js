/* SNMK V6.3 — Centralized Official Provider Icon Resolver
 * All brand SVGs are bundled locally under /static/assets/api-providers/
 * (MIT @lobehub/icons-static-svg + CC0 simple-icons). Zero external URLs at runtime.
 */
(function (root) {
    'use strict';

    const ICON_BASE = '/static/assets/api-providers/';

    // Official locally-bundled brand SVG assets
    const BRAND_SVG = {
        anthropic:       { file: 'anthropic.svg',  bg: 'linear-gradient(145deg,#2b1c15,#18100c)', accent: '#d97757', mono: true },
        gemini:          { file: 'gemini.svg',     bg: 'linear-gradient(145deg,#13233d,#0c1526)', accent: '#4285f4', mono: false },
        groq:            { file: 'groq.svg',       bg: 'linear-gradient(145deg,#2e1a12,#170e0a)', accent: '#f55036', mono: true },
        ollama:          { file: 'ollama.svg',     bg: 'linear-gradient(145deg,#1d2633,#0e141c)', accent: '#e2e8f0', mono: true },
        openai:          { file: 'openai.svg',     bg: 'linear-gradient(145deg,#102924,#081714)', accent: '#10a37f', mono: true },
        openrouter:      { file: 'openrouter.svg', bg: 'linear-gradient(145deg,#1f1c38,#110f21)', accent: '#a78bfa', mono: true },
        azure:           { file: 'azure.svg',      bg: 'linear-gradient(145deg,#0f2640,#081628)', accent: '#0089d6', mono: false },
        ms_sentinel:     { file: 'azure.svg',      bg: 'linear-gradient(145deg,#0f2640,#081628)', accent: '#00b4d8', mono: false },
        aws:             { file: 'aws.svg',        bg: 'linear-gradient(145deg,#2d2211,#171209)', accent: '#ff9900', mono: true },
        gcp:             { file: 'gcp.svg',        bg: 'linear-gradient(145deg,#14253a,#0c1624)', accent: '#4285f4', mono: true },
        google_safe_browsing: { file: 'google.svg', bg: 'linear-gradient(145deg,#14253a,#0c1624)', accent: '#34a853', mono: true },
        snyk:            { file: 'snyk.svg',       bg: 'linear-gradient(145deg,#211738,#120d21)', accent: '#8c5cf6', mono: true },
        slack:           { file: 'slack.svg',      bg: 'linear-gradient(145deg,#2a162c,#160b17)', accent: '#e01e5a', mono: true },
        cloudflare_status: { file: 'cloudflare.svg', bg: 'linear-gradient(145deg,#2d1f10,#181108)', accent: '#f38020', mono: true },
        github_status:   { file: 'github.svg',     bg: 'linear-gradient(145deg,#1e2530,#0f131a)', accent: '#f1f5f9', mono: true },
        elastic_security:{ file: 'elastic.svg',    bg: 'linear-gradient(145deg,#0e292b,#071618)', accent: '#00bfb3', mono: true },
        splunk:          { file: 'splunk.svg',     bg: 'linear-gradient(145deg,#132b1c,#09170e)', accent: '#65a637', mono: true },
        virustotal:      { file: 'virustotal.svg', bg: 'linear-gradient(145deg,#13223e,#0a1324)', accent: '#394eff', mono: true },
        owasp_zap:       { file: 'owasp.svg',      bg: 'linear-gradient(145deg,#132436,#0b1521)', accent: '#38bdf8', mono: true },
        defectdojo:      { file: 'owasp.svg',      bg: 'linear-gradient(145deg,#1c2338,#0e1220)', accent: '#818cf8', mono: true },
        hibp:            { file: 'hibp.svg',       bg: 'linear-gradient(145deg,#102836,#08151d)', accent: '#3a9dc8', mono: true },
    };

    // Alias mapping for variant IDs
    const ALIASES = {
        claude: 'anthropic',
        anthropic_claude: 'anthropic',
        google_gemini: 'gemini',
        groqcloud: 'groq',
        llama: 'ollama',
        local_ollama: 'ollama',
        microsoft_azure: 'azure',
        microsoft_sentinel: 'ms_sentinel',
        amazon_web_services: 'aws',
        google_cloud: 'gcp',
        cloudflare: 'cloudflare_status',
        github: 'github_status',
        elastic: 'elastic_security',
        haveibeenpwned: 'hibp',
        zap: 'owasp_zap',
    };

    // Crisp monochrome category glyphs (used only when no official brand SVG is bundled)
    const CATEGORY_META = {
        ai_provider:             { label: 'AI Model',          color: '#a78bfa', bg: 'linear-gradient(145deg,#21183c,#120d22)', glyph: '<path d="M12 2l2.4 5.2L20 9l-5.6 1.8L12 16l-2.4-5.2L4 9l5.6-1.8L12 2z"/><path d="M5 17l1 2.2L8 20l-2 .8L5 23l-1-2.2L2 20l2-.8L5 17z"/>' },
        threat_intel:            { label: 'Threat Intel',      color: '#38bdf8', bg: 'linear-gradient(145deg,#0f263c,#081523)', glyph: '<path d="M12 2l8 4v6c0 5-3.4 9.4-8 10-4.6-.6-8-5-8-10V6l8-4z"/><circle cx="12" cy="11" r="2.5"/>' },
        vulnerability_management:{ label: 'Vuln Mgmt',         color: '#f59e0b', bg: 'linear-gradient(145deg,#2c200d,#181107)', glyph: '<path d="M12 2l9 4v6c0 5.2-3.8 9.7-9 10-5.2-.3-9-4.8-9-10V6l9-4z"/><path d="M12 8v4m0 4h.01"/>' },
        siem_edr:                { label: 'SIEM / EDR',        color: '#22d3ee', bg: 'linear-gradient(145deg,#0d2730,#07161c)', glyph: '<circle cx="12" cy="12" r="9"/><path d="M12 12l4.5-4.5"/><circle cx="12" cy="12" r="2"/>' },
        ip_intelligence:         { label: 'Network & ISP',     color: '#34d399', bg: 'linear-gradient(145deg,#0d2922,#071713)', glyph: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18"/>' },
        network_security:        { label: 'Network Security',  color: '#2dd4bf', bg: 'linear-gradient(145deg,#0c2827,#071716)', glyph: '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.01M7 17h.01"/>' },
        web_security:            { label: 'Web Security',      color: '#60a5fa', bg: 'linear-gradient(145deg,#10233d,#081322)', glyph: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M8 14l2 2 4-4"/>' },
        code_security:           { label: 'Code Security',     color: '#c084fc', bg: 'linear-gradient(145deg,#23163b,#120b20)', glyph: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>' },
        cloud:                   { label: 'Cloud Security',    color: '#38bdf8', bg: 'linear-gradient(145deg,#0f263c,#081523)', glyph: '<path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/>' },
        notification:            { label: 'Notifications',     color: '#f472b6', bg: 'linear-gradient(145deg,#2b1423,#170a13)', glyph: '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>' },
        security_tooling:        { label: 'Service Health',    color: '#00e5ff', bg: 'linear-gradient(145deg,#0b2530,#06141a)', glyph: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>' },
    };

    const DEFAULT_CAT = { label: 'Integration', color: '#94a3b8', bg: 'linear-gradient(145deg,#1b2432,#0e141d)', glyph: '<rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>' };

    function resolveProviderIcon(providerId, category) {
        const raw = String(providerId || '').toLowerCase().trim();
        const canonical = ALIASES[raw] || raw;
        const brand = BRAND_SVG[canonical];
        if (brand) {
            return {
                kind: 'brand',
                canonicalId: canonical,
                src: ICON_BASE + brand.file,
                bg: brand.bg,
                accent: brand.accent,
                mono: brand.mono,
                source: 'official-local-svg',
            };
        }
        const cat = CATEGORY_META[String(category || '').toLowerCase()] || DEFAULT_CAT;
        return {
            kind: 'category-glyph',
            canonicalId: canonical || 'unknown',
            bg: cat.bg,
            accent: cat.color,
            glyph: cat.glyph,
            label: cat.label,
            source: 'category-fallback',
        };
    }

    function renderProviderIconHtml(providerId, category, size, label) {
        const info = resolveProviderIcon(providerId, category);
        const px = Number(size) || 34;
        const inner = Math.round(px * 0.56);
        const safeLabel = String(label || providerId || 'provider').replace(/[&<>"']/g, function (c) {
            return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
        });
        if (info.kind === 'brand') {
            const filterCls = info.mono ? ' v63-prov-icon-mono' : '';
            return `<span class="v63-prov-icon${filterCls}" style="width:${px}px;height:${px}px;background:${info.bg};--v63-icon-accent:${info.accent};" title="${safeLabel}">`
                + `<img src="${info.src}" alt="${safeLabel}" width="${inner}" height="${inner}" decoding="async" />`
                + `</span>`;
        }
        return `<span class="v63-prov-icon v63-prov-icon-glyph" style="width:${px}px;height:${px}px;background:${info.bg};--v63-icon-accent:${info.accent};" title="${safeLabel}">`
            + `<svg width="${inner}" height="${inner}" viewBox="0 0 24 24" fill="none" stroke="${info.accent}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${info.glyph}</svg>`
            + `</span>`;
    }

    const api = {
        ICON_BASE,
        BRAND_SVG,
        ALIASES,
        CATEGORY_META,
        resolveProviderIcon,
        renderProviderIconHtml,
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    }
    if (root) {
        root.SNMKProviderIcons = api;
    }
})(typeof window !== 'undefined' ? window : globalThis);
