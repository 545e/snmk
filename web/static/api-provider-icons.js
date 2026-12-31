/* SNMK V7.3 — Premium 3D Glass Provider Icon Resolver
 * All brand SVGs are bundled locally under /static/assets/api-providers/
 * (MIT @lobehub/icons-static-svg + CC0 simple-icons). Zero external URLs at runtime.
 * Glass material per approved SNMK-Glass.html reference.
 */

(function (root) {
    'use strict';

    const ICON_BASE = '/static/assets/api-providers/';

    // Official locally-bundled brand SVG assets
    const BRAND_SVG = {
        anthropic:       { file: 'anthropic.svg',  bg: 'linear-gradient(145deg,#2b1c15,#18100c)', accent: '#d97757', mono: true, glass: '#203245' },
        gemini:          { file: 'gemini.svg',     bg: 'linear-gradient(145deg,#13233d,#0c1526)', accent: '#4285f4', mono: false, glass: '#0A1625' },
        groq:            { file: 'groq.svg',       bg: 'linear-gradient(145deg,#2e1a12,#170e0a)', accent: '#f55036', mono: true, glass: '#0A1625' },
        ollama:          { file: 'ollama.svg',     bg: 'linear-gradient(145deg,#1d2633,#0e141c)', accent: '#e2e8f0', mono: true, glass: '#0A1625' },
        openai:          { file: 'openai.svg',     bg: 'linear-gradient(145deg,#102924,#081714)', accent: '#10a37f', mono: true, glass: '#203245' },
        openrouter:      { file: 'openrouter.svg', bg: 'linear-gradient(145deg,#1f1c38,#110f21)', accent: '#a78bfa', mono: true, glass: '#0A1625' },
        azure:           { file: 'azure.svg',      bg: 'linear-gradient(145deg,#0f2640,#081628)', accent: '#0089d6', mono: false, glass: '#203245' },
        ms_sentinel:     { file: 'azure.svg',      bg: 'linear-gradient(145deg,#0f2640,#081628)', accent: '#00b4d8', mono: false, glass: '#203245' },
        aws:             { file: 'aws.svg',        bg: 'linear-gradient(145deg,#2d2211,#171209)', accent: '#ff9900', mono: true, glass: '#203245' },
        gcp:             { file: 'gcp.svg',        bg: 'linear-gradient(145deg,#14253a,#0c1624)', accent: '#4285f4', mono: true, glass: '#0A1625' },
        google_safe_browsing: { file: 'google.svg', bg: 'linear-gradient(145deg,#14253a,#0c1624)', accent: '#34a853', mono: true, glass: '#0A1625' },
        snyk:            { file: 'snyk.svg',       bg: 'linear-gradient(145deg,#211738,#120d21)', accent: '#8c5cf6', mono: true, glass: '#0A1625' },
        slack:           { file: 'slack.svg',      bg: 'linear-gradient(145deg,#2a162c,#160b17)', accent: '#e01e5a', mono: true, glass: '#203245' },
        cloudflare_status: { file: 'cloudflare.svg', bg: 'linear-gradient(145deg,#2d1f10,#181108)', accent: '#f38020', mono: true, glass: '#0A1625' },
        github_status:   { file: 'github.svg',     bg: 'linear-gradient(145deg,#1e2530,#0f131a)', accent: '#f1f5f9', mono: true, glass: '#0A1625' },
        elastic_security:{ file: 'elastic.svg',    bg: 'linear-gradient(145deg,#0e292b,#071618)', accent: '#00bfb3', mono: true, glass: '#0A1625' },
        splunk:          { file: 'splunk.svg',     bg: 'linear-gradient(145deg,#132b1c,#09170e)', accent: '#65a637', mono: true, glass: '#0A1625' },
        virustotal:      { file: 'virustotal.svg', bg: 'linear-gradient(145deg,#13223e,#0a1324)', accent: '#394eff', mono: true, glass: '#0A1625' },
        owasp_zap:       { file: 'owasp.svg',      bg: 'linear-gradient(145deg,#132436,#0b1521)', accent: '#38bdf8', mono: true, glass: '#0A1625' },
        defectdojo:      { file: 'owasp.svg',      bg: 'linear-gradient(145deg,#1c2338,#0e1220)', accent: '#818cf8', mono: true, glass: '#0A1625' },
        hibp:            { file: 'hibp.svg',       bg: 'linear-gradient(145deg,#102836,#08151d)', accent: '#3a9dc8', mono: true, glass: '#0A1625' },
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

    // Premium 3D glass container values per SNMK-Glass.html approved palette
    // Container: 29-34px slot depending on existing table layout
    // Inner logo: ~64-70% of container dimensions
    // Corner radius: 7-9px
    // Glass background layering: deep translucent navy with inner highlight and outer shadow
    // Upper edge: subtle white reflection (via ::before pseudo with gradient)
    // Lower edge: dark metallic bevel (via ::after pseudo)
    // Border: thin translucent blue-grey outline
    // Depth: subtle inner highlights and external shadow
    // Bottom illumination: provider-specific restrained glow

    const GLASS_SPEC = {
        containerSize: 34,              // px - fits existing table slot
        innerRatio: 0.62,               // 62% of container = logo size
        cornerRadius: 8,                // px
        glassTopColor: '#203245',       // upper surface
        glassBottomColor: '#08101D',    // lower surface
        glassBorderColor: '#374D65',    // outline
        glassGlowColor: '#52E3FF',      // primary cyan glow
        reflectionSlide: '0 2px 0 1px rgba(255,255,255,0.15)', // upper edge highlight
        shadow: '0 4px 12px rgba(0,0,0,0.4)', // external shadow
        insetHighlight: 'inset 0 2px 4px rgba(255,255,255,0.1)', // inner top highlight
        bottomGlow: null,               // set per-provider if needed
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
                glass: brand.glass,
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

    function renderProviderIconHtml(providerId, category, size, label, connectionState) {
        const info = resolveProviderIcon(providerId, category);
        const px = Number(size) || 34;
        const inner = Math.round(px * GLASS_SPEC.innerRatio);
        const safeLabel = String(label || providerId || 'provider').replace(/[&<>"']/g, function (c) {
            return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
        });

        if (info.kind === 'brand') {
            // Build glass container style with approved 3D glass material
            const glassBg = info.glass || GLASS_SPEC.glassBottomColor;
            const accent = info.accent;
            const monoClass = info.mono ? ' v73-prov-icon-mono' : '';

            // Determine connection-state-based glow/animation class
            let stateClass = '';
            if (connectionState) {
                switch (connectionState) {
                    case 'verified': stateClass = ' v73-verified'; break;
                    case 'checking': stateClass = ' v73-checking'; break;
                    case 'degraded': stateClass = ' v73-degraded'; break;
                    case 'auth_failed': stateClass = ' v73-auth-failed'; break;
                    case 'unverified': stateClass = ' v73-unverified'; break;
                    case 'not_configured': stateClass = ' v73-not-configured'; break;
                    case 'disabled': stateClass = ' v73-disabled'; break;
                }
            }

            return `<span class="v73-prov-icon${monoClass}${stateClass}" style="
                width:${px}px;height:${px}px;
                background:${glassBg};
                border-radius:${GLASS_SPEC.cornerRadius}px;
                border:1px solid ${GLASS_SPEC.glassBorderColor};
                box-shadow:${GLASS_SPEC.shadow};
                ${GLASS_SPEC.insetHighlight}
                --v73-icon-accent:${accent};
                position:relative;">
                <img src="${info.src}" alt="${safeLabel}" width="${inner}" height="${inner}" decoding="async" style="
                    width:${inner}px;height:${inner}px;
                    object-fit:contain;filter:drop-shadow(0 2px 4px rgba(0,0,0,0.3));
                    margin:${Math.round((px - inner) / 2)}px 0;">
                ${stateClass ? `<span class="v73-state-indicator" style="
                    position:absolute;right:6px;top:6px;width:8px;height:8px;border-radius:50%;
                    background:${info.accent};opacity:0;transition:opacity .2s;"></span>` : ''}
                <span class="v73-reflection" style="
                    position:absolute;inset:0;
                    pointer-events:none;
                    background:linear-gradient(to bottom, rgba(255,255,255,0.08) 0%, transparent 70%);
                    opacity:0;transition:opacity .3s;">
                </span>
            </span>`;
        }
        return `<span class="v73-prov-icon-glyph${info.kind !== 'brand' ? '' : ''}" style="
            width:${px}px;height:${px}px;
            background:${info.bg};
            border-radius:${GLASS_SPEC.cornerRadius}px;
            border:1px solid ${GLASS_SPEC.glassBorderColor};
            box-shadow:${GLASS_SPEC.shadow};
            ${GLASS_SPEC.insetHighlight};
            --v73-icon-accent:${info.accent};
            position:relative;">
            <svg width="${inner}" height="${inner}" viewBox="0 0 24 24" fill="none" stroke="${info.accent}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                ${info.glyph}
            </svg>
            <span class="v73-reflection" style="
                position:absolute;inset:0;
                pointer-events:none;
                background:linear-gradient(to bottom, rgba(255,255,255,0.08) 0%, transparent 70%);
                opacity:0;transition:opacity .3s;">
            </span>
        </span>`;
    }

    // Animation state tracking for connection-state transitions
    const iconAnims = new WeakMap();

    function startConnectionAnimation(iconEl, state) {
        if (!iconEl) return;
        const stateClasses = {
            checking: 'v73-checking-glow',
            verified: 'v73-verified-glow',
            degraded: 'v73-degraded-glow',
            auth_failed: 'v73-failed-glow',
            unverified: 'v73-muted-glow',
            not_configured: '',
            disabled: 'v73-muted',
        };
        const cls = stateClasses[state] || '';
        if (cls) {
            iconEl.classList.add(cls);
            // Auto-remove after animation duration
            setTimeout(() => {
                iconEl.classList.remove(cls);
            }, 1200);
        }
    }

    function startHoverAnimation(iconEl) {
        if (!iconEl) return;
        iconEl.style.transform = 'translateY(-2px) perspective(80px) rotateX(3deg)';
        iconEl.style.boxShadow = '0 8px 20px rgba(0,0,0,0.5), inset 0 2px 4px rgba(255,255,255,0.2)';
        // Trigger reflection sweep
        const refl = iconEl.querySelector('.v73-reflection');
        if (refl) {
            refl.style.transition = 'opacity 0s';
            refl.style.opacity = '0.4';
            setTimeout(() => {
                refl.style.opacity = '0';
            }, 750);
        }
    }

    function stopHoverAnimation(iconEl) {
        if (!iconEl) return;
        iconEl.style.transform = '';
        iconEl.style.boxShadow = '';
    }

    const api = {
        ICON_BASE,
        BRAND_SVG,
        ALIASES,
        CATEGORY_META,
        DEFAULT_CAT,
        resolveProviderIcon,
        renderProviderIconHtml,
        startConnectionAnimation,
        startHoverAnimation,
        stopHoverAnimation,
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    }
    if (root) {
        root.SNMKProviderIconsV73 = api;
        // Backward compatibility with existing consumers expecting SNMKProviderIcons
        root.SNMKProviderIcons = api;
    }
})(typeof window !== 'undefined' ? window : globalThis);