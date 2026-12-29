/* ============================================================================
 * SNMK V6.2.1 — Premium 3D Glass & Metallic AI Model Icon Resolver
 * Strictly distinguishes MODEL FAMILY from HOSTING PROVIDER.
 * Zero external URLs, zero emojis, unique SVG gradient/filter IDs per card.
 * ============================================================================ */
(function () {
  'use strict';

  let _uid = 0;

  function render3DBevel(opts) {
    const id = 'ami' + (++_uid);
    const { topBg, botBg, rimColor, glowColor, inner } = opts;
    return (
      '<svg class="am-icon-svg" viewBox="0 0 48 48" width="42" height="42" aria-hidden="true">' +
      '<defs>' +
      `<linearGradient id="${id}_bg" x1="0%" y1="0%" x2="100%" y2="100%">` +
      `<stop offset="0%" stop-color="${topBg}"/>` +
      `<stop offset="100%" stop-color="${botBg}"/>` +
      '</linearGradient>' +
      `<linearGradient id="${id}_sheen" x1="0%" y1="0%" x2="0%" y2="100%">` +
      '<stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.22"/>' +
      '<stop offset="45%" stop-color="#FFFFFF" stop-opacity="0.04"/>' +
      '<stop offset="100%" stop-color="#FFFFFF" stop-opacity="0"/>' +
      '</linearGradient>' +
      `<radialGradient id="${id}_glow" cx="50%" cy="48%" r="48%">` +
      `<stop offset="0%" stop-color="${glowColor}" stop-opacity="0.34"/>` +
      `<stop offset="100%" stop-color="${glowColor}" stop-opacity="0"/>` +
      '</radialGradient>' +
      `<linearGradient id="${id}_rim" x1="0%" y1="0%" x2="100%" y2="100%">` +
      `<stop offset="0%" stop-color="${rimColor}" stop-opacity="0.88"/>` +
      `<stop offset="50%" stop-color="${rimColor}" stop-opacity="0.25"/>` +
      `<stop offset="100%" stop-color="${rimColor}" stop-opacity="0.68"/>` +
      '</linearGradient>' +
      '</defs>' +
      // Outer metallic bevel shadow
      `<rect x="2" y="3" width="44" height="44" rx="13" fill="rgba(0,0,0,0.45)"/>` +
      // Main 3D body
      `<rect x="2" y="2" width="44" height="44" rx="13" fill="url(#${id}_bg)" stroke="url(#${id}_rim)" stroke-width="1.4"/>` +
      // Inner recessed face
      `<rect x="4" y="4" width="40" height="40" rx="10.5" fill="url(#${id}_glow)"/>` +
      // Top specular glass highlight
      `<path d="M5 14C5 8.5 8.5 5 14 5h20c5.5 0 9 3.5 9 9v7C35 23 13 23 5 21V14z" fill="url(#${id}_sheen)"/>` +
      // Brand glyph
      inner(id) +
      '</svg>'
    );
  }

  const FACTORY = {
    openai: {
      family: 'OpenAI',
      make: () => render3DBevel({
        topBg: '#0b3d30', botBg: '#041712', rimColor: '#10E89D', glowColor: '#00E6A0',
        inner: (id) =>
          `<defs><linearGradient id="${id}_g" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#6ee7b7"/><stop offset="100%" stop-color="#00d68f"/></linearGradient></defs>` +
          `<g transform="translate(24,24)" fill="none" stroke="url(#${id}_g)" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">` +
          '<path d="M0-10.5a5.2 5.2 0 0 1 9 2.4l-5.8 3.35"/>' +
          '<path d="M9.1-5.25a5.2 5.2 0 0 1-2.4 9L.9 .4"/>' +
          '<path d="M9.1 5.25a5.2 5.2 0 0 1-9 2.4V1.0"/>' +
          '<path d="M0 10.5a5.2 5.2 0 0 1-9-2.4l5.8-3.35"/>' +
          '<path d="M-9.1 5.25a5.2 5.2 0 0 1 2.4-9l5.8 3.35"/>' +
          '<path d="M-9.1-5.25a5.2 5.2 0 0 1 9-2.4v6.65"/>' +
          '<circle cx="0" cy="0" r="3.1" fill="#041712"/>' +
          '</g>'
      }),
    },
    openai_safeguard: {
      family: 'OpenAI Safeguard',
      make: () => render3DBevel({
        topBg: '#084031', botBg: '#031510', rimColor: '#00E6A0', glowColor: '#10B981',
        inner: (id) =>
          `<defs><linearGradient id="${id}_s" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#6ee7b7"/><stop offset="100%" stop-color="#059669"/></linearGradient></defs>` +
          `<path d="M24 10.5l11 4.2v8.2c0 6.8-4.7 11.7-11 14.3-6.3-2.6-11-7.5-11-14.3v-8.2l11-4.2z" fill="rgba(0,230,160,0.16)" stroke="url(#${id}_s)" stroke-width="2.1" stroke-linejoin="round"/>` +
          '<path d="M19.2 24.2l3.3 3.4 6.5-7" fill="none" stroke="#a7f3d0" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>'
      }),
    },
    claude: {
      family: 'Anthropic Claude',
      make: () => render3DBevel({
        topBg: '#422218', botBg: '#1c0d09', rimColor: '#F59E72', glowColor: '#EA580C',
        inner: (id) =>
          `<defs><linearGradient id="${id}_c" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#fed7aa"/><stop offset="100%" stop-color="#d97757"/></linearGradient></defs>` +
          `<g transform="translate(24,24)" stroke="url(#${id}_c)" stroke-width="2.4" stroke-linecap="round">` +
          '<line x1="0" y1="-11.5" x2="0" y2="11.5"/>' +
          '<line x1="-11.5" y1="0" x2="11.5" y2="0"/>' +
          '<line x1="-8.2" y1="-8.2" x2="8.2" y2="8.2"/>' +
          '<line x1="8.2" y1="-8.2" x2="-8.2" y2="8.2"/>' +
          '<line x1="-4.4" y1="-10.6" x2="4.4" y2="10.6" stroke-width="1.6" opacity="0.8"/>' +
          '<line x1="4.4" y1="-10.6" x2="-4.4" y2="10.6" stroke-width="1.6" opacity="0.8"/>' +
          '<circle cx="0" cy="0" r="3.4" fill="#ffedd5" stroke="none"/>' +
          '</g>'
      }),
    },
    gemini: {
      family: 'Google Gemini',
      make: () => render3DBevel({
        topBg: '#1b2754', botBg: '#0b1026', rimColor: '#818CF8', glowColor: '#6366F1',
        inner: (id) =>
          `<defs><linearGradient id="${id}_gm" x1="15%" y1="10%" x2="85%" y2="90%">` +
          '<stop offset="0%" stop-color="#38BDF8"/>' +
          '<stop offset="50%" stop-color="#818CF8"/>' +
          '<stop offset="100%" stop-color="#E879F9"/>' +
          '</linearGradient></defs>' +
          `<path d="M24 9.5c1.1 8.1 6.4 13.4 14.5 14.5-8.1 1.1-13.4 6.4-14.5 14.5-1.1-8.1-6.4-13.4-14.5-14.5 8.1-1.1 13.4-6.4 14.5-14.5z" fill="url(#${id}_gm)"/>`
      }),
    },
    groq: {
      family: 'Groq',
      make: () => render3DBevel({
        topBg: '#421e0d', botBg: '#1a0c06', rimColor: '#FB923C', glowColor: '#F97316',
        inner: (id) =>
          `<defs><linearGradient id="${id}_gq" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#fdba74"/><stop offset="100%" stop-color="#f55036"/></linearGradient></defs>` +
          `<path d="M24 12.5a11.5 11.5 0 1 0 11.5 11.5v-2.2H24v4.4h6.8a7.1 7.1 0 1 1-2.6-7.7l3.1-3.1A11.4 11.4 0 0 0 24 12.5z" fill="url(#${id}_gq)"/>`
      }),
    },
    llama: {
      family: 'Meta Llama',
      make: () => render3DBevel({
        topBg: '#112c59', botBg: '#07142b', rimColor: '#60A5FA', glowColor: '#3B82F6',
        inner: (id) =>
          `<defs><linearGradient id="${id}_lm" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#93c5fd"/><stop offset="100%" stop-color="#2563eb"/></linearGradient></defs>` +
          `<path d="M15.8 29c-3.1 0-5.1-2.1-5.1-5.2s2-5.4 5.1-5.4c3.4 0 5.9 5.3 8.2 5.3s4.8-5.3 8.2-5.3c3.1 0 5.1 2.3 5.1 5.4s-2 5.2-5.1 5.2c-3.4 0-5.9-5.3-8.2-5.3s-4.8 5.3-8.2 5.3z" fill="none" stroke="url(#${id}_lm)" stroke-width="2.7" stroke-linejoin="round"/>`
      }),
    },
    llama_guard: {
      family: 'Llama Prompt Guard',
      make: () => render3DBevel({
        topBg: '#321854', botBg: '#130924', rimColor: '#C084FC', glowColor: '#A855F7',
        inner: (id) =>
          `<defs><linearGradient id="${id}_lg" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#e9d5ff"/><stop offset="100%" stop-color="#9333ea"/></linearGradient></defs>` +
          `<path d="M24 10.5l11 4.2v8.2c0 6.8-4.7 11.7-11 14.3-6.3-2.6-11-7.5-11-14.3v-8.2l11-4.2z" fill="rgba(168,85,247,0.22)" stroke="url(#${id}_lg)" stroke-width="2.1" stroke-linejoin="round"/>` +
          '<rect x="20" y="22.5" width="8" height="6.2" rx="1.6" fill="#e9d5ff"/>' +
          '<path d="M21.6 22.5v-2a2.4 2.4 0 0 1 4.8 0v2" fill="none" stroke="#e9d5ff" stroke-width="1.9" stroke-linecap="round"/>'
      }),
    },
    ollama: {
      family: 'Ollama',
      make: () => render3DBevel({
        topBg: '#18334d', botBg: '#091522', rimColor: '#7DD3FC', glowColor: '#38BDF8',
        inner: () =>
          '<g fill="none" stroke="#F1F7FF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
          '<path d="M16 34.5V19.5l2.8-6 3.2 4.8h4l3.2-4.8 2.8 6v15"/>' +
          '<path d="M18.5 24.5h11"/>' +
          '<circle cx="20.7" cy="28.2" r="1" fill="#38BDF8" stroke="none"/>' +
          '<circle cx="27.3" cy="28.2" r="1" fill="#38BDF8" stroke="none"/>' +
          '</g>'
      }),
    },
    mistral: {
      family: 'Mistral / Ministral',
      make: () => render3DBevel({
        topBg: '#42200a', botBg: '#1d0e05', rimColor: '#FDBA74', glowColor: '#F97316',
        inner: () =>
          '<g>' +
          '<rect x="11" y="13" width="5" height="5" rx="0.8" fill="#FDE047"/>' +
          '<rect x="32" y="13" width="5" height="5" rx="0.8" fill="#FDE047"/>' +
          '<rect x="11" y="18.2" width="5" height="5" rx="0.8" fill="#FBBF24"/>' +
          '<rect x="16.2" y="18.2" width="5" height="5" rx="0.8" fill="#FBBF24"/>' +
          '<rect x="26.8" y="18.2" width="5" height="5" rx="0.8" fill="#FBBF24"/>' +
          '<rect x="32" y="18.2" width="5" height="5" rx="0.8" fill="#FBBF24"/>' +
          '<rect x="11" y="23.4" width="5" height="5" rx="0.8" fill="#FB923C"/>' +
          '<rect x="21.5" y="23.4" width="5" height="5" rx="0.8" fill="#FB923C"/>' +
          '<rect x="32" y="23.4" width="5" height="5" rx="0.8" fill="#FB923C"/>' +
          '<rect x="11" y="28.6" width="5" height="5" rx="0.8" fill="#EA580C"/>' +
          '<rect x="32" y="28.6" width="5" height="5" rx="0.8" fill="#EA580C"/>' +
          '</g>'
      }),
    },
    qwen: {
      family: 'Qwen',
      make: () => render3DBevel({
        topBg: '#271e5c', botBg: '#100c2b', rimColor: '#A78BFA', glowColor: '#7C3AED',
        inner: (id) =>
          `<defs><linearGradient id="${id}_qw" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#c4b5fd"/><stop offset="100%" stop-color="#6366f1"/></linearGradient></defs>` +
          `<polygon points="24,10.5 35.5,17 35.5,30 24,36.5 12.5,30 12.5,17" fill="rgba(124,58,237,0.18)" stroke="url(#${id}_qw)" stroke-width="2.1" stroke-linejoin="round"/>` +
          '<circle cx="23" cy="22.5" r="5.5" fill="none" stroke="#e9d5ff" stroke-width="2.2"/>' +
          '<line x1="27" y1="26.5" x2="32" y2="31.5" stroke="#e9d5ff" stroke-width="2.5" stroke-linecap="round"/>'
      }),
    },
    whisper: {
      family: 'Whisper',
      make: () => render3DBevel({
        topBg: '#093445', botBg: '#041721', rimColor: '#00E5FF', glowColor: '#00E5FF',
        inner: (id) =>
          `<defs><linearGradient id="${id}_wh" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#67e8f9"/><stop offset="100%" stop-color="#0284c7"/></linearGradient></defs>` +
          `<g fill="url(#${id}_wh)">` +
          '<rect x="11.5" y="21" width="3.4" height="6" rx="1.7"/>' +
          '<rect x="17" y="15.5" width="3.4" height="17" rx="1.7"/>' +
          '<rect x="22.3" y="11" width="3.4" height="26" rx="1.7"/>' +
          '<rect x="27.6" y="16" width="3.4" height="16" rx="1.7"/>' +
          '<rect x="33.1" y="20" width="3.4" height="8" rx="1.7"/>' +
          '</g>'
      }),
    },
    orpheus: {
      family: 'Orpheus',
      make: () => render3DBevel({
        topBg: '#421436', botBg: '#1b0817', rimColor: '#F472B6', glowColor: '#EC4899',
        inner: (id) =>
          `<defs><linearGradient id="${id}_or" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#f9a8d4"/><stop offset="100%" stop-color="#e11d48"/></linearGradient></defs>` +
          `<g fill="url(#${id}_or)">` +
          '<rect x="11.5" y="20" width="3.4" height="8" rx="1.7"/>' +
          '<rect x="17" y="14" width="3.4" height="20" rx="1.7"/>' +
          '<rect x="22.3" y="11.5" width="3.4" height="25" rx="1.7"/>' +
          '<rect x="27.6" y="15.5" width="3.4" height="17" rx="1.7"/>' +
          '<rect x="33.1" y="19.5" width="3.4" height="9" rx="1.7"/>' +
          '</g>'
      }),
    },
    deepseek: {
      family: 'DeepSeek',
      make: () => render3DBevel({
        topBg: '#0c2f59', botBg: '#061529', rimColor: '#38BDF8', glowColor: '#2563EB',
        inner: () =>
          '<path d="M12 25.5c3.5-8.5 15.5-11 23.5-3.5-3.5 8.5-15.5 11-23.5 3.5z" fill="rgba(56,189,248,0.28)" stroke="#38BDF8" stroke-width="2.1"/>' +
          '<circle cx="28.5" cy="22.5" r="1.8" fill="#EDF6FF"/>'
      }),
    },
    openrouter: {
      family: 'OpenRouter',
      make: () => render3DBevel({
        topBg: '#273449', botBg: '#0e1522', rimColor: '#CBD5E1', glowColor: '#94A3B8',
        inner: () =>
          '<g fill="none" stroke="#F1F5F9" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">' +
          '<circle cx="13" cy="24" r="2.7" fill="#0e1522"/>' +
          '<circle cx="34.5" cy="15.5" r="2.7" fill="#0e1522"/>' +
          '<circle cx="34.5" cy="32.5" r="2.7" fill="#0e1522"/>' +
          '<path d="M15.8 24h5.8l5-8.5h5.2M21.6 24l5 8.5h5.2"/>' +
          '</g>'
      }),
    },
    azure: {
      family: 'Azure OpenAI',
      make: () => render3DBevel({
        topBg: '#0c305c', botBg: '#06172c', rimColor: '#38BDF8', glowColor: '#0EA5E9',
        inner: () =>
          '<path d="M13 32l8-18h6.2L19.2 32H13zm9.5-11l5 11h8L26.5 14l-4 7z" fill="#38BDF8"/>'
      }),
    },
    generic: {
      family: 'AI Model',
      make: () => render3DBevel({
        topBg: '#122a44', botBg: '#081423', rimColor: '#00E5FF', glowColor: '#428BFF',
        inner: () =>
          '<rect x="16" y="16" width="16" height="16" rx="4" fill="rgba(0,229,255,0.14)" stroke="#00E5FF" stroke-width="2"/>' +
          '<rect x="20.5" y="20.5" width="7" height="7" rx="1.5" fill="#00E5FF" opacity="0.8"/>' +
          '<path d="M20 11.5V16M28 11.5V16M20 32v4.5M28 32v4.5M11.5 20H16M11.5 28H16M32 20h4.5M32 28h4.5" stroke="#849AB5" stroke-width="1.8" stroke-linecap="round"/>'
      }),
    },
  };

  function resolveIcon(model) {
    const id = String((model && model.model_id) || '').toLowerCase();
    const name = String((model && model.display_name) || '').toLowerCase();
    const provider = String((model && model.provider) || '').toLowerCase();
    const explicitFam = String((model && model.family) || '').toLowerCase();
    const hay = `${explicitFam} ${id} ${name}`;

    let entry = FACTORY.generic;
    if (hay.includes('prompt-guard') || hay.includes('prompt_guard') || hay.includes('llama-guard')) entry = FACTORY.llama_guard;
    else if (hay.includes('safeguard')) entry = FACTORY.openai_safeguard;
    else if (hay.includes('whisper')) entry = FACTORY.whisper;
    else if (hay.includes('orpheus')) entry = FACTORY.orpheus;
    else if (hay.includes('claude') || id.startsWith('anthropic/')) entry = FACTORY.claude;
    else if (hay.includes('gemini')) entry = FACTORY.gemini;
    else if (hay.includes('ministral') || hay.includes('mistral')) entry = FACTORY.mistral;
    else if (hay.includes('qwen')) entry = FACTORY.qwen;
    else if (hay.includes('deepseek')) entry = FACTORY.deepseek;
    else if (hay.includes('gpt') || id.startsWith('openai/') || /\bo[134]-/.test(id)) entry = FACTORY.openai;
    else if (hay.includes('llama') || id.startsWith('meta-llama/')) entry = FACTORY.llama;
    else if (provider === 'openai') entry = FACTORY.openai;
    else if (provider === 'anthropic') entry = FACTORY.claude;
    else if (provider === 'gemini' || provider === 'google') entry = FACTORY.gemini;
    else if (provider === 'groq') entry = FACTORY.groq;
    else if (provider === 'ollama') entry = FACTORY.ollama;
    else if (provider === 'openrouter') entry = FACTORY.openrouter;
    else if (provider === 'azure' || provider === 'azure_openai') entry = FACTORY.azure;
    else if (provider === 'mistral') entry = FACTORY.mistral;

    return { family: entry.family, svg: entry.make() };
  }

  function isLocalModel(model) {
    const p = String((model && model.provider) || '').toLowerCase();
    const d = String((model && model.deployment) || '').toLowerCase();
    return p === 'ollama' || d === 'local';
  }

  function inferCapability(model) {
    const id = String((model && model.model_id) || '').toLowerCase();
    const cap = String((model && model.capability) || '').toLowerCase();
    if (cap) return cap.charAt(0).toUpperCase() + cap.slice(1);
    if (id.includes('whisper')) return 'Transcription';
    if (id.includes('orpheus') || id.includes('tts')) return 'Speech synthesis';
    if (id.includes('guard') || id.includes('safeguard')) return 'Safety classifier';
    if (id.includes('embed')) return 'Embeddings';
    if (id.includes('o1') || id.includes('o3') || id.includes('deepseek-r1') || id.includes('reason')) return 'Reasoning';
    if (id.includes('gemini-1.5') || id.includes('gemini-2') || id.includes('gpt-4o') || id.includes('vision')) return 'Multimodal';
    return isLocalModel(model) ? 'Local inference' : 'Chat';
  }

  window.AIModelIcons = { resolveIcon, inferCapability, isLocalModel };
})();
