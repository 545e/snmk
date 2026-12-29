/* ============================================================================
 * SNMK V6.2 — AI Model Family Icon & Capability Resolver
 * Strictly distinguishes MODEL FAMILY from HOSTING PROVIDER.
 * Uses local inline 3D-styled SVGs (zero external URLs, zero emojis).
 * ============================================================================ */
(function () {
  'use strict';

  function frame(bg1, bg2, border, inner) {
    return (
      '<svg class="am-icon-svg" viewBox="0 0 40 40" width="38" height="38" aria-hidden="true">' +
      '<defs>' +
      '<linearGradient id="g_' + bg1.slice(1) + '_' + bg2.slice(1) + '" x1="0%" y1="0%" x2="100%" y2="100%">' +
      '<stop offset="0%" stop-color="' + bg1 + '"/>' +
      '<stop offset="100%" stop-color="' + bg2 + '"/>' +
      '</linearGradient>' +
      '</defs>' +
      '<rect x="1.5" y="1.5" width="37" height="37" rx="10" fill="url(#g_' + bg1.slice(1) + '_' + bg2.slice(1) + ')" stroke="' + border + '" stroke-width="1.2"/>' +
      '<rect x="2.5" y="2.5" width="35" height="16" rx="9" fill="rgba(255,255,255,0.06)"/>' +
      inner +
      '</svg>'
    );
  }

  const ICONS = {
    openai: {
      family: 'OpenAI',
      svg: frame('#083328', '#051a15', 'rgba(0,230,160,0.5)',
        '<g fill="none" stroke="#00E6A0" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
        '<circle cx="20" cy="14" r="5"/>' +
        '<circle cx="14.8" cy="23" r="5"/>' +
        '<circle cx="25.2" cy="23" r="5"/>' +
        '</g>'
      ),
    },
    openai_safeguard: {
      family: 'OpenAI Safeguard',
      svg: frame('#063629', '#051814', 'rgba(0,230,160,0.55)',
        '<path d="M20 8l10 4v7c0 6.2-4.2 10.6-10 13-5.8-2.4-10-6.8-10-13v-7l10-4z" fill="rgba(0,230,160,0.14)" stroke="#00E6A0" stroke-width="2"/>' +
        '<path d="M16 20l2.8 2.8L24.5 17" fill="none" stroke="#00E6A0" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>'
      ),
    },
    claude: {
      family: 'Anthropic Claude',
      svg: frame('#381e18', '#1f100d', 'rgba(245,148,108,0.55)',
        '<path d="M20 8v24M8 20h24M11.5 11.5l17 17M28.5 11.5l-17 17" stroke="#f5946c" stroke-width="2.4" stroke-linecap="round"/>' +
        '<circle cx="20" cy="20" r="3.2" fill="#ffbe9e"/>'
      ),
    },
    gemini: {
      family: 'Google Gemini',
      svg: frame('#162145', '#0d142c', 'rgba(129,140,248,0.55)',
        '<path d="M20 7c1 7.2 5.8 12 13 13-7.2 1-12 5.8-13 13-1-7.2-5.8-12-13-13 7.2-1 12-5.8 13-13z" fill="#60a5fa" stroke="#a78bfa" stroke-width="1.1"/>'
      ),
    },
    groq: {
      family: 'Groq',
      svg: frame('#361b0f', '#1c0f08', 'rgba(249,115,22,0.55)',
        '<path d="M20 11a9 9 0 1 0 9 9h-4.5a4.5 4.5 0 1 1-4.5-4.5h9V11h-9z" fill="#fb923c"/>'
      ),
    },
    llama: {
      family: 'Meta Llama',
      svg: frame('#11274a', '#09152b', 'rgba(66,139,255,0.55)',
        '<path d="M13 24c-2.5 0-4-1.8-4-4s1.5-4 4-4c2.8 0 4.8 4 7 4s4.2-4 7-4c2.5 0 4 1.8 4 4s-1.5 4-4 4c-2.8 0-4.8-4-7-4s-4.2 4-7 4z" fill="none" stroke="#60A5FA" stroke-width="2.4" stroke-linejoin="round"/>'
      ),
    },
    llama_guard: {
      family: 'Llama Prompt Guard',
      svg: frame('#281642', '#150c26', 'rgba(168,85,247,0.58)',
        '<path d="M20 8l10 4v7c0 6.2-4.2 10.6-10 13-5.8-2.4-10-6.8-10-13v-7l10-4z" fill="rgba(168,85,247,0.18)" stroke="#A855F7" stroke-width="2"/>' +
        '<path d="M20 15v6m0 3.2h.01" stroke="#e9d5ff" stroke-width="2.2" stroke-linecap="round"/>'
      ),
    },
    ollama: {
      family: 'Ollama',
      svg: frame('#10283d', '#091524', 'rgba(96,165,250,0.52)',
        '<path d="M14 29V15l2.5-5 2.5 4h2l2.5-4L26 15v14M16 19h8M17.5 23h.01M22.5 23h.01" fill="none" stroke="#EDF6FF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>'
      ),
    },
    mistral: {
      family: 'Mistral / Ministral',
      svg: frame('#3b1e0c', '#201007', 'rgba(255,140,50,0.55)',
        '<rect x="9" y="11" width="4.5" height="4.5" fill="#fbbf24"/>' +
        '<rect x="26.5" y="11" width="4.5" height="4.5" fill="#fbbf24"/>' +
        '<rect x="9" y="15.5" width="4.5" height="4.5" fill="#f97316"/>' +
        '<rect x="13.5" y="15.5" width="4.5" height="4.5" fill="#fb923c"/>' +
        '<rect x="22" y="15.5" width="4.5" height="4.5" fill="#fb923c"/>' +
        '<rect x="26.5" y="15.5" width="4.5" height="4.5" fill="#f97316"/>' +
        '<rect x="9" y="20" width="4.5" height="4.5" fill="#ea580c"/>' +
        '<rect x="17.75" y="20" width="4.5" height="4.5" fill="#fdba74"/>' +
        '<rect x="26.5" y="20" width="4.5" height="4.5" fill="#ea580c"/>' +
        '<rect x="9" y="24.5" width="4.5" height="4.5" fill="#c2410c"/>' +
        '<rect x="26.5" y="24.5" width="4.5" height="4.5" fill="#c2410c"/>'
      ),
    },
    qwen: {
      family: 'Qwen',
      svg: frame('#231b4a', '#130e2b', 'rgba(139,92,246,0.55)',
        '<circle cx="20" cy="19" r="8" fill="none" stroke="#a78bfa" stroke-width="2.4"/>' +
        '<path d="M23 22l6 6" stroke="#c4b5fd" stroke-width="2.6" stroke-linecap="round"/>'
      ),
    },
    whisper: {
      family: 'Whisper',
      svg: frame('#092c38', '#061922', 'rgba(0,229,255,0.55)',
        '<g stroke="#00E5FF" stroke-width="2.4" stroke-linecap="round">' +
        '<line x1="11" y1="20" x2="11" y2="20"/>' +
        '<line x1="15.5" y1="15" x2="15.5" y2="25"/>' +
        '<line x1="20" y1="10" x2="20" y2="30"/>' +
        '<line x1="24.5" y1="15" x2="24.5" y2="25"/>' +
        '<line x1="29" y1="18" x2="29" y2="22"/>' +
        '</g>'
      ),
    },
    orpheus: {
      family: 'Orpheus',
      svg: frame('#38142e', '#1f0b1a', 'rgba(244,114,182,0.55)',
        '<g stroke="#f472b6" stroke-width="2.4" stroke-linecap="round">' +
        '<line x1="11" y1="18" x2="11" y2="22"/>' +
        '<line x1="15.5" y1="13" x2="15.5" y2="27"/>' +
        '<line x1="20" y1="11" x2="20" y2="29"/>' +
        '<line x1="24.5" y1="14" x2="24.5" y2="26"/>' +
        '<line x1="29" y1="17" x2="29" y2="23"/>' +
        '</g>'
      ),
    },
    deepseek: {
      family: 'DeepSeek',
      svg: frame('#0d2745', '#081629', 'rgba(56,189,248,0.55)',
        '<path d="M10 21c3-7 13-9 20-3-3 7-13 9-20 3z" fill="rgba(56,189,248,0.2)" stroke="#38BDF8" stroke-width="2"/>' +
        '<circle cx="24" cy="19" r="1.6" fill="#EDF6FF"/>'
      ),
    },
    openrouter: {
      family: 'OpenRouter',
      svg: frame('#1e293b', '#0f172a', 'rgba(203,213,225,0.45)',
        '<g fill="none" stroke="#e2e8f0" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
        '<circle cx="11" cy="20" r="2.2"/><circle cx="29" cy="13" r="2.2"/><circle cx="29" cy="27" r="2.2"/>' +
        '<path d="M13.2 20h5.5l4-7h4.1M18.7 20l4 7h4.1"/>' +
        '</g>'
      ),
    },
    azure: {
      family: 'Azure OpenAI',
      svg: frame('#0c2748', '#07172b', 'rgba(56,189,248,0.55)',
        '<path d="M12 26l6.5-15h5L17 26h-5zm7.5-9l4 9H30l-7.5-15-3 6z" fill="#38BDF8"/>'
      ),
    },
    generic: {
      family: 'AI Model',
      svg: frame('#112338', '#081423', 'rgba(132,154,181,0.45)',
        '<rect x="13" y="13" width="14" height="14" rx="3" fill="rgba(0,229,255,0.1)" stroke="#00E5FF" stroke-width="1.8"/>' +
        '<path d="M17 9v4M23 9v4M17 27v4M23 27v4M9 17h4M9 23h4M27 17h4M27 23h4" stroke="#849AB5" stroke-width="1.8" stroke-linecap="round"/>'
      ),
    },
  };

  function resolveIcon(model) {
    const id = String((model && model.model_id) || '').toLowerCase();
    const name = String((model && model.display_name) || '').toLowerCase();
    const provider = String((model && model.provider) || '').toLowerCase();
    const explicitFam = String((model && model.family) || '').toLowerCase();
    const hay = `${explicitFam} ${id} ${name}`;

    // Priority 1–3: Model family identity (NEVER overshadowed by hosting provider like Groq/OpenRouter)
    if (hay.includes('prompt-guard') || hay.includes('prompt_guard') || hay.includes('llama-guard')) return ICONS.llama_guard;
    if (hay.includes('safeguard')) return ICONS.openai_safeguard;
    if (hay.includes('whisper')) return ICONS.whisper;
    if (hay.includes('orpheus')) return ICONS.orpheus;
    if (hay.includes('claude') || id.startsWith('anthropic/')) return ICONS.claude;
    if (hay.includes('gemini')) return ICONS.gemini;
    if (hay.includes('ministral') || hay.includes('mistral')) return ICONS.mistral;
    if (hay.includes('qwen')) return ICONS.qwen;
    if (hay.includes('deepseek')) return ICONS.deepseek;
    if (hay.includes('gpt') || id.startsWith('openai/') || /\bo[134]-/.test(id)) return ICONS.openai;
    if (hay.includes('llama') || id.startsWith('meta-llama/')) return ICONS.llama;

    // Priority 4: Hosting provider fallback
    if (provider === 'openai') return ICONS.openai;
    if (provider === 'anthropic') return ICONS.claude;
    if (provider === 'gemini' || provider === 'google') return ICONS.gemini;
    if (provider === 'groq') return ICONS.groq;
    if (provider === 'ollama') return ICONS.ollama;
    if (provider === 'openrouter') return ICONS.openrouter;
    if (provider === 'azure' || provider === 'azure_openai') return ICONS.azure;
    if (provider === 'mistral') return ICONS.mistral;

    return ICONS.generic;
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

  window.AIModelIcons = { resolveIcon, inferCapability, isLocalModel, ICONS };
})();
