/* ============================================================================
 * SNMK V6.2.2 — Real Official AI Brand Icon Resolver
 * Uses locally bundled MIT-licensed @lobehub/icons-static-svg logos
 * inside dark 3D glass badges (zero external runtime URLs, zero emojis).
 * Strictly distinguishes MODEL FAMILY from HOSTING PROVIDER.
 * ============================================================================ */
(function () {
  'use strict';

  const BASE = '/static/assets/ai-models';

  function badge(file, alt, opts) {
    const o = opts || {};
    const monoClass = o.mono ? ' am-logo-mono' : '';
    const tint = o.tint || 'rgba(0, 229, 255, 0.25)';
    const bg = o.bg || 'linear-gradient(145deg, #10243d 0%, #071426 100%)';
    const subBadge = o.sub ? `<span class="am-logo-sub" style="background:${o.subBg || '#00E5FF'};">${o.sub}</span>` : '';
    return (
      `<span class="am-logo-badge" style="background:${bg};border-color:${tint};">` +
      `<img src="${BASE}/${file}" alt="${alt}" width="24" height="24" class="am-logo-img${monoClass}" decoding="async"/>` +
      subBadge +
      '</span>'
    );
  }

  function waveBadge(color1, color2, border, bg) {
    return (
      `<span class="am-logo-badge" style="background:${bg};border-color:${border};">` +
      '<svg viewBox="0 0 24 24" width="24" height="24" aria-hidden="true">' +
      `<rect x="2" y="9" width="2.6" height="6" rx="1.3" fill="${color1}"/>` +
      `<rect x="6.4" y="5" width="2.6" height="14" rx="1.3" fill="${color2}"/>` +
      `<rect x="10.8" y="2.5" width="2.6" height="19" rx="1.3" fill="${color1}"/>` +
      `<rect x="15.2" y="6" width="2.6" height="12" rx="1.3" fill="${color2}"/>` +
      `<rect x="19.6" y="8.5" width="2.6" height="7" rx="1.3" fill="${color1}"/>` +
      '</svg></span>'
    );
  }

  const FACTORY = {
    openai: {
      family: 'OpenAI',
      make: () => badge('openai.svg', 'OpenAI', {
        mono: true,
        tint: 'rgba(0, 230, 160, 0.5)',
        bg: 'linear-gradient(145deg, #0b3b2e 0%, #051713 100%)',
      }),
    },
    openai_safeguard: {
      family: 'OpenAI Safeguard',
      make: () => badge('openai.svg', 'OpenAI Safeguard', {
        mono: true,
        tint: 'rgba(0, 230, 160, 0.6)',
        bg: 'linear-gradient(145deg, #0b3b2e 0%, #051713 100%)',
        sub: '✓',
        subBg: '#00E6A0',
      }),
    },
    claude: {
      family: 'Anthropic Claude',
      make: () => badge('claude.svg', 'Anthropic Claude', {
        tint: 'rgba(245, 148, 108, 0.52)',
        bg: 'linear-gradient(145deg, #382018 0%, #170d09 100%)',
      }),
    },
    gemini: {
      family: 'Google Gemini',
      make: () => badge('gemini.svg', 'Google Gemini', {
        tint: 'rgba(129, 140, 248, 0.52)',
        bg: 'linear-gradient(145deg, #162247 0%, #0a1024 100%)',
      }),
    },
    groq: {
      family: 'Groq',
      make: () => badge('groq.svg', 'Groq', {
        mono: true,
        tint: 'rgba(249, 115, 22, 0.55)',
        bg: 'linear-gradient(145deg, #3f1d0e 0%, #190c06 100%)',
      }),
    },
    llama: {
      family: 'Meta Llama',
      make: () => badge('meta.svg', 'Meta Llama', {
        tint: 'rgba(66, 139, 255, 0.52)',
        bg: 'linear-gradient(145deg, #10284f 0%, #071326 100%)',
      }),
    },
    llama_guard: {
      family: 'Llama Prompt Guard',
      make: () => badge('meta.svg', 'Llama Prompt Guard', {
        tint: 'rgba(168, 85, 247, 0.6)',
        bg: 'linear-gradient(145deg, #2d174d 0%, #120921 100%)',
        sub: '<svg viewBox="0 0 12 12" width="9" height="9" fill="none" stroke="#FFFFFF" stroke-width="1.4" stroke-linejoin="round"><path d="M6 1.5l3.5 1.3v2.7c0 2.2-1.5 3.9-3.5 4.8-2-.9-3.5-2.6-3.5-4.8V2.8L6 1.5z"/></svg>',
        subBg: '#9333EA',
      }),
    },
    ollama: {
      family: 'Ollama',
      make: () => badge('ollama.svg', 'Ollama', {
        mono: true,
        tint: 'rgba(96, 165, 250, 0.5)',
        bg: 'linear-gradient(145deg, #142c44 0%, #081524 100%)',
      }),
    },
    mistral: {
      family: 'Mistral / Ministral',
      make: () => badge('mistral.svg', 'Mistral', {
        tint: 'rgba(251, 146, 60, 0.55)',
        bg: 'linear-gradient(145deg, #3b1e0c 0%, #1a0d05 100%)',
      }),
    },
    qwen: {
      family: 'Qwen',
      make: () => badge('qwen.svg', 'Qwen', {
        tint: 'rgba(167, 139, 250, 0.55)',
        bg: 'linear-gradient(145deg, #241b52 0%, #0f0b26 100%)',
      }),
    },
    deepseek: {
      family: 'DeepSeek',
      make: () => badge('deepseek.svg', 'DeepSeek', {
        tint: 'rgba(56, 189, 248, 0.52)',
        bg: 'linear-gradient(145deg, #0d2b52 0%, #061426 100%)',
      }),
    },
    openrouter: {
      family: 'OpenRouter',
      make: () => badge('openrouter.svg', 'OpenRouter', {
        mono: true,
        tint: 'rgba(203, 213, 225, 0.45)',
        bg: 'linear-gradient(145deg, #222f42 0%, #0c121c 100%)',
      }),
    },
    azure: {
      family: 'Azure OpenAI',
      make: () => badge('azure.svg', 'Azure OpenAI', {
        tint: 'rgba(56, 189, 248, 0.52)',
        bg: 'linear-gradient(145deg, #0d2c54 0%, #061529 100%)',
      }),
    },
    whisper: {
      family: 'Whisper',
      make: () => waveBadge('#67E8F9', '#00E5FF', 'rgba(0,229,255,0.52)', 'linear-gradient(145deg, #093242 0%, #04161f 100%)'),
    },
    orpheus: {
      family: 'Orpheus',
      make: () => waveBadge('#F9A8D4', '#EC4899', 'rgba(244,114,182,0.52)', 'linear-gradient(145deg, #3e1333 0%, #190816 100%)'),
    },
    generic: {
      family: 'AI Model',
      make: () => badge('ollama.svg', 'AI Model', {
        mono: true,
        tint: 'rgba(132, 154, 181, 0.42)',
        bg: 'linear-gradient(145deg, #13253b 0%, #081321 100%)',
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
