const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function loadAIModules() {
  const iconsCode = fs.readFileSync(path.join(__dirname, '..', 'web', 'static', 'ai-model-icons.js'), 'utf8');
  const uiCode = fs.readFileSync(path.join(__dirname, '..', 'web', 'static', 'ai-models-v62.js'), 'utf8');
  const elements = new Map();
  const makeEl = (id) => ({
    id, value: '', textContent: '', innerHTML: '', className: '',
    classList: { add() {}, remove() {}, toggle() {} },
    addEventListener() {}, focus() {}, onclick: null,
  });
  const ctx = {
    window: {},
    document: {
      readyState: 'complete',
      getElementById: (id) => { if (!elements.has(id)) elements.set(id, makeEl(id)); return elements.get(id); },
      createElement: () => makeEl('dyn'),
      body: { appendChild() {} },
      addEventListener() {},
    },
    Array, Object, String, Number, Boolean, Set,
  };
  ctx.window.document = ctx.document;
  vm.createContext(ctx);
  vm.runInContext(iconsCode, ctx);
  vm.runInContext(uiCode, ctx);
  return { icons: ctx.window.AIModelIcons, ui: ctx.window.AIModelsV62, elements };
}

test('resolves model family icons independently of hosting provider', () => {
  const { icons } = loadAIModules();
  assert.equal(icons.resolveIcon({ provider: 'groq', model_id: 'openai/gpt-oss-120b' }).family, 'OpenAI');
  assert.equal(icons.resolveIcon({ provider: 'groq', model_id: 'meta-llama/llama-prompt-guard-2-86m' }).family, 'Llama Prompt Guard');
  assert.equal(icons.resolveIcon({ provider: 'groq', model_id: 'qwen/qwen3-32b' }).family, 'Qwen');
  assert.equal(icons.resolveIcon({ provider: 'openrouter', model_id: 'anthropic/claude-3.5-sonnet' }).family, 'Anthropic Claude');
  assert.equal(icons.resolveIcon({ provider: 'ollama', model_id: 'ministral-3:3b' }).family, 'Mistral / Ministral');
  assert.equal(icons.resolveIcon({ provider: 'groq', model_id: 'whisper-large-v3' }).family, 'Whisper');
  assert.equal(icons.resolveIcon({ provider: 'groq', model_id: 'canopylabs/orpheus-v1-english' }).family, 'Orpheus');
  assert.equal(icons.resolveIcon({ provider: 'google', model_id: 'gemini-1.5-flash' }).family, 'Google Gemini');
  assert.equal(icons.resolveIcon({ provider: 'custom', model_id: 'unknown-model-99b' }).family, 'AI Model');
});

test('infers accurate capabilities and deployment type', () => {
  const { icons } = loadAIModules();
  assert.equal(icons.inferCapability({ provider: 'groq', model_id: 'whisper-large-v3' }), 'Transcription');
  assert.equal(icons.inferCapability({ provider: 'groq', model_id: 'orpheus-v1' }), 'Speech synthesis');
  assert.equal(icons.inferCapability({ provider: 'groq', model_id: 'meta-llama/llama-prompt-guard-2-86m' }), 'Safety classifier');
  assert.equal(icons.inferCapability({ provider: 'openai', model_id: 'gpt-4o' }), 'Multimodal');
  assert.equal(icons.inferCapability({ provider: 'ollama', model_id: 'ministral-3:3b' }), 'Local inference');
  assert.equal(icons.isLocalModel({ provider: 'ollama', model_id: 'ministral-3:3b' }), true);
  assert.equal(icons.isLocalModel({ provider: 'groq', model_id: 'openai/gpt-oss-120b' }), false);
});

test('search, provider, and deployment filters return accurate subsets', () => {
  const { ui, elements } = loadAIModules();
  const sample = [
    { id: '1', provider: 'groq', model_id: 'openai/gpt-oss-120b', display_name: 'GPT-OSS 120B', status: 'CONNECTED', is_default: false },
    { id: '2', provider: 'groq', model_id: 'whisper-large-v3', display_name: 'Whisper Large v3', status: 'NON_CHAT', is_default: false },
    { id: '3', provider: 'ollama', model_id: 'ministral-3:3b', display_name: 'Ministral 3B', status: 'MODEL_INSTALLED', is_default: true },
    { id: '4', provider: 'openai', model_id: 'gpt-4o', display_name: 'GPT-4o', status: 'NOT_CONFIGURED', is_default: false },
  ];
  ui.render(sample);
  assert.equal(elements.get('amCountBadge').textContent, '4 models');
  assert.equal(ui.applyFilters(sample).length, 4);
  assert.equal(ui.applyFilters(sample)[0].id, '3'); // default first
});

test('model cards and details keep model data out of markup and handlers', () => {
  const { ui, elements } = loadAIModules();
  const model = { id: "O'Reilly", display_name: 'A & B', model_id: 'demo',
    provider: 'custom', temperature: '<value> & 0' };
  ui.render([model]);
  ui.openDetails(model.id);
  for (const key of ['aiModelsGrid', 'amDetailsDrawer']) {
    const html = elements.get(key).innerHTML;
    assert.ok(html.includes('&lt;value&gt; &amp; 0'), key);
    assert.ok(html.includes('A &amp; B'), key);
  }
  const card = elements.get('aiModelsGrid').innerHTML;
  assert.ok(card.includes('data-model-id="O&#39;Reilly"'));
  assert.doesNotMatch(card, /onclick="[^"]*O&#39;Reilly/);
  ui.render([{ ...model, temperature: 0 }]);
  ui.openDetails(model.id);
  assert.match(elements.get('aiModelsGrid').innerHTML, /Temp: <strong>0<\/strong>/);
  assert.match(elements.get('amDetailsDrawer').innerHTML, /Temperature<\/span><span>0<\/span>/);
});

test('specialty models cannot become Copilot defaults', () => {
  const { ui, elements } = loadAIModules();
  for (const [model_id,status,blocked] of [
    ['whisper-large-v3','NON_CHAT',true],
    ['openai/gpt-oss-safeguard-20b','AVAILABLE',true],
    ['openai/gpt-oss-20b','INFERENCE_VERIFIED',false],
  ]) {
    ui.render([{id:'sample',provider:'groq',model_id,status,enabled:1}]);
    const button = elements.get('aiModelsGrid').innerHTML.match(/setDefaultAIModelAction[^>]+>/)[0];
    assert.equal(button.includes('disabled'),blocked,model_id);
  }
});
