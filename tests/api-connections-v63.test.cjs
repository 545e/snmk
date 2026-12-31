const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function loadBrowserScript(relPath, sandbox) {
    const full = path.join(__dirname, '..', relPath);
    const code = fs.readFileSync(full, 'utf8');
    vm.runInNewContext(code, sandbox, { filename: full });
}

const sandbox = {
    window: {},
    globalThis: {},
    document: { addEventListener: () => {}, getElementById: () => null },
    console,
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;

loadBrowserScript('web/static/api-provider-icons.js', sandbox);
loadBrowserScript('web/static/api-connections-v63.js', sandbox);

const icons = sandbox.SNMKProviderIcons;
const v63 = sandbox.SNMKApiConnectionsV63;

test('all bundled brand SVGs exist locally under web/static/assets/api-providers', () => {
    const dir = path.join(__dirname, '..', 'web', 'static', 'assets', 'api-providers');
    for (const [id, meta] of Object.entries(icons.BRAND_SVG)) {
        const full = path.join(dir, meta.file);
        assert.ok(fs.existsSync(full), `Missing SVG for ${id}: ${full}`);
        const content = fs.readFileSync(full, 'utf8');
        assert.ok(content.includes('<svg'), `Invalid SVG content for ${id}`);
    }
});

test('icon resolver handles canonical IDs, aliases, and category fallback', () => {
    const groq = icons.resolveProviderIcon('groq', 'ai_provider');
    assert.equal(groq.kind, 'brand');
    assert.equal(groq.src, '/static/assets/api-providers/groq.svg');

    const alias = icons.resolveProviderIcon('groqcloud', 'ai_provider');
    assert.equal(alias.canonicalId, 'groq');
    assert.equal(alias.kind, 'brand');

    const fallback = icons.resolveProviderIcon('cisa_kev', 'threat_intel');
    assert.equal(fallback.kind, 'category-glyph');
    assert.equal(fallback.source, 'category-fallback');
});

test('credential source resolver never mislabels Groq vault/env as Keyless / Public', () => {
    assert.equal(v63.resolveCredentialSource({ provider_id: 'groq', credential_source: 'vault' }).label, 'Encrypted Vault');
    assert.equal(v63.resolveCredentialSource({ provider_id: 'groq', credential_source: 'environment' }).label, 'Environment Var');
    assert.equal(v63.resolveCredentialSource({ provider_id: 'cisa_kev', credential_source: 'keyless' }).label, 'Keyless / Public');
    assert.equal(v63.resolveCredentialSource(null).label, 'Not Configured');
});

test('status classifier and overview counts handle DEGRADED honestly', () => {
    v63._state.providers = [
        { provider_id: 'groq', display_name: 'GroqCloud', category: 'ai_provider' },
        { provider_id: 'cloudflare_status', display_name: 'Cloudflare', category: 'security_tooling' },
        { provider_id: 'shodan', display_name: 'Shodan', category: 'threat_intel' },
        { provider_id: 'openai', display_name: 'OpenAI', category: 'ai_provider' },
    ];
    v63._state.integrations = [
        { id: '1', provider_id: 'groq', status: 'CONNECTED', credential_source: 'vault', enabled: 1 },
        { id: '2', provider_id: 'cloudflare_status', status: 'DEGRADED', credential_source: 'keyless', enabled: 1 },
        { id: '3', provider_id: 'openai', status: 'CONFIGURED', credential_source: 'vault', enabled: 1 },
    ];
    const rows = v63.buildRows();
    const counts = v63.computeCounts(rows);
    assert.deepEqual({ ...counts }, { all: 4, verified: 1, attention: 1, unverified: 1, unconfigured: 1 });
});

test('search and bucket filter work accurately', () => {
    v63._state.bucket = 'attention';
    v63._state.category = 'all';
    v63._state.search = 'cloud';
    const filtered = v63.filterAndSort(v63.buildRows());
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].provider_id, 'cloudflare_status');
    v63._state.bucket = 'all';
    v63._state.search = '';
});
