const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../web/static/app.js'), 'utf8');

function dashboard(apiFetch) {
    const nodes = {};
    const document = {
        getElementById: id => (nodes[id] ??= {}),
        querySelector: () => null,
        addEventListener: () => {}
    };
    const context = vm.createContext({document, apiFetch, URL});
    for (const [start, end] of [
        ['let scopeDisplayRevision', '// Keep the VAPT workspace summary'],
        ['let _agentCountCache', '// 85 Canonical']
    ]) {
        const first = source.indexOf(start);
        const last = source.indexOf(end, first);
        assert.ok(first >= 0 && last > first);
        vm.runInContext(source.slice(first, last), context);
    }
    return {context, nodes, input: document.getElementById('targetInput')};
}

test('late replies cannot replace a newer scope check', async () => {
    const pending = [];
    const {context, nodes, input} = dashboard(() => new Promise(resolve => pending.push(resolve)));
    input.value = 'first.invalid';
    const first = context.syncSocTargetScope();
    input.value = 'second.invalid';
    const second = context.syncSocTargetScope();
    pending[1]({ok: false});
    await second;
    pending[0]({ok: true, json: () => ({state: 'authorized', reason: 'stale reply'})});
    await first;
    assert.equal(nodes.socKpiTarget.textContent, 'second.invalid');
    assert.equal(nodes.vaptScopeStateText.textContent, 'Authorization unavailable');
    assert.equal(nodes.socKpiTargetTelemetry.textContent, nodes.vaptScopeStateText.textContent);
});

test('a pending lab target is never shown as authorized', async () => {
    const {context, input, nodes} = dashboard(async () => ({
        ok: true, json: () => ({state: 'pending_approval', reason: 'Enable Lab Mode for local testing.'})
    }));
    input.value = '127.0.0.1';
    await context.syncSocTargetScope();
    assert.equal(nodes.socKpiTargetTelemetry.textContent, 'Pending approval');
    assert.match(nodes.socKpiTargetTelemetry.title, /Lab Mode/);
});

test('a confirmed authorization is the only authorized state', async () => {
    const {context, input, nodes} = dashboard(async () => ({
        ok: true, json: () => ({state: 'authorized', reason: 'allowlisted'})
    }));
    input.value = '127.0.0.1';
    await context.syncSocTargetScope();
    assert.equal(nodes.socKpiTargetTelemetry.textContent, 'Authorized');
});

test('registry distinguishes zero, registered and unknown', async () => {
    for (const [data, expected] of [[[], '0'], [{items: [{}]}, '1'], [null, 'Unavailable']]) {
        const {context, nodes} = dashboard(async () => ({ok: true, json: () => data}));
        await context.refreshAgentCounts();
        assert.equal(nodes.ctxActiveAgents.textContent, expected);
    }
});

test('an allowlist payload alone never implies authorization', async () => {
    // The UI no longer matches domains itself: only a backend scope decision
    // can authorize a target, so a bare allowlist response stays unconfirmed.
    const {context, input, nodes} = dashboard(async () => ({
        ok: true, json: () => ({allowed_domains: ['.Example.invalid']})
    }));
    input.value = 'example.invalid';
    await context.syncSocTargetScope();
    assert.equal(nodes.vaptScopeStateText.textContent, 'Authorization unavailable');
});
