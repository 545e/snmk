const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../web/static/app.js'), 'utf8');

test('invalid tool counts replace stale health claims and valid zero counts recover', () => {
    const nodes = {topNavToolHealthText: {}, socNavToolHealthPill: {}, popoverHeaderBadge: {}};
    const context = vm.createContext({document: {getElementById: id => nodes[id]}});
    const start = source.indexOf('function updateToolHealthIndicators(');
    const end = source.indexOf('function toggleToolHealthPopover(', start);
    vm.runInContext(source.slice(start, end), context);
    for (const invalid of [null, [], {}, {healthy: 7, total_monitored: 1, overall_status: 'HEALTHY'}]) {
        context.updateToolHealthIndicators({healthy: 1, total_monitored: 1, overall_status: 'HEALTHY'});
        assert.equal(nodes.socNavToolHealthPill.textContent, '1/1');
        context.updateToolHealthIndicators(invalid);
        assert.equal(nodes.socNavToolHealthPill.textContent, 'Unavailable');
        assert.equal(nodes.popoverHeaderBadge.textContent, 'UNKNOWN');
        assert.doesNotMatch(nodes.topNavToolHealthText.textContent, /undefined|Healthy/);
    }
    context.updateToolHealthIndicators({healthy: 0, total_monitored: 0});
    assert.equal(nodes.topNavToolHealthText.textContent, '0/0 Tools Healthy');
});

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

test('late policy replies cannot replace a newer failed scope check', async () => {
    const pending = [];
    const {context, nodes, input} = dashboard(() => new Promise(resolve => pending.push(resolve)));
    input.value = 'first.invalid';
    const first = context.syncSocTargetScope();
    input.value = 'second.invalid';
    const second = context.syncSocTargetScope();
    pending[1]({ok: false});
    await second;
    pending[0]({ok: true, json: () => ({allowed_domains: ['first.invalid']})});
    await first;
    assert.equal(nodes.socKpiTarget.textContent, 'second.invalid');
    assert.equal(nodes.vaptScopeStateText.textContent, 'Scope status unavailable');
    assert.equal(nodes.socKpiTargetTelemetry.textContent, nodes.vaptScopeStateText.textContent);
});

test('lab mode alone never confirms authorization', async () => {
    const {context, input, nodes} = dashboard(async () => ({
        ok: true, json: () => ({allowed_domains: [], lab_mode_globally_enabled: true})
    }));
    input.value = 'example.invalid';
    await context.syncSocTargetScope();
    assert.match(nodes.socKpiTargetTelemetry.textContent, /authorization unconfirmed/);
});

test('registry distinguishes zero, registered and unknown', async () => {
    for (const [data, expected] of [[[], '0'], [{items: [{}]}, '1'], [null, 'Unavailable']]) {
        const {context, nodes} = dashboard(async () => ({ok: true, json: () => data}));
        await context.refreshAgentCounts();
        assert.equal(nodes.ctxActiveAgents.textContent, expected);
    }
});

test('domain matches are label bounded and never imply authorization', async () => {
    const {context, input, nodes} = dashboard(async () => ({
        ok: true, json: () => ({allowed_domains: ['.Example.invalid']})
    }));
    for (const [target, match] of [
        ['example.invalid', true],
        ['https://reports.example.invalid:8443/path', true],
        ['otherexample.invalid', false],
        ['example.invalid.other.invalid', false]
    ]) {
        input.value = target;
        await context.syncSocTargetScope();
        const hint = match ? 'Domain matches allowlist' : 'No domain match';
        assert.equal(nodes.vaptScopeStateText.textContent, hint + ' · Target authorization unconfirmed');
    }
});
