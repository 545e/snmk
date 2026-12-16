const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../web/static/app.js'), 'utf8');
const start = source.indexOf('function updateCopilotActiveAgentBanner()');
const fn = source.slice(start, source.indexOf('\n}', start) + 2);

function banner(agents, selected) {
    const dot = {};
    const nodes = { copilotActiveAgentSelect: {value: selected}, copilotActiveStatusDot: dot };
    vm.runInNewContext(`${fn}\nupdateCopilotActiveAgentBanner();`, {
        configuredAiAgents: agents, document: {getElementById: id => nodes[id]},
    });
    return dot;
}

test('unknown selected agent does not inherit another connected status', () => {
    const dot = banner([{id:'other', connection_status:'CONNECTED'}], 'missing');
    assert.match(dot.title, /NOT TESTED/);
    assert.equal(dot.className, 'status-dot status-dot-disconnected');
});
test('disabled agent never shows connected even with stale probe', () => {
    const dot = banner([{id:'a', enabled:0, connection_status:'CONNECTED', provider:'test'}], 'a');
    assert.match(dot.title, /DISABLED/);
    assert.equal(dot.className, 'status-dot status-dot-disconnected');
});
test('verified connected selected agent retains its connected status', () => {
    const dot = banner([{id:'a', enabled:1, connection_status:'CONNECTED', provider:'test'}], 'a');
    assert.match(dot.title, /CONNECTED/);
    assert.equal(dot.className, 'status-dot status-dot-connected');
});
