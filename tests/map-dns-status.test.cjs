const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../web/static/map.js'), 'utf8');
const start = source.indexOf('async function runDnsLookup()');
const handler = source.slice(start, source.indexOf('// 12.', start));

test('Resolve Records shows pending, failed and empty states without stale security labels', async () => {
    const nodes = {};
    const document = {
        getElementById: id => nodes[id] ??= {style: {}},
        createElement: () => ({setAttribute() {}, appendChild(child) { this.child = child; }})
    };
    const input = document.getElementById('dnsTargetInput');
    input.value = 'example.invalid';
    const table = document.getElementById('dnsRecordsTableBody');
    table.replaceChildren = row => { table.message = row.child.textContent; };
    let rejectRequest;
    const ctx = vm.createContext({document, AbortController, setTimeout, clearTimeout,
        apiFetch: () => new Promise((resolve, reject) => { rejectRequest = reject; })});
    vm.runInContext(handler, ctx);
    for (const [error, message] of [[{status:403}, /denied/], [{code:'timeout'}, /timed out/], [{status:401}, /Sign in/]]) {
        const pending = ctx.runDnsLookup();
        assert.match(table.message, /Waiting/);
        assert.equal(nodes.dnsResolveButton.disabled, true);
        rejectRequest(error);
        await pending;
        assert.match(table.message, message);
        assert.equal(nodes.dnsResolveButton.disabled, false);
        assert.equal(input.readOnly, false);
        assert.equal(nodes.dnsSecStatusDisplay.textContent, 'Not checked');
    }
    ctx.apiFetch = async () => ({json: () => ({records: []})});
    await ctx.runDnsLookup();
    assert.match(table.message, /No DNS records/);
});
