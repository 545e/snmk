const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const source = require('node:fs').readFileSync(require('node:path').join(__dirname, '../web/static/map.js'), 'utf8');
function panel(apiFetch) {
    const body = {
        getAttribute() { return this.busy; },
        setAttribute(key, value) { this.busy = value; },
        replaceChildren(row) { this.message = row?.child.textContent; }
    };
    const button = {};
    const document = {
        getElementById: id => id === 'targetInput' || id === 'routeTargetInput' ? {value:'example.invalid'} : body,
        querySelector: () => button,
        createElement: () => ({style:{}, setAttribute() {}, appendChild(child) { this.child = child; }})
    };
    const context = vm.createContext({document, apiFetch, AbortController, clearTimeout});
    context.setTimeout = fn => { context.expire = fn; };
    vm.runInContext(source.slice(source.indexOf('async function runRouteTrace()'), source.indexOf('// 13.', source.indexOf('async function runRouteTrace()'))), context);
    return {body, button, context};
}
test('failed responses clear busy state and hide server details', async () => {
    for (const [status, expected] of [[401,/Sign in/],[403,/Access denied/],[422,/Invalid/],[500,/failed/]]) {
        const {body,button,context} = panel(async () => { throw Object.assign(new Error('private'), {status}); });
        await context.runRouteTrace();
        assert.match(body.message, expected);
        assert.doesNotMatch(body.message, /private/);
        assert.equal(body.busy, 'false');
        assert.equal(button.disabled, false);
    }
});
test('stalled body times out, blocks duplicate clicks and allows a retry', async () => {
    let calls = 0;
    const {body,button,context} = panel(async (_, {signal}) => {
        calls++;
        return {json: () => calls > 1 ? {hops:[]} : new Promise((resolve,reject) => {
            signal.addEventListener('abort', () => reject(new Error('aborted')));
        })};
    });
    const pending = context.runRouteTrace();
    await context.runRouteTrace();
    assert.equal(button.disabled, true);
    assert.equal(calls, 1);
    context.expire();
    await pending;
    assert.match(body.message, /Timed out/);
    assert.equal(button.disabled, false);
    await context.runRouteTrace();
    assert.match(body.message, /No route hops/);
});
