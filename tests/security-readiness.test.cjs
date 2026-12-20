const test = require("node:test");
const assert = require("node:assert/strict");
const { summarize, initialize } = require("../web/static/security_readiness.js");

test("completion counts are accurate without a security score", () => {
    assert.deepEqual(summarize([true, false, true]), { total: 3, completed: 2, remaining: 1 });
    assert.deepEqual(summarize([]), { total: 0, completed: 0, remaining: 0 });
});

test("checklist updates and resets; initialization is idempotent", () => {
    const inputs = Array.from({ length: 8 }, () => ({
        checked: true, listeners: {},
        addEventListener(event, fn) { this.listeners[event] = fn; }
    }));
    const summary = {}, progress = {}, reset = {
        addEventListener(event, fn) { this[event] = fn; }
    };
    const root = {
        dataset: {},
        querySelectorAll() { return inputs; },
        querySelector(selector) {
            return { "[data-readiness-summary]": summary, "progress": progress,
                "[data-readiness-reset]": reset }[selector];
        }
    };
    initialize(root);
    assert.equal(progress.value, 0);
    assert.equal(progress.max, 8);
    inputs[0].checked = true;
    inputs[0].listeners.change();
    assert.equal(progress.value, 1);
    assert.match(summary.textContent, /1 of 8/);
    initialize(root);
    assert.equal(progress.value, 1);
    reset.click();
    assert.equal(progress.value, 0);
    assert.ok(inputs.every(input => !input.checked));
});
