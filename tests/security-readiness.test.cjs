const test = require("node:test");
const assert = require("node:assert/strict");
const { summarize, buildActionPlan, initialize } = require("../web/static/security_readiness.js");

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

test("export separates remaining tasks and self-reported completion", () => {
    const plan = buildActionPlan([
        { label: "Enable MFA", checked: false },
        { label: "Verify backups", checked: true }
    ], "2026-12-20");
    assert.match(plan, /1 of 2 self-reported checks complete/);
    assert.ok(plan.includes("Remaining actions:\n- Enable MFA"));
    assert.ok(plan.includes("Completed (self-reported):\n- Verify backups"));
    assert.match(plan, /Not an audit/);
    assert.match(buildActionPlan([{ label: "MFA", checked: true }], "date"), /No remaining checklist items/);
});

test("remediation guidance is exported only for unfinished checks", () => {
    const plan = buildActionPlan([
        { label: "MFA", checked: false, guidance: "Enable MFA in account settings." },
        { label: "Backup", checked: true, guidance: "Restore a test file." }
    ], "2026-12-20");
    assert.ok(plan.includes("- MFA\n  Next step: Enable MFA in account settings."));
    assert.ok(plan.includes("Completed (self-reported):\n- Backup"));
    assert.ok(!plan.includes("Next step: Restore a test file."));
});

test("task filter changes visibility without changing completion or export", () => {
    const make = (title) => {
        const row = { style: {}, querySelector: () => ({ textContent: title }) };
        return { checked: false, row, closest: () => row,
            addEventListener(event, fn) { this[event] = fn; } };
    };
    const inputs = [make("MFA"), make("Backup")];
    const control = () => ({ addEventListener(event, fn) { this[event] = fn; } });
    const summary = {}, progress = {}, filter = control(), reset = control(), download = control();
    const root = {
        dataset: {},
        querySelectorAll: () => inputs,
        querySelector: selector => ({
            "[data-readiness-summary]": summary, "progress": progress,
            "[data-readiness-reset]": reset, "[data-readiness-filter]": filter,
            "[data-readiness-export]": download
        }[selector])
    };
    let plan;
    initialize(root, text => { plan = text; });
    inputs[0].checked = true;
    inputs[0].change();
    filter.value = "pending";
    filter.change();
    assert.equal(inputs[0].row.style.display, "none");
    assert.equal(inputs[1].row.style.display, "flex");
    assert.equal(progress.value, 1);
    download.click();
    assert.match(plan, /Completed \(self-reported\):\n- MFA/);
    assert.match(plan, /Remaining actions:\n- Backup/);
    filter.value = "completed";
    filter.change();
    assert.equal(inputs[0].row.style.display, "flex");
    assert.equal(inputs[1].row.style.display, "none");
    reset.click();
    assert.equal(filter.value, "all");
    assert.equal(progress.value, 0);
    assert.ok(inputs.every(input => input.row.style.display === "flex"));
});
