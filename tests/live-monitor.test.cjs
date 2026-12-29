const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function loadMonitor() {
  const code = fs.readFileSync(path.join(__dirname, '..', 'web', 'static', 'snmk-live-monitor.js'), 'utf8');
  const elements = new Map();
  const makeEl = (id) => ({
    id,
    textContent: '',
    innerHTML: '',
    title: '',
    disabled: false,
    dataset: {},
    style: { setProperty() {} },
    classList: { toggle() {}, add() {}, remove() {} },
    childNodes: [],
    setAttribute() {},
    removeAttribute() {},
    addEventListener() {},
    appendChild() {},
    focus() {},
  });
  const context = {
    window: {},
    document: {
      readyState: 'complete',
      hidden: false,
      getElementById: (id) => {
        if (!elements.has(id)) elements.set(id, makeEl(id));
        return elements.get(id);
      },
      querySelectorAll: () => [],
      createElementNS: () => makeEl('svg'),
      addEventListener: () => {},
    },
    setInterval: () => 1,
    clearInterval: () => {},
    Date,
    Math,
    Number,
    String,
    Array,
    Set,
    Object,
  };
  vm.createContext(context);
  vm.runInContext(code, context);
  return { api: context.window.SNMKLiveMonitor, elements };
}

test('dynamic progress colour bands follow exact specification', () => {
  const { api } = loadMonitor();
  assert.equal(api.getProgressColor(0, 'RUNNING'), '#428BFF');
  assert.equal(api.getProgressColor(25, 'RUNNING'), '#428BFF');
  assert.equal(api.getProgressColor(26, 'RUNNING'), '#00E5FF');
  assert.equal(api.getProgressColor(50, 'RUNNING'), '#00E5FF');
  assert.equal(api.getProgressColor(51, 'RUNNING'), '#A855F7');
  assert.equal(api.getProgressColor(75, 'RUNNING'), '#A855F7');
  assert.equal(api.getProgressColor(76, 'RUNNING'), '#1AE2CB');
  assert.equal(api.getProgressColor(99, 'RUNNING'), '#1AE2CB');
  // RUNNING at 100% must NEVER show emerald green before backend confirms COMPLETED
  assert.equal(api.getProgressColor(100, 'RUNNING'), '#1AE2CB');
  assert.equal(api.getProgressColor(100, 'COMPLETED'), '#00E6A0');
  assert.equal(api.getProgressColor(40, 'FAILED'), '#FF304F');
  assert.equal(api.getProgressColor(40, 'CANCELLED'), '#FFB640');
});

test('updateFromScan clamps progress and never invents 50% when missing', () => {
  const { api } = loadMonitor();
  api.updateFromScan({ id: 's1', status: 'RUNNING', progress_percent: null, target_url: 'https://example.com' });
  assert.equal(api.getState().progress, null);
  assert.equal(api.getState().status, 'RUNNING');

  api.updateFromScan({ id: 's1', status: 'RUNNING', progress_percent: -10 });
  assert.equal(api.getState().progress, 0);

  api.updateFromScan({ id: 's1', status: 'RUNNING', progress_percent: 150 });
  assert.equal(api.getState().progress, 100);
});

test('stale findings and lifecycle responses from another scan are rejected', () => {
  const { api } = loadMonitor();
  api.updateFromScan({ id: 'scan_new', status: 'RUNNING', progress_percent: 30 });
  api.updateFindings([{ id: 'f1', severity: 'CRITICAL' }], 'scan_old');
  assert.equal(api.getState().findings.critical, null);

  api.updateFindings([{ id: 'f2', severity: 'CRITICAL' }, { id: 'f2', severity: 'CRITICAL' }, { id: 'f3', severity: 'HIGH' }], 'scan_new');
  assert.equal(api.getState().findings.critical, 1);
  assert.equal(api.getState().findings.high, 1);
});

test('reset clears sensitive state back to IDLE', () => {
  const { api } = loadMonitor();
  api.updateFromScan({ id: 's1', status: 'RUNNING', progress_percent: 60, target_url: 'https://example.com' });
  api.reset();
  assert.equal(api.getState().scanId, null);
  assert.equal(api.getState().status, 'IDLE');
  assert.equal(api.getState().progress, 0);
  assert.equal(api.getState().findings.critical, null);
});
