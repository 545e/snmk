const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const html = fs.readFileSync(path.join(__dirname, '..', 'web', 'static', 'index.html'), 'utf8');
const appJs = fs.readFileSync(path.join(__dirname, '..', 'web', 'static', 'app.js'), 'utf8');

test('duplicate MAP Intelligence V5 UI is completely removed from index.html', () => {
    assert.ok(!html.includes('id="navItemMapV5"'), 'navItemMapV5 should be removed');
    assert.ok(!html.includes('id="viewMapV5"'), 'viewMapV5 should be removed');
    assert.ok(!html.includes('MAP Intelligence'), 'MAP Intelligence label should be removed');
    assert.ok(!html.includes('map-v5.css'), 'map-v5.css should not be loaded');
    assert.ok(!html.includes('map-v5.js'), 'map-v5.js should not be loaded');
});

test('original MAP (NET-AI) navigation and view remain intact', () => {
    assert.ok(html.includes('id="navItemMap"'), 'original navItemMap must remain');
    assert.ok(html.includes('NET-AI'), 'NET-AI badge must remain');
    assert.ok(html.includes('id="viewMapV4"'), 'original viewMapV4 must remain');
    assert.ok(html.includes('id="viewMap"'), 'legacy viewMap must remain');
    const mapNavMatches = html.match(/onclick="navToView\('map'\)"/g) || [];
    assert.ok(mapNavMatches.length >= 1, 'original MAP nav click handler must remain');
});

test('app.js redirects legacy mapv5/map-v5/map_v5 routes cleanly to original map', () => {
    assert.ok(!appJs.includes("'viewMapV5'"), 'no route should point to removed viewMapV5');
    assert.ok(!appJs.includes('initMapV5'), 'initMapV5 should not be invoked');
    assert.ok(!appJs.includes('MAP / MAP Intelligence V5'), 'breadcrumb for MAP Intelligence V5 should be removed');
    assert.ok(appJs.includes("'mapv5': 'viewMapV4'"), 'mapv5 must map to viewMapV4');
    assert.ok(appJs.includes("'map-v5': 'viewMapV4'"), 'map-v5 must map to viewMapV4');
    assert.ok(appJs.includes("'map_v5': 'viewMapV4'"), 'map_v5 must map to viewMapV4');
    assert.ok(appJs.includes("window.history.replaceState(null, '', '#/map')"), 'legacy hash must replaceState cleanly to #/map');
});
