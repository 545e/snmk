const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname,'../web/static');
const html = fs.readFileSync(path.join(root,'assessment-review.html'),'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(root,'assessment-review.webmanifest'),'utf8'));
test('scoped manifest launches only the manual review page',()=>{
  assert.equal(manifest.start_url,'/static/assessment-review.html');
  assert.equal(manifest.scope,manifest.start_url);
  assert.equal(manifest.id,manifest.start_url);
  assert.equal(manifest.display,'standalone');
  assert.match(html,/rel="manifest" href="\/static\/assessment-review\.webmanifest"/);
});
test('manifest icon resolves to an existing local asset',()=>{
  for(const icon of manifest.icons){
    assert.match(icon.src,/^\/static\/[a-zA-Z0-9._-]+$/);
    assert(fs.existsSync(path.join(root,icon.src.slice('/static/'.length))));
  }
});
test('mobile viewport and touch controls are defined',()=>{
  assert.match(html,/width=device-width, initial-scale=1, viewport-fit=cover/);
  assert.match(html,/button,input,select\{min-height:44px\}/);
  assert.match(html,/@media\(max-width:560px\)/);
  assert.match(html,/env\(safe-area-inset-bottom\)/);
});
test('manual review page retains restricted network policy',()=>{
  assert.match(html,/connect-src 'none'/);
  assert.match(html,/form-action 'none'/);
  assert.doesNotMatch(html,/serviceWorker\.register/);
});
