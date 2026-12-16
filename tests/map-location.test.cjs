const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const root=path.join(__dirname,'../web/static');
const {callingRegion,validateCoordinates,projectCoordinates}=require(path.join(root,'map-location.js'));
test('Indian calling code',()=>assert.equal(callingRegion('+91'),'India'));
test('shared calling code labels a numbering plan',()=>assert.match(callingRegion('+1'),/shared/));
test('full phone number is not looked up',()=>assert.equal(callingRegion('+919999999999'),null));
test('origin projection',()=>assert.deepEqual(projectCoordinates({latitude:0,longitude:0,accuracy:5}),{x:180,y:90}));
test('boundary projection',()=>assert.deepEqual(projectCoordinates({latitude:90,longitude:-180,accuracy:5}),{x:0,y:0}));
test('reject out-of-range latitude',()=>assert.throws(()=>validateCoordinates({latitude:91,longitude:0,accuracy:1})));
test('reject infinite longitude',()=>assert.throws(()=>validateCoordinates({latitude:0,longitude:Infinity,accuracy:1})));
test('reject negative accuracy',()=>assert.throws(()=>validateCoordinates({latitude:0,longitude:0,accuracy:-1})));
test('local-only CSP and no number input',()=>{
 const html=fs.readFileSync(path.join(root,'map-location.html'),'utf8');
 assert.match(html,/connect-src 'none'/);
 assert.doesNotMatch(html,/<input\b/i);
});
test('location requested only on click; clear discards late callback',()=>{
 const ids=['latitude','longitude','accuracy','pin','locate','clear','location-status','calling-code','region'];
 const elements=Object.fromEntries(ids.map(id=>[id,{textContent:'',handlers:{},attributes:{},addEventListener(e,h){this.handlers[e]=h},setAttribute(k,v){this.attributes[k]=v},removeAttribute(k){delete this.attributes[k]}}]));
 let calls=0,success;
 vm.runInNewContext(fs.readFileSync(path.join(root,'map-location.js'),'utf8'),{
  document:{getElementById:id=>elements[id]},
  window:{isSecureContext:true,addEventListener(){}},
  navigator:{geolocation:{getCurrentPosition(cb){calls++;success=cb}}}
 });
 assert.equal(calls,0);
 elements.locate.handlers.click();
 assert.equal(calls,1);
 elements.clear.handlers.click();
 success({coords:{latitude:1,longitude:2,accuracy:100}});
 assert.equal(elements.latitude.textContent,'—');
 assert.equal(elements.pin.attributes.visibility,'hidden');
});
