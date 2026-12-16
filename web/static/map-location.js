'use strict';
const regions = Object.freeze({
    '+91': 'India',
    '+1': 'North American Numbering Plan (shared region)',
    '+44': 'United Kingdom numbering plan',
    '+61': 'Australia numbering plan',
    '+971': 'United Arab Emirates'
});
function callingRegion(prefix) {
    return Object.hasOwn(regions,prefix) ? regions[prefix] : null;
}
function validateCoordinates(coords) {
    if(!coords || !Number.isFinite(coords.latitude) || coords.latitude < -90 || coords.latitude > 90 ||
        !Number.isFinite(coords.longitude) || coords.longitude < -180 || coords.longitude > 180 ||
        !Number.isFinite(coords.accuracy) || coords.accuracy < 0) throw Error('Invalid browser coordinates.');
    return {latitude:coords.latitude,longitude:coords.longitude,accuracy:coords.accuracy};
}
function projectCoordinates(coords) {
    const {latitude,longitude}=validateCoordinates(coords);
    return {x:longitude+180,y:90-latitude};
}
if(typeof module!=='undefined')module.exports={callingRegion,validateCoordinates,projectCoordinates};
if(typeof document!=='undefined'){
    const el=id=>document.getElementById(id);
    let generation=0;
    function reset(){
        generation++;
        for(const id of ['latitude','longitude','accuracy'])el(id).textContent='—';
        el('pin').setAttribute('visibility','hidden');
        el('pin').removeAttribute('cx');el('pin').removeAttribute('cy');
        el('locate').disabled=false;
    }
    el('calling-code').addEventListener('change',()=>{el('region').textContent=callingRegion(el('calling-code').value)||'—';});
    el('clear').addEventListener('click',()=>{reset();el('location-status').textContent='Location cleared.';});
    el('locate').addEventListener('click',()=>{
        reset();
        if(!window.isSecureContext || !navigator.geolocation){
            el('location-status').textContent='Browser location requires a secure context and geolocation support.';return;
        }
        const request=generation;
        el('locate').disabled=true;
        el('location-status').textContent='Waiting for your browser location permission.';
        navigator.geolocation.getCurrentPosition(position=>{
            if(request!==generation)return;
            try{
                const coords=validateCoordinates(position.coords);
                const pin=projectCoordinates(coords);
                el('latitude').textContent=coords.latitude.toFixed(4)+'°';
                el('longitude').textContent=coords.longitude.toFixed(4)+'°';
                el('accuracy').textContent=Math.round(coords.accuracy)+' m';
                el('pin').setAttribute('cx',pin.x);el('pin').setAttribute('cy',pin.y);
                el('pin').setAttribute('visibility','visible');
                el('location-status').textContent='Location available locally. Clear it when finished.';
            }catch(error){reset();el('location-status').textContent=error.message;}
            finally{el('locate').disabled=false;}
        },error=>{
            if(request!==generation)return;
            reset();
            el('location-status').textContent=error.code===1?'Location permission was denied.':error.code===3?'Location request timed out. Try again.':'Location is unavailable.';
        },{enableHighAccuracy:false,timeout:15000,maximumAge:0});
    });
    window.addEventListener('pagehide',()=>{reset();el('location-status').textContent='Location cleared.';});
}
