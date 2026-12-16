'use strict';
(() => {
    // Force the existing authenticated API client to use this app's origin on this page.
    window.SNMK_API_BASE_URL = window.location.origin;
    const api = '/api/network/local-location/help';
    const el = id => document.getElementById(id);
    let configured = false;
    let generation = 0;
    let busy = false;
    function controls() {
        el('local').disabled = busy;
        el('ai').disabled = busy || !configured;
        el('refresh').disabled = busy;
    }
    function fail(error) {
        return error?.status === 401 || error?.status === 403
            ? 'Sign in as an authorized SNMK operator to use location help.'
            : 'Location help API unavailable. Check the SNMK backend.';
    }
    async function refresh() {
        if(busy)return;
        const current=++generation;busy=true;controls();
        try {
            const info=await window.SNMK.api.get(api+'/capabilities',{retries:0});
            if(current!==generation)return;
            configured=info?.ai_configured===true;
            el('api-status').textContent=configured?'API ready • AI provider configured (connection not yet tested)':'API ready • AI provider not configured';
        }catch(error){configured=false;el('api-status').textContent=fail(error);}
        finally{busy=false;controls();}
    }
    async function advise(useAI) {
        if(busy || (useAI&&!configured))return;
        busy=true;controls();el('mode').textContent='Getting guidance…';el('guidance').textContent='';
        try {
            const data=await window.SNMK.api.post(api+'/advise',{topic:el('topic').value,use_ai:useAI},{retries:0,timeout:25000});
            if(typeof data?.guidance!=='string')throw Error('Invalid response');
            el('mode').textContent=data.mode==='ai_selected_guidance'?'AI-selected approved guidance':data.ai_status==='unavailable'?'AI response unavailable • Local guidance':data.ai_status==='not_configured'?'AI not configured • Local guidance':'Local guidance';
            el('guidance').textContent=data.guidance;
        }catch(error){el('mode').textContent=fail(error);}
        finally{busy=false;controls();}
    }
    el('local').addEventListener('click',()=>advise(false));
    el('ai').addEventListener('click',()=>advise(true));
    el('refresh').addEventListener('click',refresh);
    refresh();
})();
