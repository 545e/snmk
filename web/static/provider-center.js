// The API Keys route owns this component. No secrets are read or cached here.
(() => {
    const icon = d => '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linejoin="round" stroke-linecap="round" stroke-width="2"><path d="'+d+'"/></svg>';
    const shield = icon('M12 2 3 5Q3 17 12 22Q21 17 21 5Z');
    const key = icon('M14 12a5 5 0 1 0-2-2L2 20v2h4v-3h3v-2h2Z');
    const nav = [
        ['Overview','dashboard','M3 10 12 2 21 10V22H15V14H9V22H3Z'],
        ['Assessments','assessments','M5 5H19V22H5Z M9 2H15V7H9Z M9 12H15 M9 17H15'],
        ['MAP','map','M2 7 12 2 22 7 12 12Z M2 12 12 17 22 12 M2 17 12 22 22 17'],
        ['File Forensics','forensics','M14 21H4V2H14L19 7V10 M20 16a4 4 0 1 1-8 0 4 4 0 0 1 8 0M19 19L23 23'],
        ['Reports','reports','M4 21V10M10 21V3M16 21V7M22 21V14'],
        ['AI Models','ai_models','M5 5H19V19H5Z M9 9H15V15H9Z M9 2V5M15 2V5M2 9H5M2 15H5M19 9H22M19 15H22M9 19V22M15 19V22'],
        ['Copilot','copilot','M2 4H22V18H8L2 22Z'],
        ['AI Lab','ai_lab','M8 2H16 M10 2V10L3 21H21L14 10V2M8 15H16'],
    ];
    const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const fmt = t => t && Number.isFinite(Date.parse(t)) ? new Date(t).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'}) : 'Unavailable';
    const symbols = {groq:'groq',ollama:'OL',virustotal:'∑',github:'GH',github_status:'GH',shodan:'◉',hibp:';–'};

    const tabs = ['Connection','Usage','Diagnostics'];
    const line = (label,value) => '<div class="line"><span>'+esc(label)+'</span><b>'+esc(value ?? 'Unavailable')+'</b></div>';
    function status(x) {
        if (x.skipped) return ['idle','− Skipped'];
        if (x.enabled === false || x.enabled === 0) return ['idle','− Disabled'];
        if (x.testing) return ['busy','◌ Testing'];
        if (!x.id) return ['idle','− Not configured'];
        if (x.status === 'CONNECTED' && x.last_tested_at) {
            const age=Date.now()-Date.parse(x.last_tested_at);
            return age>=0 && age<86400000 ? ['ok','✓ Connected'] : ['warn','◷ Stale'];
        }
        if (['AUTHENTICATION_FAILED','FAILED','UNREACHABLE','ERROR'].includes(x.status)) return ['fail','⚠ Failed'];
        if (['RATE_LIMITED','DEGRADED','EXPIRED','STALE'].includes(x.status)) return ['warn',x.status.replaceAll('_',' ')];
        return ['warn','○ Untested'];
    }
    function tile(x){
        const id=x.provider_id;
        const cat=x.category||'';
        const size=34;
        if (typeof root !== 'undefined' && root.SNMKProviderIcons && typeof root.SNMKProviderIcons.renderProviderIconHtml === 'function') {
            return root.SNMKProviderIcons.renderProviderIconHtml(id, cat, size, x.name || x.provider_id, x.status);
        }
        return '<div class="logo '+(Object.hasOwn(symbols,id)?id:'')+'">'+esc(Object.hasOwn(symbols,id)?symbols[id]:x.name.slice(0,2).toUpperCase())+'</div>';
    }
    class ProviderCenter extends HTMLElement {
        connectedCallback() {
            const root=this.attachShadow({mode:'open'});
            root.innerHTML=`<link rel="stylesheet" href="/static/provider-center.css?v=6.1">
            <div class="shell"><nav><div class="brand row">${shield}<div>SNMK<span>VAPT</span></div><b class="badge">V6.1</b></div>
            ${nav.map(([n,v,d])=>'<button data-nav="'+v+'">'+icon(d)+n+'</button>').join('')}
            <small>Settings</small><button class="primary" aria-current="page" data-action="home">${key}API Keys &amp; Secrets</button>
            <button data-nav="audit">${icon('M5 2H15L20 7V22H5Z M9 10H16M9 15H16')}Audit Logs</button>
            <button data-action="classic">All tools &amp; settings</button></nav>
            <div><header><button class="menu" aria-label="Navigation" data-action="nav">☰</button> Workspace / Settings <i class="spacer"></i><b class="badge" id="env"></b></header>
            <main><div class="title"><div><h1>API Keys &amp; Secrets</h1><p>Manage provider credentials in one place.</p></div>
            <div class="row"><button class="action" data-action="refresh">&#x21bb; &nbsp; Refresh All</button><button class="action primary" data-action="all">${icon('M6 3L20 12 6 21Z')} Test All Connections</button></div></div>
            <div class="health" role="status"></div>
            <div class="layout"><section class="list"><div class="tools"><input type="search" placeholder="⌕  Search providers" aria-label="Search providers"><select aria-label="Category" id="category"></select>
            <select aria-label="Status" id="status"><option value="">Status / Capability</option><option>Connected</option><option>Failed</option><option>Untested</option><option>Skipped</option><option>Disabled</option><option>Stale</option><option>Missing credentials</option><option>Local</option><option>Cloud</option><option>OAuth Supported</option><option>MCP Supported</option><option>Free Keyless</option><option>Free API Key</option><option>Freemium</option><option>Paid</option><option>Expiring Credentials</option><option>Subscription Required</option></select>
            <label><input type="checkbox"> Configured only</label></div><div class="grid"></div></section>
            <section class="panel" aria-label="Provider details"></section></div></main></div></div><dialog></dialog>`;
            this.q=s=>root.querySelector(s);
            this.tab=0;
            this.profiles=new Map();
            this.items=[];
            root.addEventListener('input',e=>{if(e.target.closest('.tools')) this.render()});
            root.addEventListener('click',e=>this.click(e.target.closest('button')));
            root.addEventListener('keydown',e=>{
                if(e.target.matches('[role=tab]') && ['ArrowRight','ArrowLeft'].includes(e.key)){
                    this.tab=(this.tab+(e.key==='ArrowRight'?1:2))%3;
                    this.panel();this.q('[aria-selected=true]').focus();
                }
                if(e.key==='Escape' && !this.q('dialog').open)this.back();
            });
        }
        update(providers,profiles,demo=false){
            this.running?.abort();this.progress='';this.demo=demo;
            this.q('#env').textContent=demo?'DEMO DATA':'V6.1';
            this.toggleAttribute('data-demo',demo);
            const map=new Map(providers.map(p=>[p.provider_id,{...p,profiles:[]}]));
            for(const profile of profiles){
                const id=profile.provider_id;
                if(!map.has(id))map.set(id,{provider_id:id,display_name:profile.display_name,category:profile.category,profiles:[]});
                map.get(id).profiles.push(profile);
            }
            this.items=Array.from(map.values()).map(p=>{
                const a=p.profiles.find(i=>i.id===this.profiles.get(p.provider_id))||p.profiles.find(i=>i.config?.is_default)||p.profiles[0];
                return {...p,...a,name:p.display_name||p.provider_id,local:p.provider_id==='ollama'};
            });
            const sel=this.q('#category'), old=sel.value;
            sel.innerHTML='<option value="">Category</option>'+Array.from(new Set(this.items.map(i=>i.category).filter(Boolean))).map(c=>'<option value="'+esc(c)+'">'+esc(c.replaceAll('_',' '))+'</option>').join('');
            sel.value=old;
            this.render();
        }
        render(){
            const filter=this.q('#status').value,cat=this.q('#category').value,search=this.q('[type=search]').value.trim().toLowerCase();
            const visible=this.items.filter(x=>(!this.q('[type=checkbox]').checked||x.id)&&(!cat||cat===x.category)
                && [x.name,x.provider_id,x.category].join(' ').toLowerCase().includes(search)
                && (!filter||(filter==='Missing credentials'?!x.id:filter==='Local'?x.local:filter==='Cloud'?!x.local:filter==='OAuth Supported'?Boolean(window.SNMKApiMcpV76?.getProvider(x.provider_id)?.oauth):filter==='MCP Supported'?Boolean(window.SNMKApiMcpV76?.getProvider(x.provider_id)?.mcp):filter==='Free Keyless'?(x.free_tier==='free_keyless'):filter==='Free API Key'?(x.free_tier==='free_key_required'):filter==='Freemium'?(x.free_tier==='freemium'):filter==='Paid'?(x.free_tier==='paid'):filter==='Expiring Credentials'?['expiring_soon','expired','revoked'].includes(window.SNMKApiMcpV76?.getProvider(x.provider_id)?.expiry?.status):filter==='Subscription Required'?Boolean(window.SNMKApiMcpV76?.getProvider(x.provider_id)?.quota_cost?.billing_required):status(x)[1].toLowerCase().includes(filter.toLowerCase()))));
            if(!visible.includes(this.active))this.active=visible.find(x=>x.provider_id===this.selected)||visible[0];
            this.selected=this.active?.provider_id;
            const count=key=>this.items.filter(x=>status(x)[0]===key).length;
            const n=this.items.length, ok=count('ok'),bad=count('fail'),skip=this.items.filter(i=>i.skipped).length;
            const parts=[['#1eeab4',ok,'connected'],['#ffbf38',bad,'failed'],['#b8c6d9',skip,'skipped'],['#92a9c5',n-ok-bad-skip,this.items.every(i=>!i.id)?'not configured':'other']].filter(a=>a[1]||a[2]!=='other');
            this.q('[data-action=all]').disabled=!!this.demo;this.q('.health').innerHTML='<div class="meter">'+parts.map(([c,k])=>'<i style="color:'+c+';flex:'+k+'"></i>').join('')+'</div><div class="stats"><strong>Provider health</strong><span>'+n+' providers</span>'+parts.map(([c,k,t])=>'<span style="color:'+c+'">'+k+' '+t+'</span>').join('')+'<i class="spacer"></i>'+esc(this.progress||(this.demo?'✓ Test complete':'Current status'))+'</div>';
            this.q('.grid').innerHTML=visible.map(x=>{
                const [color,label]=status(x);
                const detail=x.skipped|| (x.status==='AUTHENTICATION_FAILED'?(this.demo?'401 · Invalid key':'Authentication failed'):x.last_tested_at && x.latency_ms!=null?x.latency_ms+' ms'+(x.category==='ai_provider'?(x.local?' · Local':' · Cloud'):''):x.id?'View details':'Configure');
                return '<div class="wrap"><button class="card" data-card="'+this.items.indexOf(x)+'" aria-pressed="'+(x===this.active)+'">'+tile(x)+'<span class="meta"><b class="name">'+esc(x.name)+'</b><b class="'+color+'">'+esc(label)+'</b><span>'+esc(detail)+'</span></span></button><button class="dots" aria-label="Actions for '+esc(x.name)+'" data-actions="'+this.items.indexOf(x)+'">•••</button></div>';
            }).join('')||'<p>No matching providers. <button class="link" data-action="reset">Clear filters</button></p>';
            this.panel();
        }
        panel(){
            const x=this.active,p=this.q('.panel');
            p.hidden=!x;
            if(!x){this.q('.layout').classList.remove('detail');return;}
            const [color,label]=status(x),disabled=this.demo||this.running;
            const btn=(a,t,off=false,cls='link')=>'<button class="'+cls+'" data-action="'+a+'" '+(off?'disabled':'')+'>'+t+'</button>';
            const enabled=!!x.enabled;
            const uses=Array.isArray(x.used_by)?x.used_by:[];
            const summary=x.local?'Local provider':x.id&&Object.keys(x.masked_credentials||{}).length?'🔒  ••••••••••••••••':x.id?'Profile configured':'Missing credentials';
            const url=/^https:\/\//i.test(x.documentation_url||'')?'<a target="_blank" rel="noopener noreferrer" href="'+esc(x.documentation_url)+'">API Docs</a>':'';
            const body=[
                '<div><b>'+(x.local?'Connection':'API key')+'</b><div class="box line">'+summary+'</div></div>'+btn('configure',x.id?'Update credentials':'Configure',disabled)+
                '<div class="line"><b>Last test</b><b class="'+color+'">'+esc(x.last_tested_at?label+(x.latency_ms!=null?' · '+x.latency_ms+' ms':''):'Untested')+'</b></div>'+
                '<div><b>Used by</b><div class="box">'+(uses.length?uses.map(u=>'<div class="line">'+esc(u)+'</div>').join(''):line('Module links','Unavailable'))+'</div></div>',
                '<div class="box">'+line('Requests today',x.usage?.today)+line('This month',x.usage?.month)+line('Remaining quota',x.usage?.remaining)+line('Limit resets',fmt(x.usage?.reset))+line('Tokens',x.usage?.tokens)+line('Cost',x.usage?.cost)+'</div><p>Unavailable means the provider has no verified data for this profile.</p>',
                '<div class="box">'+line('Last test',fmt(x.last_tested_at))+line('Last successful test',fmt(x.last_success_at))+line('Current status',label)+line('Credential source',x.id?(x.local?'Local':'Secret store'):'None')+line('Last rotation',fmt(x.last_rotation_at))+line('Expiry',fmt(x.expires_at))+line('Profile',x.id?x.display_name:'None')+'</div>'+btn('audit','View audit history',this.demo)
            ][this.tab];
            p.innerHTML=btn('back','← Providers',false,'back link')+'<div class="row">'+tile(x)+'<h2>'+esc(x.name)+'</h2><i class="spacer"></i>'+
                '<button class="switch" role="switch" aria-label="Enable provider" aria-checked="'+enabled+'" data-action="toggle" '+(disabled||!x.id?'disabled':'')+'></button>'+(enabled?'Enabled':'Off')+'</div>'+
                (x.profiles.length>1?'<select aria-label="Profile">'+x.profiles.map(i=>'<option value="'+esc(i.id)+'" '+(i.id===x.id?'selected':'')+'>'+esc(i.display_name)+'</option>').join('')+'</select>':'')+
                '<div class="tabs" role="tablist">'+tabs.map((t,i)=>'<button role="tab" aria-selected="'+(i===this.tab)+'" data-tab="'+i+'">'+t+'</button>').join('')+'</div>'+body+
                '<div class="footer">'+url+btn('one','Test Connection',disabled||!enabled||!this.safe(x),'action')+'</div>'+
                (!this.safe(x)&&x.id?'<small>Automatic checks unavailable for this provider.</small>':'');
            const sel=p.querySelector('select');
            if(sel)sel.disabled=!!this.running;
            if(sel)sel.onchange=()=>{this.profiles.set(x.provider_id,sel.value);this.update(_apiKeysState.providers,_apiKeysState.integrations)};
        }
        safe(x){return this.demo||x.safe_readiness === true}
        back(){this.q('.layout').classList.remove('detail');this.render();this.q('[aria-pressed=true]')?.focus()}
        async click(b){
            if(!b||b.disabled)return;
            const {card,action,nav,tab,actions}=b.dataset;
            const dialog=this.q('dialog');
            if(dialog.open)dialog.close();
            if(actions!=null){
                this.active=this.items[+actions];this.tab=0;
                this.panel();
                const off=this.demo||this.running?'disabled':'';
                dialog.innerHTML='<b>'+esc(this.active.name)+'</b><button data-action="configure" '+off+'>Configure</button>'+
                  (this.active.id?'<button data-action="rotate" '+off+'>Rotate credential</button><button data-action="remove" '+off+'>Remove configuration</button>':'')+
                  '<button data-action="close">Close</button>';
                dialog.showModal();return;
            }
            if(nav){this.running?.abort();this.q('nav').classList.remove('open');if(nav==='copilot'){this.classic();openAiCopilotDrawer();}else navToView(nav);return;}
            if(card!=null){
                this.active=this.items[+card];this.tab=0;
                this.q('.layout').classList.add('detail');this.render();
                this.q('[aria-selected=true]').focus({preventScroll:true});
                if(matchMedia('(max-width:980px)').matches)this.q('.panel').scrollIntoView();
                return;
            }
            if(tab!=null){this.tab=+tab;this.panel();this.q('[aria-selected=true]').focus();return;}
            const x=this.active;
            switch(action){
                case 'home':this.q('nav').classList.remove('open');this.back();break;
                case 'nav':this.q('nav').classList.toggle('open');break;
                case 'classic':this.classic();break;
                case 'back':this.back();break;
                case 'audit':navToView('audit');break;
                case 'reset':this.q('input').value='';this.q('[type=checkbox]').checked=false;this.q('#category').value=this.q('#status').value='';this.render();break;
                case 'configure':if(!this.demo){if(x.id)openEditApiKeyModal(x.id);else openAddApiKeyModal(x.provider_id);}break;
                case 'rotate':if(!this.demo)openRotateKeyModal(x.id,x.name);break;
                case 'remove':if(!this.demo)await deleteIntegrationKey(x.id,x.name);break;
                case 'toggle':if(!this.demo)await toggleIntegrationKey(x.id,!x.enabled);break;
                case 'refresh':if(!this.running){this.progress='';await loadApiKeysUI(true);}break;
                case 'one':case 'all':await this.run(action==='all');break;
            }
        }
        classic(){this.hidden=true;this.style.display='none';this.q('nav').classList.remove('open')}
        async run(all){
            if(this.demo)return;
            if(this.running){this.running.abort();return}
            const targets=all?[...this.items]:[this.active];
            if(all&&!confirm('Check the selected profiles of '+targets.length+' providers? Only enabled, supported read-only checks will run. Provider limits apply.'))return;
            const run=this.running=new AbortController();
            const button=this.q('[data-action=all]');
            button.textContent='Cancel checks';
            let done=0,checked=0;
            for(const x of targets){
                if(run.signal.aborted||!this.items.includes(x))break;
                this.progress='Checking '+(++done)+' / '+targets.length;
                x.skipped=!x.id?'Missing credentials':!x.enabled?'Disabled':!this.safe(x)?'No automatic probe':'';
                if(x.skipped)continue;
                x.testing=true;this.render();
                const req=new AbortController(),timer=setTimeout(()=>req.abort(),15000);
                const stop=()=>req.abort();
                run.signal.addEventListener('abort',stop);
                try{
                    const r=await apiFetch('/api/integrations/'+encodeURIComponent(x.id)+'/test',{method:'POST',signal:req.signal});
                    if(!r.ok)throw Error();
                    const result=await r.json();
                    if(result.status==='STALE'){x.status='STALE';x.last_tested_at=null;x.latency_ms=null}
                    else if(!run.signal.aborted){
                        x.status=result.status;x.last_tested_at=result.checked_at;x.latency_ms=result.latency_ms;
                        if(result.success)x.last_success_at=result.checked_at;
                        checked++;
                    }
                }catch{if(!run.signal.aborted){x.status='ERROR';x.latency_ms=null;x.last_tested_at=null}}
                finally{clearTimeout(timer);run.signal.removeEventListener('abort',stop);x.testing=false}
            }
            this.progress=run.signal.aborted?'Cancelled':checked?'Test complete':'No completed checks';
            this.running=null;button.innerHTML=icon('M6 3L20 12 6 21Z')+' Test All Connections';this.render();
        }
    }
    customElements.define('snmk-provider-center',ProviderCenter);
})();
