'use strict';
const fields = Object.freeze({title:160,asset:160,severity:20,evidence:240,review:20,reason:600,owner:120,action:600,status:20});
const allowed = Object.freeze({severity:['Unknown','Info','Low','Medium','High','Critical'],review:['Needs review','Accepted','Dismissed'],status:['Open','In progress','Resolved']});
function validateRecord(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('Invalid record.');
    const record = {};
    for (const [key,max] of Object.entries(fields)) {
        const value = raw[key];
        if (typeof value !== 'string' || value.length > max) throw Error('Invalid field: '+key);
        record[key] = value.trim();
        if (allowed[key] && !allowed[key].includes(record[key])) throw Error('Invalid selection: '+key);
    }
    if (!record.title || !record.asset) throw Error('Title and asset label are required.');
    if (record.review !== 'Needs review' && (!record.evidence || !record.reason)) throw Error('Review decisions require an evidence reference and rationale.');
    if (record.status === 'Resolved' && (!record.owner || !record.action)) throw Error('Resolved status requires an owner and remediation action.');
    return record;
}
function parseReview(text) {
    if (typeof text !== 'string' || text.length > 1000000) throw Error('File exceeds review size limit.');
    const input = JSON.parse(text);
    if (!input || input.format !== 'snmk-manual-review-v1' || !Array.isArray(input.records) || input.records.length > 500) throw Error('Invalid review file format or too many records.');
    return input.records.map(validateRecord);
}
function summarize(records) {
    return {total:records.length,pending:records.filter(r=>r.review==='Needs review').length,accepted:records.filter(r=>r.review==='Accepted').length,remediation:records.filter(r=>r.review==='Accepted'&&r.status!=='Resolved').length};
}
if (typeof module !== 'undefined') module.exports = {validateRecord,parseReview,summarize};
if (typeof document !== 'undefined') {
    const el=id=>document.getElementById(id);
    let records=[], editing=null;
    const notify=message=>el('notice').textContent=message;
    const clear=()=>{el('finding-form').reset();editing=null;};
    function render() {
        for(const [id,count] of Object.entries(summarize(records))) el(id).textContent=count;
        const tbody=el('records');tbody.replaceChildren();
        const filter=el('filter').value;
        records.forEach((r,i)=>{
            if(filter!=='All'&&r.review!==filter)return;
            const tr=document.createElement('tr');
            for(const text of [r.title+' / '+r.asset,r.severity+' / '+r.review,r.status+(r.owner?' / '+r.owner:'')]){
                const td=document.createElement('td');td.textContent=text;tr.append(td);
            }
            const cell=document.createElement('td');
            for(const [label,handler] of [
                ['Edit',()=>{editing=i;for(const key of Object.keys(fields))el(key).value=r[key];el('title').focus();}],
                ['Delete',()=>{if(!window.confirm('Delete this local review record?'))return;records.splice(i,1);clear();render();notify('Record deleted.');}]
            ]){
                const button=document.createElement('button');button.type='button';button.textContent=label;button.addEventListener('click',handler);cell.append(button);
            }
            tr.append(cell);tbody.append(tr);
        });
        el('empty').hidden=tbody.children.length!==0;
    }
    el('finding-form').addEventListener('submit',event=>{
        event.preventDefault();
        try{
            const record=validateRecord(Object.fromEntries(Object.keys(fields).map(key=>[key,el(key).value])));
            if(editing===null){if(records.length>=500)throw Error('Review limit is 500 records.');records.push(record);}
            else records[editing]=record;
            clear();render();notify('Record saved in this session.');
        }catch(error){notify(error.message);}
    });
    el('cancel').addEventListener('click',clear);
    el('filter').addEventListener('change',render);
    el('export').addEventListener('click',()=>{
        const blob=new Blob([JSON.stringify({format:'snmk-manual-review-v1',records},null,2)],{type:'application/json'});
        const url=URL.createObjectURL(blob);
        const link=document.createElement('a');link.href=url;link.download='snmk-manual-review.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
        notify('Review export requested.');
    });
    el('import').addEventListener('click',()=>el('file').click());
    el('file').addEventListener('change',async()=>{
        const file=el('file').files[0];if(!file)return;
        try{
            if(file.size>1000000)throw Error('File exceeds review size limit.');
            const incoming=parseReview(await file.text());
            if(records.length&&!window.confirm('Replace the current local records with this file?'))return;
            records=incoming;clear();render();notify('Review file loaded.');
        }catch(error){notify('Import failed: '+error.message);}
        finally{el('file').value='';}
    });
    render();
}
