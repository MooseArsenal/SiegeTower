/* Siege Tower — the engagement loop: detection coverage, the append-only
   engagement log, the engagement report, the scope guard and the exercise
   scenario hand-off.

   Loaded after app.js and built on its helpers (state, api, $, PB). Everything
   here that shows imported or typed text builds DOM nodes and sets textContent;
   nothing in this file assigns markup from data. */
(function(){
'use strict';

/* ── Small DOM helpers (text nodes only) ──────────────────────── */
function h(tag, cls, text){
  const n=document.createElement(tag);
  if(cls) n.className=cls;
  if(text!=null) n.textContent=String(text);
  return n;
}
function clear(n){ while(n && n.firstChild) n.removeChild(n.firstChild); }
async function jsonOf(res){ try{ return await res.json(); }catch(e){ return {}; } }
function detailOf(d, fallback){
  return (d && typeof d.detail==='string') ? d.detail : fallback;
}
function canEdit(){ return !!CURRENT_USER && CURRENT_USER.role!=='viewer'; }

/* ── 1. Detection coverage ────────────────────────────────────── */
const COV_LABEL={detected:'likely detected',partial:'partly detected',missed:'blind spot',none:'no data'};
const COV_ORDER=['detected','partial','missed','none'];
const cov={imported:false, techniques:{}, info:null, filter:'all', showBlind:false};

function covCombine(a,b){ return (a==null||a===b)?b:'partial'; }
// Mirrors server/coverage.py status_for(): exact id, else the parent's status
// for a sub-technique, else a summary of the sub-techniques the layer covers.
function covStatus(tid){
  const t=cov.techniques||{};
  if(!cov.imported||!tid) return {status:'none',via:null};
  if(t[tid]) return {status:t[tid],via:null};
  if(tid.indexOf('.')>0){
    const parent=tid.split('.')[0];
    return t[parent]?{status:t[parent],via:'parent'}:{status:'none',via:null};
  }
  let s=null;
  Object.keys(t).forEach(k=>{ if(k.indexOf(tid+'.')===0) s=covCombine(s,t[k]); });
  return s?{status:s,via:'sub-techniques'}:{status:'none',via:null};
}
function covBadge(tid){
  const c=covStatus(tid);
  const b=h('span','cov-badge cov-'+c.status, COV_LABEL[c.status]);
  b.title = c.via==='parent' ? 'From the parent technique in the coverage layer'
    : c.via==='sub-techniques' ? 'Summarised from this technique\'s sub-techniques in the coverage layer'
    : cov.imported ? 'From the imported detection coverage layer' : 'No detection coverage imported';
  return b;
}

async function covLoad(){
  cov.imported=false; cov.techniques={}; cov.info=null;
  if(state.engagementId){
    try{
      const r=await api('/api/engagements/'+encodeURIComponent(state.engagementId)+'/coverage');
      if(r.ok){ const d=await r.json(); cov.imported=!!d.imported; cov.techniques=d.techniques||{}; cov.info=d; }
    }catch(e){}
  }
  covRender(); covDecorateBoard(); covDecorateExec();
}

function covPlanCounts(){
  const n={detected:0,partial:0,missed:0,none:0};
  state.plan.forEach(s=>{ n[covStatus(s.tid).status]++; });
  return n;
}

function covRender(){
  const counts=$('#covCounts'), note=$('#covNote'), blind=$('#covBlind');
  if(!counts) return;
  clear(counts);
  const n=covPlanCounts();
  COV_ORDER.forEach(k=>{
    const chip=h('span','cov-count cov-'+k);
    chip.appendChild(h('b','tnum',n[k]));
    chip.appendChild(document.createTextNode(' '+COV_LABEL[k]));
    counts.appendChild(chip);
  });
  $('#covClearBtn').hidden=!(cov.imported && canEdit());
  $('#covImportBtn').hidden=!canEdit();
  $('#covBlindBtn').disabled=!cov.imported;
  $('#covBlindBtn').setAttribute('aria-pressed', String(cov.showBlind));
  clear(note);
  if(cov.imported && cov.info){
    const i=cov.info, st=i.stats||{};
    note.appendChild(h('span','cov-how','How this layer was read: '));
    note.appendChild(document.createTextNode(i.interpretation_note||''));
    const bits=[];
    if(i.layer_name) bits.push('Layer: '+i.layer_name);
    bits.push((st.techniques||0)+' technique(s)');
    if(st.retired_ids_mapped) bits.push(st.retired_ids_mapped+' retired id(s) mapped to current ones');
    if(st.unknown_to_index) bits.push(st.unknown_to_index+' id(s) not in the ATT&CK index');
    if(st.skipped_no_result) bits.push(st.skipped_no_result+' entr'+(st.skipped_no_result===1?'y':'ies')+' without a usable result');
    if(i.imported_at) bits.push('imported '+String(i.imported_at).slice(0,16).replace('T',' ')+' UTC');
    note.appendChild(h('div','cov-meta',bits.join(' · ')));
  } else {
    note.textContent = state.engagementId
      ? 'No detection coverage imported. Import an ATT&CK Navigator layer from the blue team to see which steps are likely to be caught.'
      : 'Save the engagement, then import an ATT&CK Navigator layer describing detection coverage.';
  }
  clear(blind); blind.hidden=!(cov.imported && cov.showBlind);
  if(!blind.hidden){
    const list=(cov.info&&cov.info.blind_spots)||[];
    blind.appendChild(h('div','cov-blind-h', list.length
      ? list.length+' blind-spot technique(s) in the coverage layer. Add one to the plan to test the gap on purpose.'
      : 'The coverage layer marks no technique as a blind spot.'));
    list.forEach(b=>{
      const row=h('div','cov-blind-row');
      row.appendChild(h('span','tid',b.technique_id));
      row.appendChild(h('span','cov-blind-name',b.name||'Unknown technique'));
      const inPlan=state.plan.some(s=>s.tid===b.technique_id);
      if(inPlan){ row.appendChild(h('span','cov-blind-state','in the plan')); }
      else if(PB[b.technique_id] && canEdit()){
        const add=h('button','dl-btn','Add to plan'); add.type='button';
        add.onclick=()=>{ addPiece(b.technique_id); };
        row.appendChild(add);
      } else {
        row.appendChild(h('span','cov-blind-state', PB[b.technique_id]?'':'no playbook entry'));
      }
      blind.appendChild(row);
    });
  }
}

function covDecorateBoard(){
  const board=$('#board'); if(!board) return;
  board.querySelectorAll('.slot').forEach(node=>{
    const slot=state.plan.find(s=>s.uid===node.dataset.uid); if(!slot) return;
    const top=node.querySelector('.st-top'); if(!top) return;
    const old=top.querySelector('.cov-badge'); if(old) old.remove();
    top.appendChild(covBadge(slot.tid));
    const st=covStatus(slot.tid).status;
    node.classList.toggle('cov-hidden', cov.filter!=='all' && cov.filter!==st);
  });
  covRender();
}
function covDecorateExec(){
  const top=document.querySelector('#execPanel .xh-top'); if(!top) return;
  const slot=state.plan[state.execIndex]; if(!slot) return;
  const old=top.querySelector('.cov-badge'); if(old) old.remove();
  top.appendChild(covBadge(slot.tid));
}

async function covImport(input){
  const note=$('#covNote');
  if(!input.files||!input.files[0]) return;
  try{
    if(!state.engagementId){ await saveEngagement(); }
    if(!state.engagementId){ note.textContent='Save the engagement first.'; return; }
    const fd=new FormData(); fd.append('file',input.files[0]); fd.append('engagement_id',state.engagementId);
    note.textContent='Importing…';
    const r=await api('/api/imports/coverage',{method:'POST',body:fd});
    const d=await jsonOf(r);
    if(!r.ok){ note.textContent=detailOf(d,'Import failed.'); return; }
    await covLoad();
  }catch(e){ note.textContent='Import failed.'; }
  finally{ input.value=''; }
}
async function covClear(){
  if(!state.engagementId) return;
  try{ await api('/api/engagements/'+encodeURIComponent(state.engagementId)+'/coverage',{method:'DELETE'}); }catch(e){}
  cov.showBlind=false;
  await covLoad();
}

function covInit(){
  if(!$('#covPanel')) return;
  $('#covImportBtn').onclick=()=>$('#covFile').click();
  $('#covFile').onchange=e=>covImport(e.target);
  $('#covClearBtn').onclick=covClear;
  $('#covBlindBtn').onclick=()=>{ cov.showBlind=!cov.showBlind; covRender(); };
  $('#covFilter').onchange=e=>{ cov.filter=e.target.value; covDecorateBoard(); };
  covRender();
}

/* ── Hooks called from app.js ─────────────────────────────────── */
window.stLoop={
  afterBoard(){ covDecorateBoard(); },
  afterExecPanel(){ covDecorateExec(); },
  onEngagement(){ cov.showBlind=false; covLoad(); },
};
covInit();
})();
