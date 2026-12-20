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

/* ── 2. Engagement log (append-only) ──────────────────────────── */
const LOG_OUTCOMES=[['succeeded','Succeeded'],['attempted','Attempted'],['stopped','Stopped']];
const LOG_LABEL={succeeded:'Succeeded',attempted:'Attempted',stopped:'Stopped'};
const elog={entries:[], msg:''};

async function logLoad(){
  elog.entries=[];
  if(state.engagementId){
    try{
      const r=await api('/api/engagements/'+encodeURIComponent(state.engagementId)+'/log');
      if(r.ok) elog.entries=(await r.json()).entries||[];
    }catch(e){}
  }
  logRender();
}
function stamp(iso){ return String(iso||'').slice(0,19).replace('T',' ')+' UTC'; }

function logEntryNode(e){
  const row=h('div','log-entry'+(e.superseded_by?' superseded':''));
  const head=h('div','log-entry-head');
  head.appendChild(h('span','log-when',stamp(e.at)));
  head.appendChild(h('span','log-oc log-oc-'+e.outcome, LOG_LABEL[e.outcome]||e.outcome));
  head.appendChild(h('span','log-who',e.operator||'—'));
  if(e.target) head.appendChild(h('span','log-target','target: '+e.target));
  row.appendChild(head);
  if(e.notes) row.appendChild(h('div','log-notes',e.notes));
  if(e.evidence_ref){
    row.appendChild(h('div','log-ev','evidence: '+e.evidence_ref+(e.evidence_sha256?'  ·  sha256 '+e.evidence_sha256:'')));
  }
  if(e.supersedes) row.appendChild(h('div','log-flag','Corrects an earlier entry.'));
  if(e.superseded_by) row.appendChild(h('div','log-flag','Superseded by a later entry — kept for the record.'));
  return row;
}

function logField(label, node){
  const f=h('div','dfield'); f.appendChild(h('label',null,label)); f.appendChild(node); return f;
}

function logRender(){
  const panel=document.querySelector('#execPanel .ex-body'); if(!panel) return;
  const slot=state.plan[state.execIndex]; if(!slot) return;
  let box=panel.querySelector('.log-box');
  if(!box){
    box=h('div','log-box doc-form');
    const after=panel.querySelector('.doc-form');
    if(after && after.nextSibling) panel.insertBefore(box, after.nextSibling); else panel.appendChild(box);
  }
  clear(box);
  box.appendChild(h('div','df-h','Engagement log — what actually happened'));
  box.appendChild(h('p','log-help','Append-only: each entry is stamped with the server time and your account. '
    +'Entries are never edited or deleted; to fix one, add a correction that supersedes it.'));
  const mine=elog.entries.filter(e=>e.step_uid===slot.uid);
  const list=h('div','log-list');
  if(!mine.length) list.appendChild(h('div','log-empty','No log entries for this step yet.'));
  mine.forEach(e=>list.appendChild(logEntryNode(e)));
  box.appendChild(list);
  if(!canEdit()) return;

  const form=h('div','log-form');
  const oc=h('select'); oc.id='logOutcome';
  LOG_OUTCOMES.forEach(([v,l])=>{ const o=h('option',null,l); o.value=v; oc.appendChild(o); });
  const target=h('input'); target.id='logTarget'; target.maxLength=255; target.autocomplete='off';
  target.placeholder='host, IP or URL this was run against';
  const notes=h('textarea'); notes.id='logNotes'; notes.rows=3; notes.maxLength=20000;
  notes.placeholder='What was done and what happened';
  const ev=h('input'); ev.id='logEvidence'; ev.maxLength=255; ev.autocomplete='off';
  ev.placeholder='evidence reference — a file name or ticket id (no upload)';
  const sha=h('input'); sha.id='logSha'; sha.maxLength=64; sha.autocomplete='off'; sha.spellcheck=false;
  sha.placeholder='optional SHA-256 of that evidence file (64 hex characters)';
  const sup=h('select'); sup.id='logSupersedes';
  const none=h('option',null,'New entry (corrects nothing)'); none.value=''; sup.appendChild(none);
  mine.filter(e=>!e.superseded_by).forEach(e=>{
    const o=h('option',null,'Correct the entry of '+stamp(e.at)+' ('+(LOG_LABEL[e.outcome]||e.outcome)+')');
    o.value=e.id; sup.appendChild(o);
  });
  const row=h('div','log-row');
  row.appendChild(logField('Outcome',oc)); row.appendChild(logField('Target',target));
  form.appendChild(row);
  form.appendChild(logField('Notes',notes));
  const row2=h('div','log-row');
  row2.appendChild(logField('Evidence reference',ev)); row2.appendChild(logField('SHA-256',sha));
  form.appendChild(row2);
  form.appendChild(logField('Correction',sup));
  const bar=h('div','log-bar');
  const add=h('button','btn btn-ghost','Append to log'); add.type='button'; add.id='logAppend';
  const msg=h('span','fe-note',elog.msg); msg.id='logMsg';
  add.onclick=()=>logAppend(slot.uid);
  bar.appendChild(add); bar.appendChild(msg);
  form.appendChild(bar);
  box.appendChild(form);
}

async function logAppend(stepUid){
  const msg=$('#logMsg'); const say=t=>{ elog.msg=t; if(msg) msg.textContent=t; };
  const sha=$('#logSha').value.trim();
  if(sha && !/^[0-9a-fA-F]{64}$/.test(sha)){ say('The SHA-256 must be 64 hexadecimal characters.'); return; }
  if(sha && !$('#logEvidence').value.trim()){ say('Add the evidence reference the SHA-256 belongs to.'); return; }
  const body={step_uid:stepUid, outcome:$('#logOutcome').value};
  const target=$('#logTarget').value.trim(), notes=$('#logNotes').value.trim(), ev=$('#logEvidence').value.trim();
  if(target) body.target=target;
  if(notes) body.notes=notes;
  if(ev) body.evidence_ref=ev;
  if(sha) body.evidence_sha256=sha;
  if($('#logSupersedes').value) body.supersedes=$('#logSupersedes').value;
  say('Saving…');
  try{
    // The step has to exist in the saved plan before it can be logged against.
    if(!(await saveEngagement())){ say('Could not save the engagement, so nothing was logged.'); return; }
    const r=await api('/api/engagements/'+encodeURIComponent(state.engagementId)+'/log',
      {method:'POST',body:JSON.stringify(body)});
    const d=await jsonOf(r);
    if(!r.ok){ say(detailOf(d,'The entry was not accepted. Check the target and evidence fields for unusual characters.')); return; }
    elog.msg='Logged.';
    await logLoad();
  }catch(e){ say('Could not reach the server; nothing was logged.'); }
}

/* ── 3. Engagement report (HTML / PDF download) ───────────────── */
function saveBlob(blob, filename){
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a'); a.href=url; a.download=filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1500);
}
function safeBase(){ return ($('#fName').value||'engagement').replace(/[^\w.-]+/g,'_'); }

async function reportDownload(fmt){
  const note=$('#repDlNote');
  if(!state.engagementId){ if(note) note.textContent='Save the engagement first to download.'; return; }
  if(note) note.textContent='Preparing…';
  try{
    const r=await api('/api/engagements/'+encodeURIComponent(state.engagementId)+'/engagement-report?format='+fmt);
    if(!r.ok){ if(note) note.textContent='Download failed.'; return; }
    // Saved as a file, never opened in this page: the report holds client text.
    saveBlob(await r.blob(), safeBase()+'.engagement-report.'+fmt);
    if(note) note.textContent='';
  }catch(e){ if(note) note.textContent='Download failed.'; }
}
document.querySelectorAll('[data-engrep]').forEach(b=>{ b.onclick=()=>reportDownload(b.dataset.engrep); });

/* ── 4. Scope guard on findings ───────────────────────────────── */
const SCOPE_LABEL={'in':'in scope','out':'out of scope','unknown':'scope unknown'};

function scopeAfterImport(d, note){
  if(!d || !d.scope || !note) return;
  const s=d.scope;
  let t='Imported '+d.imported+' finding(s) from '+d.source+': '+s.in_scope+' in scope, '
    +s.out_of_scope+' out of scope, '+s.unknown+' unknown.';
  if(s.held_back) t+=' The '+s.held_back+' out-of-scope finding(s) are kept here but held back from '
    +'plans, reports and exports until you choose to include them.';
  note.textContent=t;
}

function scopeChip(sc){
  const held=sc.status==='out' && sc.held_back;
  const chip=h('span','scope-chip scope-'+sc.status, SCOPE_LABEL[sc.status]+(held?' · held back':(sc.included_by_decision?' · included':'')));
  return chip;
}

function scopeDecorateList(){
  const nodes=document.querySelectorAll('#findItems .find-item');
  nodes.forEach((node,i)=>{
    const f=findState.items[i]; if(!f || !f.scope) return;
    const meta=node.querySelector('.fi-meta'); if(!meta) return;
    meta.appendChild(scopeChip(f.scope));
  });
}

function scopeBanner(f){
  const ed=$('#findEditor'); if(!ed) return;
  const old=ed.querySelector('.scope-banner'); if(old) old.remove();
  if(!f || !f.scope) return;
  const sc=f.scope;
  const box=h('div','scope-banner scope-'+sc.status);
  const head=h('div','scope-banner-h');
  head.appendChild(scopeChip(sc));
  head.appendChild(h('span',null, sc.status==='out'
    ? (sc.held_back ? 'Held back from plans, reports and exports.' : 'Included by a recorded decision.')
    : sc.status==='in' ? 'Every affected asset is inside the rules of engagement.'
    : 'Could not be placed inside or outside the rules of engagement. It is kept in reports; check it.'));
  box.appendChild(head);
  (sc.assets||[]).forEach(a=>{
    const row=h('div','scope-asset');
    row.appendChild(h('span','scope-asset-name',a.asset));
    row.appendChild(h('span','scope-asset-why',SCOPE_LABEL[a.status]+' — '+a.reason));
    box.appendChild(row);
  });
  if(sc.decision){
    box.appendChild(h('div','scope-decision',
      (sc.decision.include?'Included':'Held back')+' by '+sc.decision.by+' on '
      +String(sc.decision.at||'').slice(0,16).replace('T',' ')+' UTC — reason: '+sc.decision.reason));
  }
  if(sc.status==='out' && canEdit()){
    const form=h('div','scope-form');
    const reason=h('input'); reason.maxLength=500; reason.autocomplete='off';
    reason.placeholder = sc.held_back ? 'Why this out-of-scope finding should be included (recorded and audited)'
                                      : 'Why it should be held back again (recorded and audited)';
    const btn=h('button','btn btn-ghost', sc.held_back?'Include it anyway':'Hold it back again'); btn.type='button';
    const msg=h('span','fe-note','');
    btn.onclick=async()=>{
      const why=reason.value.trim();
      if(why.length<3){ msg.textContent='Give a reason; the decision is logged with it.'; return; }
      msg.textContent='Saving…';
      try{
        const r=await api('/api/findings/'+encodeURIComponent(f.id)+'/scope-decision',
          {method:'POST',body:JSON.stringify({include:!!sc.held_back,reason:why})});
        const d=await jsonOf(r);
        if(!r.ok){ msg.textContent=detailOf(d,'The decision was not recorded.'); return; }
        await loadFindingsList();
        scopeBanner(d);
      }catch(e){ msg.textContent='Could not reach the server; nothing was changed.'; }
    };
    form.appendChild(reason); form.appendChild(btn); form.appendChild(msg);
    box.appendChild(form);
  }
  ed.insertBefore(box, ed.firstChild);
}

/* ── 5. Exercise scenario hand-off (scrubbed, download only) ──── */
const scn={data:null, notes:false};

function scnOpen(){
  scn.data=null; scn.notes=false;
  $('#scnScrim').classList.add('open');
  scnRender('Preparing the preview…');
  scnFetch();
}
function scnClose(){ $('#scnScrim').classList.remove('open'); scn.data=null; }

async function scnFetch(){
  scn.data=null;
  try{
    if(!state.engagementId){ scnRender('Save the engagement first.'); return; }
    const r=await api('/api/engagements/'+encodeURIComponent(state.engagementId)+'/scenario-export',
      {method:'POST',body:JSON.stringify({include_notes:scn.notes})});
    const d=await jsonOf(r);
    if(!r.ok){ scnRender(detailOf(d, r.status===403?'Exporting a scenario needs the operator role.':'The scenario could not be built.')); return; }
    scn.data=d; scnRender('');
  }catch(e){ scnRender('Could not reach the server.'); }
}

function scnRender(message){
  const body=$('#scnBody'); if(!body) return;
  clear(body);
  body.appendChild(h('p','scn-lead','Turns the saved plan into a scenario file that Gauntlet imports (Scenarios → Import YAML). '
    +'The file is built from an allow-list: ATT&CK technique ids and names, tactics, step order, the generic playbook text '
    +'that ships with Siege Tower, outcome values and CWE ids. Systems appear as neutral placeholders such as HOST-1 and NET-1; '
    +'times are step offsets, not dates.'));
  body.appendChild(h('p','scn-lead','Siege Tower sends nothing over the network. The preview below is the exact file; '
    +'it leaves this machine only if you download it and pass it on.'));

  const opt=h('label','scn-opt');
  const box=h('input'); box.type='checkbox'; box.id='scnNotes'; box.checked=scn.notes;
  box.onchange=()=>{ scn.notes=box.checked; scnRender('Preparing the preview…'); scnFetch(); };
  opt.appendChild(box);
  opt.appendChild(h('span',null,'Include operator notes (free text, pattern-scrubbed)'));
  body.appendChild(opt);
  body.appendChild(h('p','scn-warn'+(scn.notes?' on':''),
    'Free-text notes are left out by default. If you include them, known values from this engagement and common patterns '
    +'(addresses, host names, URLs, e-mail addresses, credentials, tokens, phone numbers) are replaced — but pattern scrubbing '
    +'of free text cannot be guaranteed. A person\'s name or an unusual secret has no pattern. Read every line of the preview first.'));

  if(message){ body.appendChild(h('p','scn-msg',message)); }
  const d=scn.data;
  if(!d) return;

  const out=d.left_out||[];
  if(out.length){
    const det=h('details','scn-left');
    det.appendChild(h('summary',null,'Always left out ('+out.length+')'));
    const ul=h('ul'); out.forEach(x=>ul.appendChild(h('li',null,x))); det.appendChild(ul);
    body.appendChild(det);
  }
  const sm=d.summary||{}, ph=sm.placeholders||{};
  const phText=Object.keys(ph).map(k=>ph[k]+' × '+k).join(', ')||'none';
  body.appendChild(h('div','scn-stats', (sm.injects||0)+' inject(s) · '+(sm.techniques||0)+' technique(s) · placeholders: '+phText
    +' · '+d.bytes+' bytes · sha256 '+d.sha256));
  body.appendChild(h('div','scn-pre-h','Preview — exactly what will be downloaded ('+d.filename+')'));
  const pre=h('pre','scn-pre',d.content); pre.id='scnPreview'; pre.tabIndex=0;
  body.appendChild(pre);
  const bar=h('div','scn-bar');
  const dl=h('button','btn btn-primary','Download '+d.filename); dl.type='button'; dl.id='scnDownload';
  // The file is made from the previewed text itself — not fetched again.
  dl.onclick=()=>saveBlob(new Blob([d.content],{type:'application/x-yaml;charset=utf-8'}), d.filename);
  bar.appendChild(dl);
  bar.appendChild(h('span','fe-note', d.free_text_included ? 'Includes pattern-scrubbed notes — check the preview.' : 'No free text included.'));
  body.appendChild(bar);
}

(function scnInit(){
  const b=$('#scnBtn'); if(!b) return;
  b.onclick=scnOpen;
  $('#scnClose').onclick=scnClose;
  $('#scnScrim').onclick=e=>{ if(e.target===$('#scnScrim')) scnClose(); };
})();

/* ── Hooks called from app.js ─────────────────────────────────── */
window.stLoop={
  afterImport(d,note){ scopeAfterImport(d,note); },
  afterFindingsList(){ scopeDecorateList(); },
  afterFindingEditor(f){ scopeBanner(f); },
  afterBoard(){ covDecorateBoard(); },
  afterExecPanel(){ covDecorateExec(); elog.msg=''; logRender(); },
  onEngagement(){ cov.showBlind=false; covLoad(); logLoad(); },
};
covInit();
})();
