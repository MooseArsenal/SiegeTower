let SIEGE = {};  // populated from /api/bootstrap at boot

/* ── Static metadata ──────────────────────────────────────────── */
const OBJ_ICONS = {
  initial_foothold:'M12 2l3 7h7l-5.5 4.5L18 21l-6-4-6 4 1.5-7.5L2 9h7z',
  domain_admin:'M12 2l7 4v6c0 4-3 7.5-7 10-4-2.5-7-6-7-10V6z',
  data_exfiltration:'M4 7h16M4 12h10M4 17h7M20 14l-4 4 4 4M22 18h-8',
  ransomware_simulation:'M5 11h14v10H5zM8 11V8a4 4 0 018 0v3M12 15v3',
  cloud_takeover:'M6 16a4 4 0 010-8 6 6 0 0111-2 4 4 0 011 8H6zM12 12v4M10 14h4',
  email_compromise:'M3 6h18v12H3zM3 6l9 7 9-7',
};
const OBJ_DESC = {
  initial_foothold:'First code execution on a host inside scope.',
  domain_admin:'Domain-wide privileged control of Active Directory.',
  data_exfiltration:'Demonstrate exfiltration of sensitive data.',
  ransomware_simulation:'Show impact reach with reversible, signed-off actions.',
  cloud_takeover:'Tenant / cloud administrator control.',
  email_compromise:'Access to target mailboxes and messaging.',
};
const BOX_DESC = {
  black:'No prior knowledge. Start from the public edge.',
  grey:'Partial knowledge — usually a low-privilege foothold.',
  white:'Full knowledge, source, and standing access.',
};
const TACTIC_LABEL = {
  'reconnaissance':'Reconnaissance','resource-development':'Resource Dev','initial-access':'Initial Access',
  'execution':'Execution','persistence':'Persistence','privilege-escalation':'Privilege Escalation',
  'stealth':'Stealth','defense-impairment':'Defense Impairment',
  'defense-evasion':'Defense Evasion', /* retired by MITRE; kept for saved engagements */
  'credential-access':'Credential Access','discovery':'Discovery',
  'lateral-movement':'Lateral Movement','collection':'Collection','command-and-control':'C2',
  'exfiltration':'Exfiltration','impact':'Impact',
};
const TACTIC_COLOR = {
  'reconnaissance':'#6B7F8C','initial-access':'#9C3B2E','execution':'#A9822C','persistence':'#7A6A9C',
  'privilege-escalation':'#B06A2E','defense-evasion':'#7C6A55','stealth':'#7C6A55',
  'defense-impairment':'#6A5A7C','resource-development':'#6B5B41','credential-access':'#4E7C6B',
  'discovery':'#3C5A6B','lateral-movement':'#8A6D3B','collection':'#5E6B2C',
  'command-and-control':'#6B5B41','exfiltration':'#97362A','impact':'#5A3A3A',
};
const OUTCOMES = ['attempted','succeeded','fell_back','failed','blocked','skipped'];
const OUTCOME_LABEL = {attempted:'Attempted',succeeded:'Succeeded',fell_back:'Fell back',
  failed:'Failed',blocked:'Blocked',skipped:'Skipped',not_started:'Not started'};


/* ── State ────────────────────────────────────────────────────── */
const state = {
  view:'home', authorized:false,
  objective:'domain_admin', box:'grey',
  platforms:new Set(['windows','active_directory']), restrictions:new Set(),
  plan:[], logs:{}, open:new Set(), seededFrom:null, palFilter:'', engagementId:null, status:'active',
  aiPlanNotes:null,  // AI-drafted plan notes the user chose to keep (saved with the engagement)
};
let _uid = 1; const uid = () => 's' + (_uid++);
const PB = {}; (SIEGE.playbook||[]).forEach(p => PB[p.technique_id] = p);
// A plan may hold a technique the playbook has no entry for (the API accepts any
// ATT&CK id). Render a neutral stand-in rather than failing to open the engagement.
// The id is escaped here because the templates below interpolate play fields as HTML.
function playOf(tid){
  return PB[tid] || { technique_id: esc(tid), name: 'Technique not in the playbook', missing: true,
    summary: 'The playbook has no entry for this technique, so there are no steps, tools or estimates to show. The step stays in the plan; remove it or replace it with a play from the board.',
    tactic: '', est_minutes: 0, objective: '—', prerequisite_note: '—', success_indicator: '—', detection: '—', steps: [], recommended_tools: [], fallback_technique_ids: [], provides: [], requires: [] };
}

/* Per-step documentation records. logs[uid] = {outcome, operator, notes, evidence[], targets[], startedAt, completedAt} */
const RESOLVED = new Set(['succeeded','fell_back','failed','blocked','skipped']);
const BAD = new Set(['failed','blocked']);
function ensureLog(u){ if(!state.logs[u]) state.logs[u]={outcome:undefined,operator:'',notes:'',evidence:[],targets:[],startedAt:null,completedAt:null}; return state.logs[u]; }
function outcomeOf(u){ return state.logs[u] ? state.logs[u].outcome : undefined; }
function nowStamp(){ return new Date().toISOString().slice(0,16).replace('T',' '); }

const $ = s => document.querySelector(s);
const el = (t,c,h)=>{const e=document.createElement(t); if(c)e.className=c; if(h!=null)e.innerHTML=h; return e;};
const svg = p => `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="${p}"/></svg>`;
const titleCase = s => (s||'').replace(/[_-]/g,' ').replace(/\b\w/g,c=>c.toUpperCase());
// Escape for HTML text AND attribute contexts (quotes included).
const esc = s => String(s==null?'':s)
  .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
  .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
const currentResult = () => SIEGE.results[`${state.objective}|${state.box}`];

/* ── Auth / API layer ─────────────────────────────────────────── */
let AUTH_TOKEN = null;
try { AUTH_TOKEN = sessionStorage.getItem('siege_token'); } catch (e) {}
let CURRENT_USER = null;

function setToken(t){
  AUTH_TOKEN = t;
  try { t ? sessionStorage.setItem('siege_token', t) : sessionStorage.removeItem('siege_token'); } catch (e) {}
}

// Every API call goes through here: attaches the bearer token, sets JSON
// content-type, and bounces to the login screen on 401.
async function api(path, opts){
  opts = opts || {};
  const headers = Object.assign({}, opts.headers || {});
  if (AUTH_TOKEN) headers['Authorization'] = 'Bearer ' + AUTH_TOKEN;
  // Don't force JSON on FormData — the browser must set the multipart boundary.
  const isForm = (typeof FormData !== 'undefined') && (opts.body instanceof FormData);
  if (opts.body && !isForm && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 401){ setToken(null); CURRENT_USER = null; showLogin(); throw new Error('unauthorized'); }
  return res;
}

/* ── Theme (light / dark) ─────────────────────────────────────── */
/* theme.js (loaded in <head>) applies the stored choice before first paint and
   owns the 'siegetower-theme' localStorage key, migrating the old key once. */
function currentTheme(){ return window.stTheme ? window.stTheme.current() : 'light'; }
function applyTheme(t){
  if (window.stTheme) window.stTheme.apply(t);
  const btn = document.querySelector('#themeToggle');
  if (btn) btn.textContent = (t === 'dark') ? '☀' : '☾';
}
function toggleTheme(){
  const t = (currentTheme() === 'dark') ? 'light' : 'dark';
  if (window.stTheme) window.stTheme.set(t);
  applyTheme(t);
}
applyTheme(currentTheme());  // apply immediately, including on the login screen

/* ── Intake ───────────────────────────────────────────────────── */
function buildIntake(){
  const ot=$('#objTiles'); ot.innerHTML='';
  SIEGE.reference.objectives.forEach(o=>{
    const t=el('button','tile'); t.setAttribute('aria-pressed',o.value===state.objective); t.dataset.v=o.value;
    t.innerHTML=`<span class="tick">${svg('M20 6L9 17l-5-5')}</span>
      <div class="ti"><span class="ic"><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="${OBJ_ICONS[o.value]||''}"/></svg></span><h3>${o.label}</h3></div>
      <p>${OBJ_DESC[o.value]||''}</p>`;
    t.onclick=()=>{state.objective=o.value; [...ot.children].forEach(c=>c.setAttribute('aria-pressed',c.dataset.v===o.value)); syncChips();};
    ot.appendChild(t);
  });
  const bt=$('#boxTiles'); bt.innerHTML='';
  SIEGE.reference.box_types.forEach(b=>{
    const t=el('button','tile'); t.setAttribute('aria-pressed',b.value===state.box); t.dataset.v=b.value;
    t.innerHTML=`<span class="tick">${svg('M20 6L9 17l-5-5')}</span><span class="box-k">${b.value}-box</span><h3>${b.label}</h3><p>${BOX_DESC[b.value]||''}</p>`;
    t.onclick=()=>{state.box=b.value; [...bt.children].forEach(c=>c.setAttribute('aria-pressed',c.dataset.v===b.value)); syncChips();};
    bt.appendChild(t);
  });
  const pc=$('#platChips'); pc.innerHTML='';
  SIEGE.reference.platforms.forEach(p=>{
    const c=el('button','mchip'); c.setAttribute('aria-pressed',state.platforms.has(p.value));
    c.innerHTML=`<span class="dot"></span>${p.label}`;
    c.onclick=()=>{state.platforms.has(p.value)?state.platforms.delete(p.value):state.platforms.add(p.value); c.setAttribute('aria-pressed',state.platforms.has(p.value)); syncChips();};
    pc.appendChild(c);
  });
  const rc=$('#restChips'); rc.innerHTML='';
  SIEGE.reference.restrictions.forEach(r=>{
    const c=el('button','mchip'); c.setAttribute('aria-pressed',state.restrictions.has(r.value));
    c.innerHTML=`<span class="dot"></span>${r.label}`;
    c.onclick=()=>{state.restrictions.has(r.value)?state.restrictions.delete(r.value):state.restrictions.add(r.value); c.setAttribute('aria-pressed',state.restrictions.has(r.value)); syncChips();};
    rc.appendChild(c);
  });
  $('#railTech').textContent=SIEGE.playbook_stats.total; $('#heroTech').textContent=SIEGE.playbook_stats.total;
  const pm=SIEGE.playbook_meta;
  if(pm){ const a=$('#heroAttack'), l=$('#heroPlaybook');
    if(a) a.textContent='v'+esc(pm.attack_version);
    if(l) l.textContent='ATT&CK · playbook v'+esc(pm.playbook_version); }
}
function syncChips(){
  $('#tbTitle').textContent=$('#fName').value||'New engagement';
  $('#tbSub').textContent=`${titleCase(state.objective)} · ${titleCase(state.box)}-box`;
  const chips=$('#tbChips'); chips.innerHTML='';
  chips.appendChild(el('span','chip accent',`<span class="k">Objective</span>${titleCase(state.objective)}`));
  chips.appendChild(el('span','chip',`<span class="k">Box</span>${titleCase(state.box)}`));
  if(state.platforms.size) chips.appendChild(el('span','chip',`<span class="k">Scope</span>${state.platforms.size} platform${state.platforms.size>1?'s':''}`));
}

/* ── Recommended plans ────────────────────────────────────────── */
function segMeter(val,max,cls){let h=`<div class="seg ${cls||''}">`;for(let i=1;i<=max;i++)h+=`<i class="${i<=Math.round(val)?'on':''}"></i>`;return h+'</div>';}
function buildPlans(){
  const res=currentResult(); $('#stepPlans').disabled=false; $('#stepBuild').disabled=false;
  const objLabel=titleCase(state.objective);
  $('#plansLead').textContent=res.options.length
    ? `${res.options.length} legal approaches reach ${objLabel.toLowerCase()} from a ${state.box}-box start, ranked by fit to your ROE. Open one in the builder to customize it, or build your own from the library.`
    : `No legal path reaches ${objLabel.toLowerCase()} under these constraints.`;
  $('#plansNote').textContent=res.excluded_count?`${res.excluded_count} techniques excluded by your ROE.`:'';
  $('#tbSub').textContent=`${objLabel} · ${titleCase(state.box)}-box · ${res.options.length} plan${res.options.length!==1?'s':''}`;
  const grid=$('#planGrid'); grid.innerHTML='';
  const budget=parseFloat($('#fBudget').value)||null;
  res.options.forEach((o,i)=>{
    const hrs=o.est_total_minutes/60, over=budget&&hrs>budget;
    const card=el('div','plan');
    const tacts=o.covered_tactics.map(t=>`<span class="tact">${TACTIC_LABEL[t]||t}</span>`).join('');
    const bpct=budget?Math.min(100,hrs/budget*100):Math.min(100,hrs/48*100);
    card.innerHTML=`
      <div class="plan-top"><div class="medal" style="--p:${o.fit_score}"><span class="v tnum">${Math.round(o.fit_score)}</span></div>
        <div><div class="rank">Rank ${i+1} · fit ${o.fit_score}</div><h3>${o.title}</h3></div></div>
      <div class="tacts">${tacts}</div>
      <p class="why">${o.rationale[0]||''}</p>
      <div class="meters">
        <div class="meter"><span class="ml">Time</span><div class="bar ${over?'over':''}"><span style="width:${bpct}%"></span></div><span class="mv">${hrs.toFixed(1)}h${budget?` / ${budget}`:''}</span></div>
        <div class="meter"><span class="ml">Stealth</span>${segMeter(6-o.aggregate_noise,5,'')}<span class="mv">noise ${o.aggregate_noise.toFixed(1)}</span></div>
        <div class="meter"><span class="ml">Difficulty</span>${segMeter(o.max_difficulty,5,o.max_difficulty>=4?'crit':(o.max_difficulty>=3?'warn':''))}<span class="mv">${o.max_difficulty}/5</span></div>
      </div>
      <div class="plan-foot"><span class="steps">${o.steps.length} steps · ${o.covered_tactics.length} tactics</span>
        <span class="go">Open in builder ${svg('M5 12h14M13 6l6 6-6 6')}</span></div>`;
    card.onclick=()=>openBuilderFromOption(o);
    grid.appendChild(card);
  });
}

/* ── Builder ──────────────────────────────────────────────────── */
function openBuilderFromOption(o){
  state.engagementId=null; state.plan=o.steps.map(s=>({uid:uid(),tid:s.technique_id}));
  state.logs={}; state.open=new Set(state.plan.length?[state.plan[0].uid]:[]); state.seededFrom=o.title;
  enterBuild(`Seeded from “${o.title}” — rearrange, add, or trim as you see fit.`);
}
function openBuilderScratch(){
  state.engagementId=null; state.plan=[]; state.logs={}; state.open=new Set(); state.seededFrom=null;
  enterBuild('Empty board — drag pieces from the library to build your line of march.');
}
function enterBuild(note){
  $('#stepPlans').disabled=false; $('#stepBuild').disabled=false;
  $('#buildNote').textContent=note||''; state.palFilter='';
  const s=$('#palSearch'); if(s) s.value='';
  renderPalette(); renderBoard(); updateSummary(); go('build');
}
function pieceIn(tid){return state.plan.some(x=>x.tid===tid);}

function renderPalette(){
  const list=$('#palList'); list.innerHTML=''; const f=state.palFilter.toLowerCase();
  (SIEGE.tactic_order||[]).forEach(tac=>{
    const pieces=SIEGE.playbook.filter(p=>p.tactic===tac).filter(p=>{
      if(!f) return true;
      return (p.technique_id+' '+p.name+' '+(p.attack_name||'')+' '+TACTIC_LABEL[p.tactic]+' '+(p.recommended_tools||[]).join(' ')).toLowerCase().includes(f);
    });
    if(!pieces.length) return;
    const g=el('div','pal-group'); g.innerHTML=`<h4><span class="tc" style="background:${TACTIC_COLOR[tac]}"></span>${TACTIC_LABEL[tac]||tac} · ${pieces.length}</h4>`;
    pieces.forEach(p=>{
      const pc=el('div','pal-piece'+(pieceIn(p.technique_id)?' placed':'')); pc.draggable=true; pc.dataset.tid=p.technique_id;
      pc.innerHTML=`<span class="grip">${svg('M9 5h.01M9 12h.01M9 19h.01M15 5h.01M15 12h.01M15 19h.01')}</span>
        <div class="pp-main"><div class="pp-id" title="${esc(p.attack_name||'')}">${p.technique_id}</div><div class="pp-name">${p.name}</div>
        <div class="pp-meta">${(p.recommended_tools||[]).slice(0,2).join(', ')||'—'} · ${Math.round(p.est_minutes)}m</div></div>
        <button class="add" title="Add to plan" aria-label="Add ${p.name}">${svg('M12 5v14M5 12h14')}</button>`;
      pc.addEventListener('dragstart',e=>{e.dataTransfer.setData('text/plain','palette:'+p.technique_id); e.dataTransfer.effectAllowed='copy';});
      pc.querySelector('.add').onclick=e=>{e.stopPropagation(); addPiece(p.technique_id);};
      pc.onclick=()=>addPiece(p.technique_id);
      g.appendChild(pc);
    });
    list.appendChild(g);
  });
  if(!list.children.length) list.innerHTML='<div class="pal-group"><p style="color:var(--ink-faint);font-size:13px;padding:10px 6px">No techniques match your search.</p></div>';
}

function renderBoard(){
  const board=$('#board'); board.innerHTML='';
  if(!state.plan.length){
    board.innerHTML=`<div class="dropzone-empty">
      <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 3v18M3 12h18" stroke-dasharray="2 2"/><rect x="7" y="7" width="10" height="10" rx="2"/></svg>
      <div class="t">Lay out your line of march</div>
      <div class="s">Drag pieces from the library, or click a piece to place it here.</div></div>`;
    if(window.stLoop) window.stLoop.afterBoard();
    return;
  }
  state.plan.forEach((slot,i)=>board.appendChild(slotEl(slot,i)));
  if(window.stLoop) window.stLoop.afterBoard();
}
function slotEl(slot,i){
  const p=playOf(slot.tid); const open=state.open.has(slot.uid);
  const node=el('div','slot'+(open?' open':'')); node.dataset.uid=slot.uid;
  const col=TACTIC_COLOR[p.tactic]||'#8A6D3B';
  const tools=(p.recommended_tools||[]).map(t=>`<span class="toolchip">${t}</span>`).join('')||'—';
  const acts=(p.steps||[]).map((a,ix)=>`<li><span class="an tnum">${ix+1}</span><div><div class="at">${a.action}</div><div class="ax">→ ${a.expected_result}</div></div></li>`).join('');
  const fbs=(p.fallback_technique_ids||[]).map(f=>`<span class="fb">${f}</span>`).join('')||'—';
  const gains=(p.provides||[]).map(g=>`<span class="pill good">${svg('M20 6L9 17l-5-5')}${g}</span>`).join('')||'—';
  node.innerHTML=`
    <span class="stripe" style="background:${col}"></span>
    <div class="slot-head">
      <span class="snum tnum">${i+1}</span>
      <div class="slot-main">
        <div class="st-top"><span class="tid" title="${esc(p.attack_name||'')}">${p.technique_id}${p.attack_name?' · '+esc(p.attack_name):''}</span>
          <span class="pieceflag" style="background:${col}">${TACTIC_LABEL[p.tactic]||p.tactic}</span></div>
        <h3>${p.name}</h3><div class="ss">${p.summary}</div>
      </div>
      <div class="slot-ctl">
        <button class="drag-handle" draggable="true" title="Drag to reorder" aria-label="Drag to reorder">${svg('M9 5h.01M9 12h.01M9 19h.01M15 5h.01M15 12h.01M15 19h.01')}</button>
        <button class="mv-up" title="Move up" aria-label="Move up">${svg('M18 15l-6-6-6 6')}</button>
        <button class="mv-dn" title="Move down" aria-label="Move down">${svg('M6 9l6 6 6-6')}</button>
        <button class="rm" title="Remove" aria-label="Remove">${svg('M6 6l12 12M18 6L6 18')}</button>
        <button class="exp" title="Details" aria-label="Toggle details"><span class="chev">${svg('M6 9l6 6 6-6')}</span></button>
      </div>
    </div>
    <div class="slot-body">
      <div class="nb-grid">
        <div>
          <div class="nb-block"><div class="bh">Objective</div><div class="rv" style="font-size:13.5px;color:var(--ink-soft)">${p.objective||'—'}</div></div>
          <div class="nb-block" style="margin-top:16px"><div class="bh">Actions</div><ul class="actions-list">${acts}</ul></div>
        </div>
        <div class="kv">
          <div class="nb-block"><div class="bh">Suggested tools</div><div class="toolchips">${tools}</div></div>
          <div class="row"><div class="rk">Prerequisite</div><div class="rv">${p.prerequisite_note||'—'}</div></div>
          <div class="row"><div class="rk">Success indicator</div><div class="rv">${p.success_indicator||'—'}</div></div>
          <div class="row"><div class="rk">If it fails, fall back to</div><div class="fallbacks">${fbs}</div></div>
          <div class="row"><div class="rk">Blue-team detection</div><div class="rv">${p.detection||'—'}</div></div>
          <div class="row"><div class="rk">Gains</div><div class="toolchips">${gains}</div></div>
        </div>
      </div>
    </div>`;
  node.querySelector('.exp').onclick=()=>{open?state.open.delete(slot.uid):state.open.add(slot.uid); node.classList.toggle('open');};
  node.querySelector('.rm').onclick=()=>removeSlot(slot.uid);
  node.querySelector('.mv-up').onclick=()=>moveSlot(slot.uid,-1);
  node.querySelector('.mv-dn').onclick=()=>moveSlot(slot.uid,1);
  const h=node.querySelector('.drag-handle');
  h.addEventListener('dragstart',e=>{e.dataTransfer.setData('text/plain','track:'+slot.uid); e.dataTransfer.effectAllowed='move'; node.classList.add('dragging');});
  h.addEventListener('dragend',()=>node.classList.remove('dragging'));
  return node;
}
function addPiece(tid){ state.plan.push({uid:uid(),tid}); afterPlanChange(); }
function insertPiece(tid,idx){ state.plan.splice(idx,0,{uid:uid(),tid}); afterPlanChange(); }
function removeSlot(u){ state.plan=state.plan.filter(s=>s.uid!==u); delete state.logs[u]; state.open.delete(u); afterPlanChange(); }
function moveSlot(u,dir){ const i=state.plan.findIndex(s=>s.uid===u); const j=i+dir; if(j<0||j>=state.plan.length) return;
  [state.plan[i],state.plan[j]]=[state.plan[j],state.plan[i]]; afterPlanChange(); }
function moveTo(u,idx){ const i=state.plan.findIndex(s=>s.uid===u); if(i<0) return; const [it]=state.plan.splice(i,1);
  if(idx>i) idx--; state.plan.splice(Math.max(0,Math.min(idx,state.plan.length)),0,it); afterPlanChange(); }
function afterPlanChange(){ renderBoard(); renderPalette(); updateSummary(); }
function updateSummary(){
  const n=state.plan.length;
  const mins=state.plan.reduce((a,s)=>a+(PB[s.tid]?PB[s.tid].est_minutes:0),0);
  const tacts=new Set(state.plan.map(s=>PB[s.tid]&&PB[s.tid].tactic)); tacts.delete(undefined);
  $('#sbSteps').textContent=n; $('#sbTime').textContent=(mins/60).toFixed(1)+'h'; $('#sbTactics').textContent=tacts.size;
  const cb=$('#confirmBtn'); if(cb) cb.disabled = n===0;
}

/* ── Execution screen (run & document) ────────────────────────── */
function confirmPlan(){
  if(!state.plan.length) return;
  state.confirmed=true; $('#stepExecute').disabled=false;
  let i=state.plan.findIndex(s=>!RESOLVED.has(outcomeOf(s.uid)));
  state.execIndex = i<0 ? 0 : i;
  renderExecute(); go('execute');
}
function renderExecute(){
  $('#execTitle').textContent = ($('#fName').value||'Execute the plan');
  renderExecRail(); renderExecPanel(); updateExecProgress();
}
function updateExecProgress(){
  const n=state.plan.length, done=state.plan.filter(s=>RESOLVED.has(outcomeOf(s.uid))).length;
  const pct=n?Math.round(100*done/n):0;
  $('#execPct').textContent=pct+'%'; $('#execProgBar').style.width=pct+'%';
  $('#execStepLbl').textContent=`Step ${Math.min(state.execIndex+1,n)} of ${n}`;
  $('#execSub').textContent=`${done} of ${n} steps resolved`;
}
function renderExecRail(){
  const rail=$('#execRail'); rail.innerHTML='';
  state.plan.forEach((s,i)=>{
    const p=playOf(s.tid), oc=outcomeOf(s.uid), res=RESOLVED.has(oc);
    const r=el('div','ex-step'+(i===state.execIndex?' cur':'')+(res?' resolved':'')+(BAD.has(oc)?' bad':''));
    r.innerHTML=`<span class="stripe2" style="background:${TACTIC_COLOR[p.tactic]||'#8A6D3B'}"></span>
      <span class="exd tnum">${res?(BAD.has(oc)?'✕':'✓'):(i+1)}</span>
      <span class="exi"><span class="en">${p.name}</span>
      <span class="em"><span>${p.technique_id}</span><span>· ${oc?OUTCOME_LABEL[oc]:'pending'}</span></span></span>`;
    r.onclick=()=>{ state.execIndex=i; renderExecute(); };
    rail.appendChild(r);
  });
}
function renderExecPanel(){
  const panel=$('#execPanel'), n=state.plan.length;
  if(!n){ panel.innerHTML='<div class="ex-body"><p style="color:var(--ink-faint)">No steps in the plan. Go back to the builder and add pieces.</p></div>'; return; }
  const slot=state.plan[state.execIndex], p=playOf(slot.tid), l=ensureLog(slot.uid), col=TACTIC_COLOR[p.tactic]||'#8A6D3B';
  const tools=(p.recommended_tools||[]).map(t=>`<span class="toolchip">${t}</span>`).join('')||'—';
  const acts=(p.steps||[]).map((a,ix)=>`<li><span class="an tnum">${ix+1}</span><div><div class="at">${a.action}</div><div class="ax">→ ${a.expected_result}</div></div></li>`).join('');
  const fbs=(p.fallback_technique_ids||[]).map(f=>`<span class="fb">${f}</span>`).join('')||'—';
  const ev=l.evidence.map((x,ix)=>`<span class="tagchip">${esc(x)}<button data-ev="${ix}" aria-label="Remove">${svg('M6 6l12 12M18 6L6 18')}</button></span>`).join('');
  const tg=l.targets.map((x,ix)=>`<span class="tagchip">${esc(x)}<button data-tg="${ix}" aria-label="Remove">${svg('M6 6l12 12M18 6L6 18')}</button></span>`).join('');
  panel.innerHTML=`
    <div class="xp-head"><span class="xnum tnum" style="border-color:${col};color:${col}">${state.execIndex+1}</span>
      <div><div class="xh-top"><span class="tid" title="${esc(p.attack_name||'')}">${p.technique_id}${p.attack_name?' · '+esc(p.attack_name):''}</span><span class="pieceflag" style="background:${col}">${TACTIC_LABEL[p.tactic]||p.tactic}</span></div>
      <h2>${p.name}</h2></div></div>
    <div class="ex-body">
      <div class="brief">
        <div>
          <div class="nb-block"><div class="bh">Objective</div><div class="rv" style="font-size:13.5px;color:var(--ink-soft)">${p.objective||'—'}</div></div>
          <div class="nb-block" style="margin-top:15px"><div class="bh">Actions</div><ul class="actions-list">${acts}</ul></div>
          <div class="nb-block" style="margin-top:15px"><div class="bh">Success indicator</div><div class="rv" style="font-size:13px;color:var(--ink-soft)">${p.success_indicator||'—'}</div></div>
        </div>
        <div class="kv">
          <div class="nb-block"><div class="bh">Suggested tools</div><div class="toolchips">${tools}</div></div>
          <div class="row"><div class="rk">If it fails, fall back to</div><div class="fallbacks">${fbs}</div></div>
          <div class="row"><div class="rk">Blue-team detection</div><div class="rv">${p.detection||'—'}</div></div>
        </div>
      </div>
      <div class="doc-form">
        <div class="df-h">${svg('M12 20h9M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z')} Document this step</div>
        <div class="dfield"><label>Outcome</label>
          <div class="oc-choice">${OUTCOMES.map(o=>`<button class="oc-btn" data-oc="${o}" aria-pressed="${l.outcome===o}">${OUTCOME_LABEL[o]}</button>`).join('')}</div></div>
        <div class="stamp-row dfield">
          <div class="stamp"><div class="sl">Started</div><div class="sv"><span id="tsStart">${esc(l.startedAt||'—')}</span><button id="btnStart" type="button">stamp now</button></div></div>
          <div class="stamp"><div class="sl">Completed</div><div class="sv"><span id="tsDone">${esc(l.completedAt||'—')}</span><button id="btnDone" type="button">stamp now</button></div></div>
        </div>
        <div class="dfield"><label>Operator</label><input id="dOperator" value="${esc(l.operator)}" placeholder="Who ran this step" autocomplete="off"></div>
        <div class="dfield"><label>Notes — what happened</label><textarea id="dNotes" rows="3" placeholder="Observations, what worked, deviations…">${esc(l.notes)}</textarea></div>
        <div class="dfield"><label>Evidence references</label><div class="tagline" id="evLine">${ev}</div>
          <div class="tag-add"><input id="evIn" placeholder="filename, ticket id, screenshot ref…" autocomplete="off"><button id="evAdd" type="button">Add</button></div></div>
        <div class="dfield"><label>Targets touched</label><div class="tagline" id="tgLine">${tg}</div>
          <div class="tag-add"><input id="tgIn" placeholder="host / IP you noted" autocomplete="off"><button id="tgAdd" type="button">Add</button></div></div>
      </div>
      <div class="followups" id="followups" hidden></div>
      <div class="exec-nav">
        <button class="btn btn-ghost" id="prevStep" ${state.execIndex===0?'disabled':''}>${svg('M19 12H5M11 6l-6 6 6 6')} Previous</button>
        <span class="spacer"></span>
        <button class="btn btn-primary" id="nextStep">${state.execIndex>=n-1?'Finish &amp; report':'Save &amp; next step'} ${svg('M5 12h14M13 6l6 6-6 6')}</button>
      </div>
    </div>`;
  panel.querySelectorAll('.oc-btn').forEach(b=>b.onclick=()=>{
    l.outcome=(l.outcome===b.dataset.oc)?undefined:b.dataset.oc;
    panel.querySelectorAll('.oc-btn').forEach(x=>x.setAttribute('aria-pressed',x.dataset.oc===l.outcome));
    renderExecRail(); updateExecProgress(); renderFollowups();
  });
  $('#btnStart').onclick=()=>{ l.startedAt=nowStamp(); $('#tsStart').textContent=l.startedAt; };
  $('#btnDone').onclick=()=>{ l.completedAt=nowStamp(); $('#tsDone').textContent=l.completedAt; };
  $('#dOperator').oninput=e=>l.operator=e.target.value;
  $('#dNotes').oninput=e=>l.notes=e.target.value;
  $('#evAdd').onclick=()=>{ const v=$('#evIn').value.trim(); if(v){ l.evidence.push(v); renderExecPanel(); } };
  $('#tgAdd').onclick=()=>{ const v=$('#tgIn').value.trim(); if(v){ l.targets.push(v); renderExecPanel(); } };
  $('#evIn').onkeydown=e=>{ if(e.key==='Enter'){ e.preventDefault(); $('#evAdd').click(); } };
  $('#tgIn').onkeydown=e=>{ if(e.key==='Enter'){ e.preventDefault(); $('#tgAdd').click(); } };
  panel.querySelectorAll('[data-ev]').forEach(b=>b.onclick=()=>{ l.evidence.splice(+b.dataset.ev,1); renderExecPanel(); });
  panel.querySelectorAll('[data-tg]').forEach(b=>b.onclick=()=>{ l.targets.splice(+b.dataset.tg,1); renderExecPanel(); });
  $('#prevStep').onclick=()=>{ if(state.execIndex>0){ state.execIndex--; renderExecute(); } };
  $('#nextStep').onclick=()=>{ if(state.execIndex<n-1){ state.execIndex++; renderExecute(); } else { openReport(); } };
  renderFollowups();
  if(window.stLoop) window.stLoop.afterExecPanel();
}

/* ── Follow-ups when a step fails ──────────────────────────────── */
// Technique IDs of steps that have worked so far — used to decide which
// follow-ups are ready now and still reach the objective.
function succeededTids(){
  const out=[];
  state.plan.forEach(s=>{ const oc=outcomeOf(s.uid); if(oc==='succeeded'||oc==='fell_back') out.push(s.tid); });
  return out;
}

async function renderFollowups(){
  const box=$('#followups'); if(!box) return;
  const slot=state.plan[state.execIndex]; if(!slot){ box.hidden=true; return; }
  const oc=outcomeOf(slot.uid);
  if(oc!=='failed'&&oc!=='blocked'){ box.hidden=true; box.innerHTML=''; return; }
  box.hidden=false;
  box.innerHTML='<div class="fu-head">Recommended follow-ups</div><div class="fu-note">Fetching alternate routes…</div>';
  let data;
  try{
    const res=await api('/api/followups',{method:'POST',body:JSON.stringify({
      failed_technique_id:slot.tid, objective:state.objective, box_type:state.box,
      scope_platforms:[...state.platforms], restrictions:[...state.restrictions],
      succeeded_technique_ids:succeededTids(),
    })});
    data=await res.json();
  }catch(e){ box.innerHTML='<div class="fu-head">Recommended follow-ups</div><div class="fu-note">Could not load suggestions.</div>'; return; }
  const sugg=(data&&data.suggestions)||[];
  if(!sugg.length){ box.innerHTML='<div class="fu-head">Recommended follow-ups</div><div class="fu-note">No in-scope alternative reaches the objective from here. Consider revisiting scope or an earlier step.</div>'; return; }
  const cards=sugg.map(s=>{
    const badges=[
      s.is_fallback?'<span class="fu-badge fb">Curated fallback</span>':'',
      s.ready_now?'<span class="fu-badge ready">Ready now</span>':'<span class="fu-badge wait">Needs a prior step</span>',
      s.keeps_path_open?'<span class="fu-badge path">Keeps path to objective</span>':'',
    ].filter(Boolean).join('');
    const provides=(s.provides||[]).map(x=>`<span class="fu-cap">${esc(x)}</span>`).join('');
    return `<div class="fu-card">
      <div class="fu-top"><span class="fu-tid">${esc(s.technique_id)}</span>
        <span class="fu-tac">${esc(TACTIC_LABEL[s.tactic]||s.tactic)}</span>
        <button class="fu-add" data-tid="${esc(s.technique_id)}" type="button">+ Add to plan</button></div>
      <div class="fu-name">${esc(s.name)}</div>
      <div class="fu-why">${esc(s.reason)}</div>
      <div class="fu-badges">${badges}</div>
      ${provides?`<div class="fu-provides">Grants: ${provides}</div>`:''}
    </div>`;
  }).join('');
  box.innerHTML=`<div class="fu-head">Recommended follow-ups <span class="fu-sub">this step ${esc(OUTCOME_LABEL[oc]||oc).toLowerCase()} — here are other ways forward</span></div><div class="fu-grid">${cards}</div>`;
  box.querySelectorAll('.fu-add').forEach(b=>b.onclick=()=>{
    // Insert the chosen technique as the next step, right after the failed one.
    state.plan.splice(state.execIndex+1,0,{uid:uid(),tid:b.dataset.tid});
    state.execIndex++; renderExecute();
  });
}

/* board-level drag & drop (wired once) */
function initBoardDnD(){
  const board=$('#board');
  const clearMarks=()=>board.querySelectorAll('.slot').forEach(s=>s.classList.remove('drop-before','drop-after'));
  const idxAt=y=>{const slots=[...board.querySelectorAll('.slot')];
    for(let i=0;i<slots.length;i++){const r=slots[i].getBoundingClientRect(); if(y<r.top+r.height/2) return i;} return slots.length;};
  board.addEventListener('dragover',e=>{e.preventDefault(); board.classList.add('dragover');
    const slots=[...board.querySelectorAll('.slot')]; const idx=idxAt(e.clientY); clearMarks();
    if(slots.length){ if(idx<slots.length) slots[idx].classList.add('drop-before'); else slots[slots.length-1].classList.add('drop-after'); }});
  board.addEventListener('dragleave',e=>{ if(!board.contains(e.relatedTarget)){board.classList.remove('dragover'); clearMarks();} });
  board.addEventListener('drop',e=>{e.preventDefault(); board.classList.remove('dragover');
    const data=e.dataTransfer.getData('text/plain')||''; const idx=idxAt(e.clientY); clearMarks();
    if(data.startsWith('palette:')) insertPiece(data.slice(8),idx);
    else if(data.startsWith('track:')) moveTo(data.slice(6),idx);});
}

/* ── History / launch ─────────────────────────────────────────── */
async function renderHistory(){
  const gate=$('#histGate'); gate.classList.toggle('locked',!state.authorized);
  $('#histToggle').setAttribute('aria-pressed',state.authorized);
  const list=$('#histList'); list.innerHTML='';
  if(!state.authorized) return;
  let items=[];
  try{ items=((await (await api('/api/engagements')).json()).engagements)||[]; }
  catch(e){ list.innerHTML='<p style="color:var(--ink-faint);font-size:13.5px;padding:10px">Could not reach the server.</p>'; return; }
  if(!items.length){ list.innerHTML='<p style="color:var(--ink-faint);font-size:13.5px;padding:10px">No saved engagements yet. Plan one, then Save it from the Execute screen, or <button class="linkish" id="sampleHistBtn" type="button">see a finished sample</button>.</p>'; $('#sampleHistBtn').onclick=openSample; return; }
  items.forEach(h=>{
    const pr=h.progress||{pct:0,worked:0,steps:0}; const date=(h.updated_at||'').slice(0,10);
    const c=el('div','eng-card');
    c.innerHTML=`<div class="ec-top"><div><h3>${esc(h.name)||'Untitled'}</h3><div class="ec-meta">${esc(h.client)||'—'} · ${esc(date)}</div></div>
      <span class="status ${esc(h.status)||'planning'}">${esc(h.status)||'planning'}</span></div>
      <div class="tacts"><span class="tact">${esc(titleCase(h.objective))}</span><span class="tact">${esc(h.box_type)||'?'}-box</span></div>
      <div class="progress"><span style="width:${pr.pct}%"></span></div>
      <div class="ec-foot"><span>${pr.worked}/${pr.steps} steps documented</span><span>${pr.pct}%</span></div>`;
    c.onclick=async()=>{ try{ const full=await (await api('/api/engagements/'+h.id)).json(); loadEngagement(full); }catch(e){} };
    list.appendChild(c);
  });
}
/* The sample engagement: a made-up finished one, opened in the real Execute
   screen so it reads exactly like a saved engagement. It has no id and is never
   sent to the server; saveEngagement() refuses while it is open. */
function setSample(doc){
  state.sample=!!(doc&&doc.sample);
  const n=$('#sampleNote'); if(n){ n.hidden=!state.sample; $('#sampleNoteText').textContent=state.sample?(doc.notice||''):''; }
  const sb=$('#saveBtn'); if(sb){ sb.disabled=state.sample; sb.title=state.sample?'The sample cannot be saved':''; }
}
async function openSample(){
  try{
    const res=await api('/api/sample-engagement'); if(!res.ok) throw new Error();
    loadEngagement(await res.json());
  }catch(e){ const b=$('#sampleBtn'); if(b){ b.textContent='Sample unavailable'; b.disabled=true; } }
}
function loadEngagement(h){
  setSample(h);
  state.engagementId=h.id||null;
  state.objective=h.objective||state.objective; state.box=h.box_type||state.box; state.confirmed=true;
  // Keep new step ids clear of the ones this engagement already uses.
  (h.plan||[]).forEach(s=>{ const m=/^s(\d+)$/.exec(s.uid||''); if(m) _uid=Math.max(_uid,(+m[1])+1); });
  state.plan=(h.plan||[]).map(s=>({uid:s.uid||uid(),tid:s.tid})); state.logs={}; state.open=new Set(); state.seededFrom=h.name;
  (h.plan||[]).forEach((s,i)=>{ const l=(h.logs||{})[s.uid]; if(l) state.logs[state.plan[i].uid]=Object.assign({outcome:undefined,operator:'',notes:'',evidence:[],targets:[],startedAt:null,completedAt:null},l); });
  state.platforms=new Set(h.scope_platforms||[]); state.restrictions=new Set(h.restrictions||[]);
  buildIntake();
  $('#objTiles').querySelectorAll('.tile').forEach(c=>c.setAttribute('aria-pressed',c.dataset.v===state.objective));
  $('#boxTiles').querySelectorAll('.tile').forEach(c=>c.setAttribute('aria-pressed',c.dataset.v===state.box));
  $('#fName').value=h.name||''; if(h.client!=null)$('#fClient').value=h.client; if(h.authorization_ref!=null)$('#fAuth').value=h.authorization_ref;
  if(h.time_budget_hours!=null)$('#fBudget').value=h.time_budget_hours;
  if(h.in_scope_targets)$('#fTargets').value=(h.in_scope_targets||[]).join(', ');
  $('#fOutScope').value=(h.out_of_scope||[]).join(', ');
  $('#fForbidden').value=(h.forbidden_technique_ids||[]).join(', ');
  $('#fRoeNotes').value=h.roe_notes||'';
  state.aiPlanNotes=h.ai_plan_notes||null;
  resetAiPanels(); refreshAiStatus();
  syncChips();
  $('#stepPlans').disabled=false; $('#stepBuild').disabled=false; $('#stepExecute').disabled=false;
  let i=state.plan.findIndex(s=>!RESOLVED.has(outcomeOf(s.uid))); state.execIndex=i<0?0:i;
  renderPalette(); renderBoard(); updateSummary(); renderExecute(); go('execute');
  if(window.stLoop) window.stLoop.onEngagement();
}

/* ── Report ───────────────────────────────────────────────────── */
/* ── Coverage heatmap (tactic columns × techniques, by outcome) ── */
const TACTIC_ORDER=['reconnaissance','resource-development','initial-access','execution',
  'persistence','privilege-escalation','stealth','defense-evasion','defense-impairment','credential-access','discovery',
  'lateral-movement','collection','command-and-control','exfiltration','impact'];
function ocClass(oc){
  if(oc==='succeeded'||oc==='fell_back') return 'hc-worked';
  if(oc==='failed'||oc==='blocked') return 'hc-failed';
  if(oc==='attempted') return 'hc-attempted';
  if(oc==='skipped') return 'hc-skipped';
  return 'hc-planned';
}
function heatmapHTML(cells){
  // cells: [{technique_id, tactic, name, outcome}]
  if(!cells.length) return '<div class="roadmap-empty">No techniques to map yet.</div>';
  const byTactic={};
  cells.forEach(c=>{ const k=c.tactic||'_none'; (byTactic[k]=byTactic[k]||[]).push(c); });
  const order=TACTIC_ORDER.filter(t=>byTactic[t]);
  Object.keys(byTactic).forEach(t=>{ if(!order.includes(t)) order.push(t); });
  const cols=order.map(t=>{
    const col=TACTIC_COLOR[t]||'#8A6D3B';
    const chips=byTactic[t].map(c=>`<div class="heat-cell ${ocClass(c.outcome)}" title="${esc(c.name||c.technique_id)} — ${esc((c.outcome||'planned').replace(/_/g,' '))}">
        <span class="hc-tid">${esc(c.technique_id)}</span></div>`).join('');
    return `<div class="heat-col"><div class="heat-th" style="border-bottom-color:${col}">${esc(t==='_none'?'Not in the playbook':(TACTIC_LABEL[t]||t))} <span>${byTactic[t].length}</span></div>${chips}</div>`;
  }).join('');
  return `<div class="heat-wrap"><div class="heat">${cols}</div></div>`;
}
function reportHeatmap(){
  const cells=state.plan.map(s=>{ const p=PB[s.tid]||{}; return {
    technique_id:p.technique_id||s.tid, tactic:p.tactic, name:p.name, outcome:outcomeOf(s.uid)}; });
  return heatmapHTML(cells);
}

/* ── Attack-path roadmap (dots + arrows through the successful path) ── */
const OC_STYLE={
  succeeded:{fill:true, badge:'✓', worked:true},
  fell_back:{fill:true, badge:'↺', worked:true},
  failed:{fill:false, badge:'✕', danger:true},
  blocked:{fill:false, badge:'✕', danger:true},
  skipped:{fill:false, badge:'–', faint:true},
  not_started:{fill:false, badge:'', faint:true},
};
function roadmapSVG(){
  const steps=state.plan; if(!steps.length) return '<div class="roadmap-empty">No steps to map yet.</div>';
  const cs=getComputedStyle(document.documentElement);
  const C=k=>cs.getPropertyValue(k).trim();
  const SURFACE=C('--surface'), INK=C('--ink'), FAINT=C('--ink-faint'),
        ACCENT=C('--accent'), CRIT=C('--crit'), LINE=C('--line-strong');
  const gap=122, mx=26, r=19, cy=46, H=118;
  const W=mx*2 + (steps.length-1)*gap + r*2;
  let arrows='', nodes='';
  steps.forEach((s,i)=>{
    const p=PB[s.tid]||{}; const oc=outcomeOf(s.uid)||'not_started';
    const st=OC_STYLE[oc]||OC_STYLE.not_started;
    const cx=mx+r+i*gap; const col=TACTIC_COLOR[p.tactic]||'#8A6D3B';
    const ring=st.danger?CRIT:(st.faint?LINE:col);
    const fill=st.fill?col:SURFACE;
    const tcol=st.fill?'#F6EFE6':INK;
    if(i<steps.length-1){
      const x1=cx+r, x2=mx+r+(i+1)*gap-r;
      arrows+=`<line x1="${x1}" y1="${cy}" x2="${x2-4}" y2="${cy}" stroke="${st.worked?ACCENT:FAINT}" `
        +`stroke-width="${st.worked?2.2:1.3}" ${st.worked?'':'stroke-dasharray="3 4"'} `
        +`marker-end="url(#${st.worked?'rmA':'rmF'})" opacity="${st.worked?1:.75}"/>`;
    }
    nodes+=`<g><circle cx="${cx}" cy="${cy}" r="${r}" fill="${fill}" stroke="${ring}" stroke-width="2.4" `
      +`${st.faint?'stroke-dasharray="3 3"':''}/>`
      +`<text x="${cx}" y="${cy+4}" text-anchor="middle" font-family="IBM Plex Mono,monospace" font-size="12" font-weight="600" fill="${tcol}">${i+1}</text>`
      +(st.badge?`<text x="${cx+r-3}" y="${cy-r+7}" text-anchor="middle" font-size="11" fill="${st.danger?CRIT:ACCENT}">${st.badge}</text>`:'')
      +`<text x="${cx}" y="${cy+r+15}" text-anchor="middle" font-family="IBM Plex Mono,monospace" font-size="9.5" fill="${FAINT}">${esc(p.technique_id||s.tid)}</text>`
      +`</g>`;
  });
  const defs=`<defs>`
    +`<marker id="rmA" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0 0L6 3L0 6" fill="none" stroke="${ACCENT}" stroke-width="1.5"/></marker>`
    +`<marker id="rmF" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0 0L6 3L0 6" fill="none" stroke="${FAINT}" stroke-width="1.3"/></marker></defs>`;
  return `<div class="roadmap-wrap"><svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" class="roadmap" role="img" aria-label="Attack path roadmap">${defs}${arrows}${nodes}</svg></div>`;
}

function openReport(){
  const worked=state.plan.filter(s=>{const o=outcomeOf(s.uid); return o&&o!=='skipped';}).length;
  const pct=state.plan.length?Math.round(100*worked/state.plan.length):0;
  const rows=state.plan.map((s,i)=>{const p=playOf(s.tid); const l=state.logs[s.uid]||{}; const oc=l.outcome||'not_started';
    const extra=[l.operator?('op: '+esc(l.operator)):'', (l.evidence&&l.evidence.length)?(l.evidence.length+' evidence ref'+(l.evidence.length>1?'s':'')):''].filter(Boolean).join(' · ');
    return `<div class="logrow"><span class="ocdot ${oc}"></span><div style="flex:1"><div class="lt">${i+1}. ${p.name}</div>
      <div class="lx">${p.technique_id} · ${TACTIC_LABEL[p.tactic]||p.tactic}${extra?' · '+extra:''}</div>
      ${l.notes?`<div style="font-size:12.5px;color:var(--ink-soft);margin-top:3px">${esc(l.notes)}</div>`:''}</div>
      <span class="pill">${OUTCOME_LABEL[oc]}</span></div>`;}).join('');
  const plats=esc([...state.platforms].map(titleCase).join(', ')||'—');
  const rests=esc([...state.restrictions].map(titleCase).join(', ')||'None');
  const tacts=new Set(state.plan.map(s=>PB[s.tid]&&PB[s.tid].tactic)); tacts.delete(undefined);
  $('#reportBody').innerHTML=`
    <h3>Attack path</h3>
    <div class="roadmap-legend">
      <span><i class="lg-dot worked"></i>Worked (solid = path to objective)</span>
      <span><i class="lg-dot failed"></i>Failed / blocked</span>
      <span><i class="lg-dot skipped"></i>Skipped / not started</span>
    </div>
    ${roadmapSVG()}
    <h3>Coverage heatmap</h3>
    <div class="roadmap-legend">
      <span><i class="lg-dot worked"></i>Worked</span>
      <span><i class="lg-dot failed"></i>Failed / blocked</span>
      <span><i class="lg-dot skipped"></i>Skipped / planned</span>
      <span style="color:var(--ink-faint)">columns = ATT&CK tactics</span>
    </div>
    ${reportHeatmap()}
    <h3>Overview</h3>
    <div class="rgrid">
      <div class="ri"><div class="rk">Engagement</div><div class="rv">${esc($('#fName').value)||'—'}</div></div>
      <div class="ri"><div class="rk">Client</div><div class="rv">${esc($('#fClient').value)||'—'}</div></div>
      <div class="ri"><div class="rk">Authorization</div><div class="rv">${esc($('#fAuth').value)||'—'}</div></div>
      <div class="ri"><div class="rk">Objective</div><div class="rv">${esc(titleCase(state.objective))}</div></div>
      <div class="ri"><div class="rk">Box type</div><div class="rv">${esc(titleCase(state.box))}</div></div>
      <div class="ri"><div class="rk">Plan source</div><div class="rv">${state.seededFrom?esc(state.seededFrom):'Custom build'}</div></div>
    </div>
    <h3>Rules of engagement</h3>
    <div class="rgrid">
      <div class="ri"><div class="rk">In-scope platforms</div><div class="rv">${plats}</div></div>
      <div class="ri"><div class="rk">In-scope targets</div><div class="rv">${esc($('#fTargets').value)||'—'}</div></div>
      <div class="ri"><div class="rk">Restrictions</div><div class="rv">${rests}</div></div>
      <div class="ri"><div class="rk">Tactics covered</div><div class="rv">${tacts.size}</div></div>
    </div>
    <h3>Execution coverage</h3>
    <div class="covbig"><span class="n tnum">${pct}%</span><span style="color:var(--ink-soft)">of the ${state.plan.length}-step plan documented (${worked} worked)</span></div>
    <div style="margin-top:14px">${rows||'<div class="rv" style="color:var(--ink-faint)">Add pieces to the board and document them to populate the log.</div>'}</div>
    <p style="margin-top:22px;font-size:12px;color:var(--ink-faint)">Compiled by Siege Tower — a planning &amp; documentation artifact. Mirrors the JSON / Markdown report the Bulwark API produces from the same data.</p>`;
  const dlNote=$('#repDlNote');
  if(dlNote) dlNote.textContent = state.sample
    ? 'Downloads and share links are for saved engagements. The sample is never saved.'
    : state.engagementId
    ? 'Downloads reflect the last saved version.'
    : 'Save the engagement to enable downloads.';
  const sp=$('#sharePanel'); if(sp) sp.hidden=true;
  $('#scrim').classList.add('open');
}

/* ── Persistence ──────────────────────────────────────────────── */
const TECH_ID_RE=/^T\d{4}(\.\d{3})?$/;
function collectEngagement(){
  const csv=s=>($(s).value||'').split(',').map(x=>x.trim()).filter(Boolean);
  return {
    name:$('#fName').value, client:$('#fClient').value, authorization_ref:$('#fAuth').value,
    objective:state.objective, box_type:state.box,
    scope_platforms:[...state.platforms], restrictions:[...state.restrictions],
    in_scope_targets:csv('#fTargets'),
    out_of_scope:csv('#fOutScope'),
    forbidden_technique_ids:csv('#fForbidden').map(x=>x.toUpperCase()).filter(x=>TECH_ID_RE.test(x)),
    roe_notes:$('#fRoeNotes').value||null,
    ai_plan_notes:state.aiPlanNotes||null,
    time_budget_hours:parseFloat($('#fBudget').value)||null,
    plan:state.plan.map(s=>({uid:s.uid,tid:s.tid})), logs:state.logs, status:state.status||'active',
  };
}
// Returns true when the server accepted the save.
async function saveEngagement(){
  const note=$('#execNote');
  if(state.sample){ if(note) note.textContent='This is the sample, so nothing is saved. Plan your own engagement to keep one.'; return false; }
  const body=collectEngagement();
  try{
    const isNew=!state.engagementId;
    const url='/api/engagements'+(state.engagementId?('/'+state.engagementId):'');
    const res=await api(url,{method:state.engagementId?'PUT':'POST',body:JSON.stringify(body)});
    const data=await res.json().catch(()=>({}));
    if(!res.ok){ if(note) note.textContent='Save rejected — check the scope fields for invalid characters.'; return false; }
    if(data&&data.id) state.engagementId=data.id;
    if(data) state.aiPlanNotes=data.ai_plan_notes||null;   // the server prunes notes that no longer match the plan
    if(note){ note.textContent='Saved.'; setTimeout(()=>{ if(note.textContent==='Saved.') note.textContent=''; },2500); }
    if(isNew) refreshAiStatus();
    return true;
  }catch(e){ if(note) note.textContent='Save failed — is the server running?'; return false; }
}

/* ── Navigation ───────────────────────────────────────────────── */
function go(view){
  state.view=view;
  ['home','intake','plans','build','execute'].forEach(s=>$('#stage-'+s).classList.toggle('hidden',s!==view));
  document.querySelectorAll('.step').forEach(b=>b.setAttribute('aria-current', b.dataset.goto===view));
  const order={home:0,intake:1,plans:2,build:3,execute:4}[view]||0;
  document.querySelectorAll('#hprog i').forEach((seg,ix)=>seg.classList.toggle('on', ix<order));
  window.scrollTo({top:0,behavior:'smooth'});
}
document.querySelectorAll('[data-goto]').forEach(b=>b.addEventListener('click',()=>{
  const g=b.dataset.goto;
  if(g==='plans'){ if($('#stepPlans').disabled) return; buildPlans(); }
  if(g==='build'){ if($('#stepBuild').disabled) return; renderPalette(); renderBoard(); updateSummary(); }
  if(g==='execute'){ if($('#stepExecute').disabled) return; renderExecute(); }
  go(g);
}));
$('#homeBtn').addEventListener('click',()=>go('home'));
$('#homeBtn').addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault(); go('home');}});
const leaveSample=()=>{ if(!state.sample) return; setSample(null); $('#fName').value=''; $('#fClient').value=''; $('#fAuth').value=''; $('#fTargets').value=''; state.seededFrom=null; };
$('#sampleBtn').onclick=openSample;
$('#sampleLeaveBtn').onclick=()=>$('#newEngBtn').click();
$('#newEngBtn').onclick=()=>{ leaveSample(); state.engagementId=null; state.plan=[]; state.logs={}; state.confirmed=false; state.aiPlanNotes=null;
  $('#fOutScope').value=''; $('#fForbidden').value=''; $('#fRoeNotes').value='';
  resetAiPanels(); refreshAiStatus(); buildIntake(); syncChips(); go('intake');
  if(window.stLoop) window.stLoop.onEngagement(); };
$('#scratchHomeBtn').onclick=()=>{ leaveSample(); buildIntake(); syncChips(); openBuilderScratch(); };
$('#scratchBtn').onclick=openBuilderScratch;
$('#genBtn').onclick=()=>{ buildPlans(); go('plans'); };
$('#confirmBtn').onclick=confirmPlan;
$('#fName').addEventListener('input',syncChips);
$('#palSearch').addEventListener('input',e=>{state.palFilter=e.target.value; renderPalette();});
$('#histToggle').onclick=()=>{ state.authorized=!state.authorized; renderHistory(); };
$('#reportBtn').onclick=openReport;
$('#saveBtn').onclick=saveEngagement;
$('#repClose').onclick=()=>$('#scrim').classList.remove('open');
document.querySelectorAll('#repDownloads .dl-btn[data-fmt]').forEach(b=>b.onclick=()=>downloadReport(b.dataset.fmt));

/* ── Shareable client links ───────────────────────────────────── */
const $share=()=>document.querySelector('#sharePanel');
$('#shareBtn').onclick=()=>{ const p=$share(); if(!p) return; if(p.hidden){ p.hidden=false; renderSharePanel(); } else p.hidden=true; };

async function renderSharePanel(){
  const p=$share();
  if(!state.engagementId){ p.innerHTML='<h4>Share with client</h4><div class="rep-dl-note">Save the engagement first to create a share link.</div>'; return; }
  p.innerHTML='<h4>Share with client</h4><div class="rep-dl-note">Loading…</div>';
  let shares=[];
  try{ shares=((await (await api('/api/engagements/'+state.engagementId+'/shares')).json()).shares)||[]; }catch(e){}
  const origin=location.origin;
  const rows=shares.map(s=>{
    const exp=(s.expires_at||'').slice(0,10);
    const status=s.revoked?'revoked':(s.active?('expires '+exp):('expired '+exp));
    return `<div class="share-row ${s.revoked||!s.active?'revoked':''}">
      <input readonly value="${esc(origin)}/share.html#…" title="Token shown once at creation; copy it then">
      <span class="exp">${esc(status)}</span>
      ${(!s.revoked&&s.active)?`<button class="share-mini" data-revoke="${esc(s.id)}">Revoke</button>`:''}
    </div>`;
  }).join('');
  p.innerHTML=`<h4>Share with client</h4>
    <div class="rep-dl-note" style="margin-bottom:8px">Creates a read-only link to this report (findings, roadmap, coverage) — no account needed. The full link is shown once, at creation.</div>
    <div class="share-create">
      <label class="rep-dl-lbl">Expires in</label>
      <select id="shareTtl"><option value="7">7 days</option><option value="14" selected>14 days</option><option value="30">30 days</option><option value="90">90 days</option></select>
      <button class="share-mini" id="shareCreate">Create link</button>
      <span class="rep-dl-note" id="shareNote"></span>
    </div>
    ${rows||'<div class="rep-dl-note">No active links.</div>'}`;
  $('#shareCreate').onclick=createShareLink;
  p.querySelectorAll('[data-revoke]').forEach(b=>b.onclick=()=>revokeShare(b.dataset.revoke));
}

async function createShareLink(){
  const note=$('#shareNote'); const ttl=parseInt($('#shareTtl').value,10)||14;
  if(note) note.textContent='Creating…';
  try{
    const r=await api('/api/engagements/'+state.engagementId+'/shares',{method:'POST',body:JSON.stringify({ttl_days:ttl})});
    if(!r.ok){ if(note) note.textContent='Failed.'; return; }
    const d=await r.json();
    const full=location.origin+d.url;
    // Show the full link once, in a copyable field prepended to the panel.
    const box=document.createElement('div'); box.className='share-row';
    box.innerHTML=`<input readonly id="newShareUrl" value="${esc(full)}"><button class="share-mini" id="copyShare">Copy</button><span class="exp">new · copy now</span>`;
    const create=$('#sharePanel .share-create'); create.insertAdjacentElement('afterend',box);
    const inp=document.querySelector('#newShareUrl'); inp.focus(); inp.select();
    document.querySelector('#copyShare').onclick=()=>{ inp.select(); try{ navigator.clipboard.writeText(full); }catch(e){ document.execCommand&&document.execCommand('copy'); } document.querySelector('#copyShare').textContent='Copied'; };
    if(note) note.textContent='Link created — copy it now (shown once).';
  }catch(e){ if(note) note.textContent='Failed.'; }
}

async function revokeShare(id){
  try{ await api('/api/shares/'+id,{method:'DELETE'}); }catch(e){}
  renderSharePanel();
}

// Download the server-compiled report (includes findings + evidence) for the
// saved engagement. Uses the auth wrapper, so the bearer token is sent.
async function downloadReport(fmt){
  const note=$('#repDlNote');
  if(!state.engagementId){ if(note) note.textContent='Save the engagement first to download.'; return; }
  if(note) note.textContent='Preparing…';
  try{
    const path=(fmt==='navigator')
      ? '/api/engagements/'+state.engagementId+'/navigator'
      : '/api/engagements/'+state.engagementId+'/report?format='+fmt;
    const res=await api(path);
    if(!res.ok){ if(note) note.textContent='Download failed.'; return; }
    const blob=await res.blob();
    const ext=(fmt==='markdown')?'md':(fmt==='navigator')?'navigator.json':fmt;
    const base=($('#fName').value||'engagement').replace(/[^\w.-]+/g,'_');
    const url=URL.createObjectURL(blob);
    const a=document.createElement('a'); a.href=url; a.download=base+'.'+ext;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1500);
    if(note) note.textContent='';
  }catch(e){ if(note) note.textContent='Download failed.'; }
}
$('#scrim').onclick=e=>{ if(e.target===$('#scrim')) $('#scrim').classList.remove('open'); };
document.addEventListener('keydown',e=>{ if(e.key==='Escape') $('#scrim').classList.remove('open'); });

/* ── Findings manager ─────────────────────────────────────────── */
const SEV_OPTS=['','critical','high','medium','low','informational'];
const STATUS_OPTS=['open','in_remediation','retest','fixed','risk_accepted','false_positive'];
const findState={items:[],selected:null};
let _cvssTimer=null;

function openFindings(){
  if(!state.engagementId){
    const n=$('#execNote'); if(n) n.textContent='Saving engagement…';
    saveEngagement().then(()=>{ if(state.engagementId){ _openFindingsModal(); } else if(n){ n.textContent='Save first to add findings.'; } });
    return;
  }
  _openFindingsModal();
}
function _openFindingsModal(){ $('#findScrim').classList.add('open'); loadFindingsList().then(()=>renderFindingEditor(null)); }
function closeFindings(){ $('#findScrim').classList.remove('open'); }

async function loadFindingsList(){
  try{ const r=await api('/api/findings?engagement_id='+encodeURIComponent(state.engagementId));
    findState.items=(await r.json()).findings||[]; }catch(e){ findState.items=[]; }
  renderFindingsList();
}
function renderFindingsList(){
  const box=$('#findItems'); box.innerHTML='';
  if(!findState.items.length){ box.innerHTML='<p style="color:var(--ink-faint);font-size:13px;padding:10px">No findings yet. Create one, or seed from the library.</p>'; return; }
  findState.items.forEach(f=>{
    const d=el('div','find-item'+(findState.selected===f.id?' sel':''));
    const sev=f.severity||'none';
    d.innerHTML=`<h4>${esc(f.title)||'Untitled'}</h4><div class="fi-meta">
      <span class="sev-chip sev-${esc(sev)}">${esc(sev)}</span>
      <span class="st-chip">${esc((f.status||'open').replace(/_/g,' '))}</span>
      ${f.cvss_score!=null?`<span class="st-chip">CVSS ${esc(f.cvss_score)}</span>`:''}</div>`;
    d.onclick=()=>{ findState.selected=f.id; renderFindingsList(); selectFinding(f.id); };
    box.appendChild(d);
  });
  if(window.stLoop) window.stLoop.afterFindingsList();
}
async function selectFinding(id){
  try{ const f=await (await api('/api/findings/'+id)).json(); renderFindingEditor(f); }catch(e){}
}

function _opt(v,sel){ return `<option value="${esc(v)}"${v===sel?' selected':''}>${esc(v?v.replace(/_/g,' '):'— none —')}</option>`; }
function _csv(a){ return (a||[]).join(', '); }
function _splitCsv(s){ return (s||'').split(',').map(x=>x.trim()).filter(Boolean); }

function renderFindingEditor(f){
  const ed=$('#findEditor'); const isNew=!f;
  f=f||{status:'open',severity:'',affected_assets:[],references:[],technique_ids:[],tags:[],evidence_ids:[]};
  findState.aiDraft=null;
  // Sections holding an accepted AI draft stay labelled until someone edits them.
  const aiTag=k=>(f.ai_drafted_fields||[]).includes(k)?' <span class="ai-badge warn" title="Accepted from an AI draft and not edited since">AI-drafted</span>':'';
  const aiBtn=(!isNew && AI.configured && canOperate())
    ? `<button type="button" class="btn btn-ghost" id="fe_ai"${AI.enabled?'':' disabled title="Switch on AI assist for this engagement on the Scope screen first"'}>Draft with AI</button>` : '';
  ed.innerHTML=`
    <div class="fe-row"><div class="fe-field" style="flex:2"><label>Title</label>
      <input id="fe_title" value="${esc(f.title)}" placeholder="e.g. Unauthenticated RCE in portal"></div></div>
    <div class="fe-row">
      <div class="fe-field"><label>CVSS vector</label>
        <input id="fe_cvss" value="${esc(f.cvss_vector)}" placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H">
        <div class="fe-cvss-out" id="fe_cvss_out"></div></div>
      <div class="fe-field"><label>Severity</label>
        <select id="fe_severity">${SEV_OPTS.map(s=>_opt(s,f.severity||'')).join('')}</select></div>
      <div class="fe-field"><label>Status</label>
        <select id="fe_status">${STATUS_OPTS.map(s=>_opt(s,f.status||'open')).join('')}</select></div>
    </div>
    <div class="fe-field"><label>Affected assets (comma-separated)</label>
      <input id="fe_assets" value="${esc(_csv(f.affected_assets))}" placeholder="host, url, IP"></div>
    <div class="fe-field"><label>Description${aiTag('description')}</label><textarea id="fe_desc">${esc(f.description)}</textarea></div>
    <div class="fe-field"><label>Impact${aiTag('impact')}</label><textarea id="fe_impact">${esc(f.impact)}</textarea></div>
    <div class="fe-field"><label>Reproduction</label><textarea id="fe_repro">${esc(f.reproduction)}</textarea></div>
    <div class="fe-field"><label>Remediation${aiTag('remediation')}</label><textarea id="fe_remed">${esc(f.remediation)}</textarea></div>
    <div class="fe-row">
      <div class="fe-field"><label>ATT&CK technique IDs (comma)</label>
        <input id="fe_tids" value="${esc(_csv(f.technique_ids))}" placeholder="T1190, T1059"></div>
      <div class="fe-field"><label>CWE</label><input id="fe_cwe" value="${esc(f.cwe)}" placeholder="CWE-89"></div>
    </div>
    <div class="fe-row">
      <div class="fe-field"><label>References (comma)</label><input id="fe_refs" value="${esc(_csv(f.references))}"></div>
      <div class="fe-field"><label>Tags (comma)</label><input id="fe_tags" value="${esc(_csv(f.tags))}"></div>
    </div>
    <div class="fe-field"><label>Evidence</label>
      <div class="ev-list" id="fe_evlist"></div>
      <div id="fe_evupload"></div></div>
    <div class="fe-actions">
      <button type="button" class="btn btn-primary" id="fe_save">${isNew?'Create finding':'Save changes'}</button>
      ${isNew?'':'<button type="button" class="btn btn-ghost" id="fe_retest">Retest…</button>'}
      ${isNew?'':'<button type="button" class="btn btn-ghost" id="fe_tolib">Save to library</button>'}
      ${isNew?'':'<button type="button" class="btn btn-ghost" id="fe_del">Delete</button>'}
      ${aiBtn}
      <span class="fe-note" id="fe_note"></span>
    </div>
    <div id="fe_aidraft"></div>`;
  if($('#fe_ai')) $('#fe_ai').onclick=()=>draftFindingWithAi(f);
  // CVSS live scoring.
  const cvssIn=$('#fe_cvss');
  const scoreNow=()=>{ const v=cvssIn.value.trim(); const out=$('#fe_cvss_out');
    if(!v){ out.textContent=''; return; }
    api('/api/cvss?vector='+encodeURIComponent(v)).then(r=>r.json()).then(d=>{
      if(d.score!=null){ out.textContent='Score '+d.score+' · '+d.severity; out.style.color='#7C2A20';
        if(!$('#fe_severity').value) $('#fe_severity').value=d.severity;
      } else { out.textContent=d.version==='4.0'?'v4.0 — enter severity manually':'—'; out.style.color='var(--ink-faint)'; }
    }).catch(()=>{});
  };
  cvssIn.oninput=()=>{ clearTimeout(_cvssTimer); _cvssTimer=setTimeout(scoreNow,400); };
  if(f.cvss_vector) scoreNow();
  $('#fe_save').onclick=()=>saveFinding(f.id);
  if(!isNew){
    $('#fe_del').onclick=()=>deleteFinding(f.id);
    $('#fe_tolib').onclick=()=>saveToLibrary(f.id);
    $('#fe_retest').onclick=()=>doRetest(f.id);
    renderEvidence(f.id);
  } else {
    $('#fe_evupload').innerHTML='<p class="fe-note">Save the finding first to attach evidence.</p>';
  }
  if(window.stLoop) window.stLoop.afterFindingEditor(isNew?null:f);
}

function collectFindingForm(){
  return {
    title:$('#fe_title').value.trim(), cvss_vector:$('#fe_cvss').value.trim()||null,
    severity:$('#fe_severity').value||null, status:$('#fe_status').value,
    affected_assets:_splitCsv($('#fe_assets').value),
    description:$('#fe_desc').value, impact:$('#fe_impact').value,
    reproduction:$('#fe_repro').value, remediation:$('#fe_remed').value,
    technique_ids:_splitCsv($('#fe_tids').value), cwe:$('#fe_cwe').value.trim()||null,
    references:_splitCsv($('#fe_refs').value), tags:_splitCsv($('#fe_tags').value),
  };
}
async function saveFinding(id){
  const note=$('#fe_note'); const body=collectFindingForm();
  if(!body.title){ if(note) note.textContent='Title is required.'; return; }
  // Label the sections that still hold an accepted AI draft word for word.
  const dr=findState.aiDraft;
  if(id && dr && dr.id===id){
    const fields=['description','impact','remediation'].filter(k=>dr.fields[k] && body[k]===dr.fields[k]);
    if(fields.length) body.ai_drafted_fields=fields;
  }
  try{
    let res, saved;
    if(id){ res=await api('/api/findings/'+id,{method:'PUT',body:JSON.stringify(body)}); }
    else { body.engagement_id=state.engagementId; res=await api('/api/findings',{method:'POST',body:JSON.stringify(body)}); }
    if(!res.ok){ if(note) note.textContent='Save failed.'; return; }
    saved=await res.json();
    findState.selected=saved.id;
    await loadFindingsList(); renderFindingEditor(saved);
    const n2=$('#fe_note'); if(n2) n2.textContent='Saved.';
  }catch(e){ if(note) note.textContent='Save failed.'; }
}
async function deleteFinding(id){
  try{ await api('/api/findings/'+id,{method:'DELETE'}); }catch(e){}
  findState.selected=null; await loadFindingsList(); renderFindingEditor(null);
}
async function saveToLibrary(id){
  const note=$('#fe_note');
  try{ const r=await api('/api/findings/'+id+'/save-to-library',{method:'POST'});
    if(note) note.textContent=r.ok?'Saved to library.':'Failed.'; }catch(e){ if(note) note.textContent='Failed.'; }
}
async function doRetest(id){
  const status=prompt('New status (open, in_remediation, retest, fixed, risk_accepted, false_positive):','fixed');
  if(!status) return;
  const note=prompt('Retest note (optional):','')||null;
  try{ const r=await api('/api/findings/'+id+'/retest',{method:'POST',body:JSON.stringify({status,note})});
    if(r.ok){ const f=await r.json(); await loadFindingsList(); renderFindingEditor(f); }
    else { const n=$('#fe_note'); if(n) n.textContent='Retest failed (check status value).'; }
  }catch(e){}
}

async function renderEvidence(fid){
  const up=$('#fe_evupload'), list=$('#fe_evlist'); if(!up) return;
  up.innerHTML='<input type="file" id="fe_evfile"><button type="button" class="btn btn-ghost" id="fe_evadd" style="margin-left:8px;font-size:13px;padding:7px 11px">Upload evidence</button>';
  $('#fe_evadd').onclick=async()=>{
    const inp=$('#fe_evfile'); if(!inp.files||!inp.files[0]) return;
    const fd=new FormData(); fd.append('file',inp.files[0]); fd.append('finding_id',fid); fd.append('engagement_id',state.engagementId);
    const note=$('#fe_note'); if(note) note.textContent='Uploading…';
    try{ const r=await api('/api/evidence',{method:'POST',body:fd});
      if(note) note.textContent=r.ok?'Evidence uploaded.':'Upload failed.'; renderEvidence(fid);
    }catch(e){ if(note) note.textContent='Upload failed.'; }
  };
  try{ const evs=(await (await api('/api/evidence?finding_id='+fid)).json()).evidence||[];
    list.innerHTML=evs.map(e=>`<div class="ev-row"><span class="ev-name">${esc(e.filename)}</span>
      <span style="color:var(--ink-faint);font-size:11px">${(e.size/1024).toFixed(1)} KB · ${esc(String(e.sha256).slice(0,10))}…</span>
      <button data-ev="${esc(e.id)}" data-fn="${esc(e.filename)}">Download</button></div>`).join('')
      ||'<span class="fe-note">No evidence attached.</span>';
    list.querySelectorAll('[data-ev]').forEach(b=>b.onclick=()=>downloadEvidence(b.dataset.ev,b.dataset.fn));
  }catch(e){}
}
async function downloadEvidence(id,filename){
  try{ const r=await api('/api/evidence/'+id+'/download'); if(!r.ok) return;
    const blob=await r.blob(); const url=URL.createObjectURL(blob);
    const a=document.createElement('a'); a.href=url; a.download=filename||'evidence'; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1500);
  }catch(e){}
}
async function findingsFromLibrary(){
  let items=[];
  try{ items=(await (await api('/api/library')).json()).library||[]; }catch(e){}
  const ed=$('#findEditor');
  if(!items.length){ ed.innerHTML='<div class="fe-empty">The library is empty. Create a finding and use “Save to library” to add a reusable template.</div>'; return; }
  ed.innerHTML='<h3 style="font-family:Fraunces,Georgia,serif;color:#7C2A20;margin:0 0 10px">Instantiate from library</h3>'+
    items.map(it=>`<div class="find-item" data-lib="${esc(it.id)}"><h4>${esc(it.title)}</h4>
      <div class="fi-meta"><span class="sev-chip sev-${esc(it.severity||'none')}">${esc(it.severity||'none')}</span>
      ${it.cvss_score!=null?`<span class="st-chip">CVSS ${esc(it.cvss_score)}</span>`:''}</div></div>`).join('');
  ed.querySelectorAll('[data-lib]').forEach(d=>d.onclick=async()=>{
    try{ const r=await api('/api/library/'+d.dataset.lib+'/instantiate?engagement_id='+encodeURIComponent(state.engagementId),{method:'POST'});
      if(r.ok){ const f=await r.json(); findState.selected=f.id; await loadFindingsList(); renderFindingEditor(f); }
    }catch(e){}
  });
}

async function importScan(fileInput){
  const note=$('#findImportNote');
  if(!fileInput.files||!fileInput.files[0]) return;
  if(!state.engagementId){ if(note) note.textContent='Save the engagement first.'; return; }
  const fd=new FormData(); fd.append('file',fileInput.files[0]); fd.append('engagement_id',state.engagementId);
  if(note) note.textContent='Importing…';
  try{
    const r=await api('/api/imports',{method:'POST',body:fd});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ if(note) note.textContent=(d.detail||'Import failed.'); return; }
    if(note) note.textContent=`Imported ${d.imported} finding(s) from ${d.source}.`;
    if(window.stLoop) window.stLoop.afterImport(d, note);
    await loadFindingsList();
  }catch(e){ if(note) note.textContent='Import failed.'; }
  finally{ fileInput.value=''; }
}

$('#findingsBtn').onclick=openFindings;
$('#findClose').onclick=closeFindings;
$('#findImportBtn').onclick=()=>$('#findImportFile').click();
$('#findImportFile').onchange=e=>importScan(e.target);
$('#findNew').onclick=()=>{ findState.selected=null; renderFindingsList(); renderFindingEditor(null); };
$('#findFromLib').onclick=findingsFromLibrary;
$('#findScrim').onclick=e=>{ if(e.target===$('#findScrim')) closeFindings(); };
$('#brandBtn').onclick=openBranding;
$('#brandClose').onclick=closeBranding;
$('#brandScrim').onclick=e=>{ if(e.target===$('#brandScrim')) closeBranding(); };
$('#teamBtn').onclick=openTeam;
$('#teamClose').onclick=closeTeam;
$('#teamScrim').onclick=e=>{ if(e.target===$('#teamScrim')) closeTeam(); };
$('#pwBtn').onclick=()=>openChangePassword(false);
$('#pwClose').onclick=closeChangePassword;
$('#pwScrim').onclick=e=>{ if(e.target===$('#pwScrim') && !CURRENT_USER?.must_change) closeChangePassword(); };

/* ── Team management (admin) ──────────────────────────────────── */
async function openTeam(){
  $('#teamScrim').classList.add('open');
  const body=$('#teamBody'); body.innerHTML='<div class="brand-note">Loading…</div>';
  let users=[];
  try{ users=((await (await api('/api/users')).json()).users)||[]; }catch(e){}
  const rows=users.map(u=>{
    const roles=['viewer','operator','admin'].map(r=>`<option value="${r}"${u.role===r?' selected':''}>${r}</option>`).join('');
    const last=(u.last_login_at||'').slice(0,10)||'—';
    return `<tr class="${u.is_active?'':'u-inactive'}" data-uid="${esc(u.id)}">
      <td>${esc(u.username)}${u.id===CURRENT_USER.id?' <span class="brand-note">(you)</span>':''}</td>
      <td>${esc(u.email)||'—'}</td>
      <td><select class="u-role"${u.id===CURRENT_USER.id?' disabled':''}>${roles}</select></td>
      <td>${u.is_active?'Active':'Inactive'}</td>
      <td>${esc(last)}</td>
      <td class="u-acts">
        <button class="share-mini u-reset">Reset pw</button>
        ${u.id===CURRENT_USER.id?'':`<button class="share-mini u-active">${u.is_active?'Deactivate':'Activate'}</button>`}
      </td></tr>`;
  }).join('');
  body.innerHTML=`
    <div class="team-actions">
      <div class="tf"><label>Username</label><input id="nuName" autocomplete="off"></div>
      <div class="tf"><label>Email</label><input id="nuEmail" autocomplete="off"></div>
      <div class="tf"><label>Role</label><select id="nuRole"><option value="operator">operator</option><option value="viewer">viewer</option><option value="admin">admin</option></select></div>
      <div class="tf"><label>Temp password (≥12)</label><input id="nuPass" autocomplete="off"></div>
      <button class="btn btn-primary" id="nuCreate" style="padding:9px 14px">Add user</button>
      <span class="brand-note" id="teamNote"></span>
    </div>
    <table class="team"><thead><tr><th>User</th><th>Email</th><th>Role</th><th>Status</th><th>Last login</th><th></th></tr></thead>
    <tbody>${rows}</tbody></table>`;
  $('#nuCreate').onclick=createTeamUser;
  body.querySelectorAll('tr[data-uid]').forEach(tr=>{
    const uid=tr.dataset.uid;
    const rs=tr.querySelector('.u-role'); if(rs&&!rs.disabled) rs.onchange=()=>patchUser(uid,{role:rs.value});
    const ra=tr.querySelector('.u-reset'); if(ra) ra.onclick=()=>resetUserPw(uid,ra);
    const ua=tr.querySelector('.u-active'); if(ua) ua.onclick=()=>patchUser(uid,{is_active:tr.classList.contains('u-inactive')},true);
  });
}
function closeTeam(){ $('#teamScrim').classList.remove('open'); }
async function createTeamUser(){
  const note=$('#teamNote');
  const username=$('#nuName').value.trim(), email=$('#nuEmail').value.trim()||null,
        role=$('#nuRole').value, password=$('#nuPass').value;
  if(!username||!password){ if(note) note.textContent='Username and a temp password are required.'; return; }
  try{ const r=await api('/api/users',{method:'POST',body:JSON.stringify({username,email,role,password})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ if(note) note.textContent=(d.detail||'Create failed.'); return; }
    openTeam();
  }catch(e){ if(note) note.textContent='Create failed.'; }
}
async function patchUser(uid,fields,reload){
  try{ await api('/api/users/'+uid,{method:'PATCH',body:JSON.stringify(fields)}); }catch(e){}
  if(reload!==false) openTeam();
}
async function resetUserPw(uid,btn){
  if(!confirm('Reset this user’s password? Their sessions end and they must set a new one.')) return;
  try{ const r=await api('/api/users/'+uid+'/reset-password',{method:'POST'});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ btn.textContent='Failed'; return; }
    const td=btn.closest('td'); td.innerHTML='<span class="temp-pw" title="Copy and give to the user">'+esc(d.temp_password)+'</span>';
  }catch(e){ btn.textContent='Failed'; }
}

/* ── Change password (voluntary or forced) ────────────────────── */
function openChangePassword(forced){
  $('#pwScrim').classList.add('open');
  $('#pwClose').hidden=!!forced;
  const body=$('#pwBody');
  body.innerHTML=`
    ${forced?'<div class="pw-forced">Your password was reset. Set a new one to continue.</div>':''}
    <div class="fe-field"><label>Current password</label><input id="pwCur" type="password" autocomplete="current-password"></div>
    <div class="fe-field"><label>New password (at least 12 characters)</label><input id="pwNew" type="password" autocomplete="new-password"></div>
    <div class="fe-field"><label>Confirm new password</label><input id="pwConf" type="password" autocomplete="new-password"></div>
    <div class="brand-actions"><button class="btn btn-primary" id="pwSave">Update password</button><span class="brand-note" id="pwNote"></span></div>`;
  $('#pwSave').onclick=submitChangePassword;
}
function closeChangePassword(){ $('#pwScrim').classList.remove('open'); }
async function submitChangePassword(){
  const note=$('#pwNote');
  const cur=$('#pwCur').value, nw=$('#pwNew').value, cf=$('#pwConf').value;
  if(nw.length<12){ if(note) note.textContent='New password must be at least 12 characters.'; return; }
  if(nw!==cf){ if(note) note.textContent='Passwords do not match.'; return; }
  try{ const r=await api('/api/auth/change-password',{method:'POST',body:JSON.stringify({current_password:cur,new_password:nw})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ if(note) note.textContent=(d.detail||'Update failed.'); return; }
    if(CURRENT_USER) CURRENT_USER.must_change=false;
    if(note) note.textContent='Password updated.';
    setTimeout(closeChangePassword,700);
  }catch(e){ if(note) note.textContent='Update failed.'; }
}

/* ── Engagement templates ─────────────────────────────────────── */
let TEMPLATES=[];
async function loadTemplates(){
  try{ TEMPLATES=((await (await api('/api/engagement-templates')).json()).templates)||[]; }catch(e){ TEMPLATES=[]; }
  const sel=$('#tmplSelect'); if(!sel) return;
  sel.innerHTML='<option value="">— none —</option>'+TEMPLATES.map(t=>{
    const tag=t.builtin?' (built-in)':'';
    return `<option value="${esc(t.id)}">${esc(t.name)}${tag}</option>`;
  }).join('');
  updateTmplButtons();
}
function updateTmplButtons(){
  const sel=$('#tmplSelect'); const t=TEMPLATES.find(x=>x.id===sel.value);
  const del=$('#tmplDelete'); if(del) del.hidden = !(t && !t.builtin);
}
function applyTemplate(){
  const t=TEMPLATES.find(x=>x.id===$('#tmplSelect').value);
  const note=$('#tmplNote'); if(!t){ if(note) note.textContent='Pick a template first.'; return; }
  if(t.objective) state.objective=t.objective;
  if(t.box_type) state.box=t.box_type;
  state.platforms=new Set(t.scope_platforms||[]);
  state.restrictions=new Set(t.restrictions||[]);
  if(t.time_budget_hours!=null){ const b=$('#fBudget'); if(b) b.value=t.time_budget_hours; }
  buildIntake(); syncChips();
  if(note) note.textContent='Applied “'+t.name+'”. Adjust anything, then generate plans.';
}
async function saveTemplate(){
  const note=$('#tmplNote');
  const name=prompt('Template name:', 'My engagement preset'); if(!name) return;
  const description=prompt('Short description (optional):','')||null;
  const budget=parseFloat($('#fBudget').value);
  const body={ name, description, objective:state.objective, box_type:state.box,
    scope_platforms:[...state.platforms], restrictions:[...state.restrictions],
    time_budget_hours: isNaN(budget)?null:budget };
  try{ const r=await api('/api/engagement-templates',{method:'POST',body:JSON.stringify(body)});
    if(!r.ok){ if(note) note.textContent='Save failed.'; return; }
    const t=await r.json(); await loadTemplates(); $('#tmplSelect').value=t.id; updateTmplButtons();
    if(note) note.textContent='Saved template “'+name+'”.';
  }catch(e){ if(note) note.textContent='Save failed.'; }
}
async function deleteTemplate(){
  const sel=$('#tmplSelect'); const t=TEMPLATES.find(x=>x.id===sel.value);
  if(!t || t.builtin) return;
  if(!confirm('Delete template “'+t.name+'”?')) return;
  try{ await api('/api/engagement-templates/'+t.id,{method:'DELETE'}); }catch(e){}
  await loadTemplates();
}
if($('#tmplApply')) $('#tmplApply').onclick=applyTemplate;
if($('#tmplSave')) $('#tmplSave').onclick=saveTemplate;
if($('#tmplDelete')) $('#tmplDelete').onclick=deleteTemplate;
if($('#tmplSelect')) $('#tmplSelect').onchange=updateTmplButtons;

/* ── Login ────────────────────────────────────────────────────── */
function showLogin(msg){
  const ov=$('#loginOverlay'); if(!ov) return;
  ov.hidden=false;
  const e=$('#loginError'); if(e) e.textContent=msg||'';
  const u=$('#loginUser'); if(u) u.focus();
}
function hideLogin(){ const ov=$('#loginOverlay'); if(ov) ov.hidden=true; }

let LOGIN_MODE='login';
async function loadAuthConfig(){
  try{
    const c=await (await fetch('/api/auth/config')).json();
    if(c.signup_enabled){ const t=$('#signupToggle'); if(t) t.hidden=false; }
    if(c.sso_enabled){ const s=$('#ssoBlock'); if(s) s.hidden=false;
      const btn=$('#ssoBtn'); if(btn && c.sso_label) btn.textContent=c.sso_label; }
  }catch(e){}
}
function setLoginMode(m){
  LOGIN_MODE=m; const signup=(m==='signup');
  const of=$('#signupOrgField'), ef=$('#signupEmailField');
  if(of) of.hidden=!signup; if(ef) ef.hidden=!signup;
  $('#loginBtn').textContent=signup?'Create account':'Sign in';
  const sub=$('#loginSub'); if(sub) sub.textContent=signup
    ? 'Create your organization and admin account.'
    : 'Sign in to plan and document authorized engagements.';
  const t=$('#signupToggle'); if(t) t.textContent=signup?'Have an account? Sign in':'Create an account';
  $('#loginPass').setAttribute('autocomplete', signup?'new-password':'current-password');
  const e=$('#loginError'); if(e) e.textContent='';
}

async function doSignup(){
  const org=$('#signupOrg').value.trim(), username=$('#loginUser').value.trim(),
        password=$('#loginPass').value, email=$('#signupEmail').value.trim()||null;
  if(!org||!username||!password){ $('#loginError').textContent='Organization, username, and password are required.'; return; }
  if(password.length<12){ $('#loginError').textContent='Password must be at least 12 characters.'; return; }
  const btn=$('#loginBtn'); if(btn) btn.disabled=true;
  try{
    const res=await fetch('/api/auth/signup',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({org_name:org,username,password,email})});
    const d=await res.json().catch(()=>({}));
    if(!res.ok){ $('#loginError').textContent=(d.detail||'Could not create the account.'); return; }
    // Sign-up answers the same whether or not the username was free (so it
    // cannot be used to test which usernames exist); signing in is the check.
    const lr=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username,password})});
    if(!lr.ok){ $('#loginError').textContent=lr.status===429?'Too many attempts. Try again in a few minutes.'
      :'Could not sign in with that username. It may already be in use: choose another, or sign in if the account is yours.'; return; }
    const ld=await lr.json();
    setToken(ld.token); CURRENT_USER=ld.user; $('#loginPass').value=''; await startApp();
  }catch(e){ $('#loginError').textContent='Could not reach the server.'; }
  finally{ if(btn) btn.disabled=false; }
}

async function doLogin(){
  const username=$('#loginUser').value.trim(), password=$('#loginPass').value;
  if(!username||!password){ $('#loginError').textContent='Enter a username and password.'; return; }
  const btn=$('#loginBtn'); if(btn) btn.disabled=true;
  try{
    const res=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username,password})});
    if(!res.ok){
      const d=await res.json().catch(()=>({}));
      $('#loginError').textContent=(res.status===429)?(d.detail||'Too many attempts.'):'Invalid credentials.';
      return;
    }
    const data=await res.json();
    setToken(data.token); CURRENT_USER=data.user;
    $('#loginPass').value='';
    await startApp();
  }catch(e){ $('#loginError').textContent='Could not reach the server.'; }
  finally{ if(btn) btn.disabled=false; }
}

async function logout(){
  try{ await api('/api/auth/logout',{method:'POST'}); }catch(e){}
  setToken(null); CURRENT_USER=null;
  showLogin(); go('home');
}

function refreshUserChip(){
  const chip=$('#userChip'); if(!chip) return;
  if(CURRENT_USER){ chip.hidden=false; $('#userName').textContent=CURRENT_USER.username+' · '+CURRENT_USER.role;
    const bb=$('#brandBtn'); if(bb) bb.hidden = (CURRENT_USER.role!=='admin');
    const tb=$('#teamBtn'); if(tb) tb.hidden = (CURRENT_USER.role!=='admin');
  } else chip.hidden=true;
}

/* ── Branding settings (admin) ────────────────────────────────── */
async function openBranding(){
  $('#brandScrim').classList.add('open');
  const body=$('#brandBody'); body.innerHTML='<div class="brand-note">Loading…</div>';
  let b={};
  try{ b=await (await api('/api/branding')).json(); }catch(e){}
  const accent=(b.accent&&/^#[0-9A-Fa-f]{6}$/.test(b.accent))?b.accent:'#B0472C';
  body.innerHTML=`
    <div class="brand-note" style="margin-bottom:14px">Applied to your reports (PDF / DOCX), the report modal, and shared client links.</div>
    <div class="fe-field"><label>Accent colour</label>
      <div class="brand-color"><input type="color" id="brAccent" value="${esc(accent)}">
        <input type="text" id="brAccentHex" value="${esc(accent)}" style="max-width:130px" spellcheck="false"></div></div>
    <div class="fe-field"><label>Company name (shown as “Prepared by”)</label>
      <input type="text" id="brCompany" value="${esc(b.company_name)}" placeholder="Your consultancy name"></div>
    <div class="fe-field"><label>Confidentiality label</label>
      <input type="text" id="brConf" value="${esc(b.confidentiality)}" placeholder="CONFIDENTIAL"></div>
    <div class="fe-field"><label>Report footer</label>
      <input type="text" id="brFooter" value="${esc(b.footer)}" placeholder="© Your Company · Confidential"></div>
    <div class="fe-field"><label>Logo</label>
      <div class="brand-logo">
        <img id="brLogoImg" alt="logo" ${b.has_logo?'':'hidden'} src="${b.has_logo?('/api/branding/logo?t='+Date.now()):''}">
        <div>
          <input type="file" id="brLogoFile" accept="image/*" hidden>
          <div class="brand-actions">
            <button type="button" class="share-mini" id="brLogoBtn">Upload logo</button>
            ${b.has_logo?'<button type="button" class="share-mini" id="brLogoDel">Remove</button>':''}
          </div>
          <div class="brand-note" style="margin-top:5px">PNG/JPG/SVG, up to 256 KB.</div>
        </div>
      </div></div>
    <div class="brand-actions"><button type="button" class="btn btn-primary" id="brSave">Save</button>
      <span class="brand-note" id="brNote"></span></div>`;
  // Sync color <-> hex
  const col=$('#brAccent'), hex=$('#brAccentHex');
  col.oninput=()=>{ hex.value=col.value; };
  hex.oninput=()=>{ if(/^#[0-9A-Fa-f]{6}$/.test(hex.value)) col.value=hex.value; };
  $('#brSave').onclick=saveBranding;
  $('#brLogoBtn').onclick=()=>$('#brLogoFile').click();
  $('#brLogoFile').onchange=e=>uploadLogo(e.target);
  const del=$('#brLogoDel'); if(del) del.onclick=deleteLogo;
}
function closeBranding(){ $('#brandScrim').classList.remove('open'); }

async function saveBranding(){
  const note=$('#brNote'); const hex=$('#brAccentHex').value.trim();
  if(hex && !/^#[0-9A-Fa-f]{6}$/.test(hex)){ if(note) note.textContent='Accent must be a #RRGGBB colour.'; return; }
  const body={ accent:hex||null, company_name:$('#brCompany').value.trim()||null,
    confidentiality:$('#brConf').value.trim()||null, footer:$('#brFooter').value.trim()||null };
  if(note) note.textContent='Saving…';
  try{ const r=await api('/api/branding',{method:'PUT',body:JSON.stringify(body)});
    if(note) note.textContent=r.ok?'Saved.':'Save failed.'; }catch(e){ if(note) note.textContent='Save failed.'; }
}
async function uploadLogo(inp){
  const note=$('#brNote'); if(!inp.files||!inp.files[0]) return;
  const fd=new FormData(); fd.append('file',inp.files[0]);
  if(note) note.textContent='Uploading logo…';
  try{ const r=await api('/api/branding/logo',{method:'POST',body:fd});
    if(!r.ok){ const d=await r.json().catch(()=>({})); if(note) note.textContent=(d.detail||'Upload failed.'); return; }
    if(note) note.textContent='Logo updated.'; openBranding();
  }catch(e){ if(note) note.textContent='Upload failed.'; }
  finally{ inp.value=''; }
}
async function deleteLogo(){
  try{ await api('/api/branding/logo',{method:'DELETE'}); }catch(e){}
  openBranding();
}

/* ── AI assist (opt-in drafting) ──────────────────────────────── */
// Controls stay hidden unless the server reports AI assist as configured, and
// disabled until it is switched on for the open engagement. Everything the
// assistant returns is untrusted text: it reaches the page only through esc(),
// .value or .textContent, and nothing is kept until the user applies it and
// saves through the ordinary routes.
const AI={configured:false,enabled:false,notices:{}};
const canOperate=()=>!!CURRENT_USER && CURRENT_USER.role!=='viewer';
let ROE_PROPOSAL=null;

async function refreshAiStatus(){
  AI.configured=false; AI.enabled=false;
  try{
    const q=state.engagementId?('?engagement_id='+encodeURIComponent(state.engagementId)):'';
    const r=await api('/api/ai/status'+q);
    if(r.ok){ const d=await r.json(); AI.configured=!!d.configured; AI.enabled=!!d.engagement_enabled; AI.notices=d.notices||{}; }
  }catch(e){}
  applyAiVisibility();
}
function applyAiVisibility(){
  const show=AI.configured && canOperate(), live=show && AI.enabled;
  const panel=$('#aiPanel'); if(panel) panel.hidden=!show;
  const tg=$('#aiEngToggle'); if(tg) tg.checked=AI.enabled;
  const box=$('#aiRoeBox'); if(box) box.hidden=!live;
  const rn=$('#aiRoeNotice'); if(rn) rn.textContent=AI.notices.roe_parse||'';
  ['#aiPlanBtn','#aiScanBtn'].forEach(s=>{ const b=$(s); if(!b) return; b.hidden=!show; b.disabled=!live; });
}
function resetAiPanels(){
  ROE_PROPOSAL=null;
  const r=$('#aiRoeResult'); if(r) r.innerHTML='';
  ['#aiRoeNote','#aiEngNote'].forEach(s=>{ const n=$(s); if(n) n.textContent=''; });
  const t=$('#aiRoeText'); if(t) t.value='';
  const f=$('#aiRoeFile'); if(f) f.value='';
}

async function setAiForEngagement(on){
  const note=$('#aiEngNote');
  if(on && !confirm('Allow AI assist for this engagement?\n\nWhen you press an AI button, the data described beside it is sent to Anthropic. Leave this off if the client agreement does not allow that.')){ applyAiVisibility(); return; }
  if(!state.engagementId) await saveEngagement();
  if(!state.engagementId){ if(note) note.textContent='Could not save the engagement, so the setting was not changed.'; applyAiVisibility(); return; }
  try{
    const r=await api('/api/ai/engagements/'+encodeURIComponent(state.engagementId),{method:'PUT',body:JSON.stringify({enabled:!!on})});
    if(note) note.textContent=r.ok?(on?'AI assist is on for this engagement.':'AI assist is off for this engagement.'):'Could not change the setting.';
  }catch(e){ if(note) note.textContent='Could not change the setting.'; }
  await refreshAiStatus();
}

// One AI request: say what will be sent, ask, call, and surface a plain error.
async function aiCall(feature,path,opts,noteEl){
  const notice=AI.notices[feature]||'Data from this engagement will be sent to Anthropic.';
  if(!confirm(notice+'\n\nContinue?')) return null;
  if(noteEl) noteEl.textContent='Asking the assistant…';
  try{
    const r=await api(path,opts);
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ if(noteEl) noteEl.textContent=(typeof d.detail==='string'?d.detail:'AI assist request failed.'); return null; }
    if(noteEl) noteEl.textContent='';
    return d;
  }catch(e){ if(noteEl) noteEl.textContent='AI assist request failed.'; return null; }
}

/* 1 — RoE / SoW → proposed scope */
const ROE_GROUPS=[['in_scope_targets','In-scope targets'],['out_of_scope','Out-of-scope targets'],
  ['scope_platforms','Platforms'],['restrictions','Restrictions'],['forbidden_technique_ids','Forbidden techniques']];
const ROE_SINGLE=[['objective','Objective'],['box_type','Box type'],['time_budget_hours','Time budget (hours)'],
  ['authorization_ref','Authorization reference']];
const ROE_NOTES=[['testing_windows','Testing window'],['allowed_techniques','Allowed'],['forbidden_other','Forbidden'],
  ['other_restrictions','Restriction'],['contact_roles','Contact role']];

function roeItemHTML(kind,key,i,shown,it){
  return `<label class="ai-item"><input type="checkbox" data-kind="${esc(kind)}" data-key="${esc(key)}" data-i="${esc(i)}"${it.verified?' checked':''}>
    <span style="flex:1"><span class="av">${esc(shown)}</span><span class="aq">“${esc(it.quote)}”</span></span>
    <span class="ai-badge ${it.verified?'ok':'warn'}">${it.verified?'quote found':'unverified'}</span></label>`;
}
async function runRoeParse(){
  const note=$('#aiRoeNote');
  if(!state.engagementId){ note.textContent='Save the engagement first.'; return; }
  const fi=$('#aiRoeFile'), file=fi.files&&fi.files[0], text=$('#aiRoeText').value;
  if(!file && !text.trim()){ note.textContent='Paste the document text or choose a PDF.'; return; }
  const fd=new FormData(); fd.append('engagement_id',state.engagementId);
  if(file) fd.append('file',file); else fd.append('text',text);
  const d=await aiCall('roe_parse','/api/ai/roe-parse',{method:'POST',body:fd},note);
  if(!d) return;
  ROE_PROPOSAL=d; renderRoeProposal();
}
function renderRoeProposal(){
  const d=ROE_PROPOSAL, out=$('#aiRoeResult');
  if(!d){ out.innerHTML=''; return; }
  const p=d.proposal||{}, n=d.notes||{};
  const unchecked=d.source&&d.source.quote_check==='unavailable';
  let items='';
  ROE_GROUPS.forEach(([k,label])=>{ const list=p[k]||[]; if(!list.length) return;
    items+=`<div class="ai-group"><h4>${esc(label)}</h4>${list.map((it,i)=>roeItemHTML('list',k,i,it.value,it)).join('')}</div>`; });
  const singles=ROE_SINGLE.filter(([k])=>p[k]);
  if(singles.length) items+=`<div class="ai-group"><h4>Engagement fields</h4>${singles.map(([k,label])=>roeItemHTML('single',k,0,label+': '+p[k].value,p[k])).join('')}</div>`;
  let notes='';
  ROE_NOTES.forEach(([k,label])=>(n[k]||[]).forEach((it,i)=>{ notes+=roeItemHTML('note',k,i,label+': '+it.value,it); }));
  if(notes) items+=`<div class="ai-group"><h4>For the RoE notes (no structured field)</h4>${notes}</div>`;
  out.innerHTML=`<p class="ai-notice">Proposed by the assistant — nothing has been saved. Check each item against the sentence quoted under it, tick what you accept, then apply it to the form and save.
      Items marked “unverified” quote text that was not found in the document${unchecked?' (quotes could not be checked for this PDF)':''}; they start unticked.
      ${d.dropped?esc(d.dropped)+' item(s) were discarded because they failed validation.':''}</p>
    ${items||'<p class="fe-note">The assistant found nothing it could attribute to the document.</p>'}
    <div class="ai-row">${items?'<button type="button" class="btn btn-primary" id="aiRoeApply">Apply ticked items to the form</button>':''}
      <button type="button" class="btn btn-ghost" id="aiRoeDiscard">Discard</button>
      <button type="button" class="btn btn-ghost" id="aiRoeSave" hidden>Save engagement</button>
      <span class="fe-note" id="aiRoeApplyNote"></span></div>`;
  if($('#aiRoeApply')) $('#aiRoeApply').onclick=applyRoeProposal;
  $('#aiRoeDiscard').onclick=()=>{ ROE_PROPOSAL=null; out.innerHTML=''; };
  $('#aiRoeSave').onclick=async()=>{ const ok=await saveEngagement();
    $('#aiRoeApplyNote').textContent=ok?'Engagement saved.':'Save rejected — check the scope fields.'; };
}
// Copies the ticked items into the scope form. Saving is a separate step and
// goes through the same validated route as hand-entered scope.
function applyRoeProposal(){
  const d=ROE_PROPOSAL; if(!d) return;
  const p=d.proposal||{}, n=d.notes||{};
  const addCsv=(sel,v)=>{ const cur=_splitCsv($(sel).value); if(!cur.includes(String(v))) cur.push(String(v)); $(sel).value=cur.join(', '); };
  const noteLines=[]; let count=0;
  $('#aiRoeResult').querySelectorAll('input[type=checkbox]:checked').forEach(cb=>{
    const kind=cb.dataset.kind, k=cb.dataset.key, i=+cb.dataset.i;
    if(kind==='list'){ const it=(p[k]||[])[i]; if(!it) return; count++;
      if(k==='in_scope_targets') addCsv('#fTargets',it.value);
      else if(k==='out_of_scope') addCsv('#fOutScope',it.value);
      else if(k==='forbidden_technique_ids') addCsv('#fForbidden',it.value);
      else if(k==='scope_platforms') state.platforms.add(it.value);
      else if(k==='restrictions') state.restrictions.add(it.value);
    } else if(kind==='single'){ const it=p[k]; if(!it) return; count++;
      if(k==='objective') state.objective=it.value;
      else if(k==='box_type') state.box=it.value;
      else if(k==='time_budget_hours') $('#fBudget').value=it.value;
      else if(k==='authorization_ref') $('#fAuth').value=it.value;
    } else if(kind==='note'){ const it=(n[k]||[])[i]; if(!it) return; count++;
      const label=(ROE_NOTES.find(x=>x[0]===k)||['',k])[1]; noteLines.push(label+': '+it.value); }
  });
  if(noteLines.length){ const ta=$('#fRoeNotes'); ta.value=(ta.value?ta.value.replace(/\s+$/,'')+'\n':'')+noteLines.join('\n'); }
  buildIntake(); syncChips();
  $('#aiRoeApplyNote').textContent=count+' item(s) copied to the form — not saved yet. Review the fields above, then save.';
  $('#aiRoeSave').hidden=false;
}

/* 2 — finding → draft description / impact / remediation */
async function draftFindingWithAi(f){
  const box=$('#fe_aidraft'), note=$('#fe_note');
  const d=await aiCall('finding_writeup','/api/ai/finding-writeup',{method:'POST',body:JSON.stringify({finding_id:f.id})},note);
  if(!d||!d.draft||!box) return;
  const dr=d.draft, parts=[['description','Description','#fe_desc'],['impact','Impact','#fe_impact'],['remediation','Remediation','#fe_remed']];
  box.innerHTML=`<div class="ai-draft"><p class="ai-notice">AI draft — not saved. Read it, then use it or discard it.
      ${d.redactions?esc(d.redactions)+' secret-looking value(s) were redacted before sending.':''}</p>
    ${parts.map(([k,l])=>`<div class="ai-group"><h4>${esc(l)}</h4><pre>${esc(dr[k])}</pre></div>`).join('')}
    <div class="ai-row"><button type="button" class="btn btn-primary" id="fe_ai_use">Use this draft</button>
      <button type="button" class="btn btn-ghost" id="fe_ai_drop">Discard</button></div></div>`;
  $('#fe_ai_drop').onclick=()=>{ box.innerHTML=''; };
  $('#fe_ai_use').onclick=()=>{
    const filled=parts.some(([k,l,sel])=>dr[k] && $(sel).value.trim());
    if(filled && !confirm('Replace the current description, impact and remediation text with the draft?')) return;
    parts.forEach(([k,l,sel])=>{ if(dr[k]) $(sel).value=dr[k]; });
    findState.aiDraft={id:f.id,fields:dr};
    box.innerHTML='';
    const n2=$('#fe_note'); if(n2) n2.textContent='Draft placed in the form — not saved yet. Edit it as needed, then Save changes.';
  };
}

/* 3 — plan → rationale per step + detection notes per technique */
function planNotesHTML(notes){
  const steps=(notes.steps||[]).map(s=>{ const p=PB[s.tid]||{}; const idx=state.plan.findIndex(x=>x.uid===s.uid);
    return `<div class="ai-item"><span style="flex:1"><span class="av">${idx>=0?'Step '+(idx+1)+' · ':''}${esc(s.tid)} ${esc(p.name||'')}</span>
      <span class="aq" style="font-style:normal">${esc(s.rationale)}</span></span></div>`; }).join('');
  const dets=(notes.detections||[]).map(x=>{ const p=PB[x.technique_id]||{};
    const li=a=>(a||[]).map(t=>`<li>${esc(t)}</li>`).join('');
    return `<div class="ai-item"><span style="flex:1"><span class="av">${esc(x.technique_id)} ${esc(p.name||'')}</span>
      <span class="aq" style="font-style:normal">Telemetry<ul>${li(x.telemetry)}</ul>Detections<ul>${li(x.detections)}</ul></span></span></div>`; }).join('');
  return `<div class="ai-group"><h4>Why each step is in the plan</h4>${steps||'<p class="fe-note">None.</p>'}</div>
    <div class="ai-group"><h4>What defenders should expect to see</h4>${dets||'<p class="fe-note">None.</p>'}</div>`;
}
function showPlanNotes(notes,kept,dropped){
  $('#aiHeading').textContent='Plan rationale & detection notes';
  $('#aiBody').innerHTML=`<p class="ai-notice">${kept
      ?'AI-drafted notes kept with this engagement. They appear in the report labelled “AI-drafted”.'
      :'Drafted by the assistant — not saved. Technique IDs were checked against this plan'+(dropped?'; non-matching entries discarded: '+esc(dropped):'')+'.'}</p>
    ${planNotesHTML(notes)}
    <div class="ai-row">${kept
      ?'<button type="button" class="btn btn-ghost" id="aiPlanAgain">Draft again</button><button type="button" class="btn btn-ghost" id="aiPlanRemove">Remove from engagement</button>'
      :'<button type="button" class="btn btn-primary" id="aiPlanKeep">Keep with engagement</button><button type="button" class="btn btn-ghost" id="aiPlanDrop">Discard</button>'}
      <span class="fe-note" id="aiPlanNote"></span></div>`;
  $('#aiScrim').classList.add('open');
  const close=()=>$('#aiScrim').classList.remove('open');
  if(kept){
    $('#aiPlanAgain').onclick=()=>draftPlanNotes($('#aiPlanNote'));
    $('#aiPlanRemove').onclick=async()=>{ state.aiPlanNotes=null; await saveEngagement(); close(); };
  } else {
    $('#aiPlanDrop').onclick=close;
    $('#aiPlanKeep').onclick=async()=>{
      state.aiPlanNotes={generated_at:notes.generated_at||null, model:notes.model||null,
        steps:(notes.steps||[]).map(s=>({uid:s.uid,tid:s.tid,rationale:s.rationale})),
        detections:(notes.detections||[]).map(x=>({technique_id:x.technique_id,telemetry:x.telemetry||[],detections:x.detections||[]}))};
      const ok=await saveEngagement();
      if(ok && state.aiPlanNotes) showPlanNotes(state.aiPlanNotes,true);
      else $('#aiPlanNote').textContent=ok?'Nothing matched the saved plan.':'Save rejected.';
    };
  }
}
async function draftPlanNotes(noteEl){
  // Notes are drafted from the plan as saved, so save first.
  if(!(await saveEngagement())) return;
  const d=await aiCall('plan_notes','/api/ai/plan-notes',{method:'POST',body:JSON.stringify({engagement_id:state.engagementId})},noteEl);
  if(d) showPlanNotes(d,false,d.dropped_invalid);
}
function openPlanNotes(){
  const kept=state.aiPlanNotes;
  if(kept && ((kept.steps||[]).length || (kept.detections||[]).length)) showPlanNotes(kept,true);
  else draftPlanNotes($('#execNote'));
}

/* 4 — imported scan findings → candidate plays */
async function suggestPlays(){
  const note=$('#findImportNote');
  const d=await aiCall('scan_plays','/api/ai/scan-plays',{method:'POST',body:JSON.stringify({engagement_id:state.engagementId})},note);
  if(!d) return;
  findState.selected=null; renderFindingsList();
  const sugg=d.suggestions||[], exF=d.excluded_findings||[], exP=d.excluded_plays||[];
  const rows=sugg.map((s,i)=>`<div class="ai-item"><span style="flex:1">
      <span class="av">${esc(s.technique_id)} · ${esc(s.technique_name)}</span>
      <span class="aq" style="font-style:normal">For finding: ${esc(s.finding_title)}</span>
      <span class="aq">${esc(s.rationale)}</span></span>
      <span class="ai-badge">${esc(s.confidence)}</span>
      <button type="button" class="share-mini" data-add="${esc(i)}"${pieceIn(s.technique_id)?' disabled':''}>${pieceIn(s.technique_id)?'In plan':'Add to plan'}</button></div>`).join('');
  $('#findEditor').innerHTML=`<h3 style="font-family:Fraunces,Georgia,serif;color:#7C2A20;margin:0 0 10px">Candidate plays from imported findings</h3>
    <p class="ai-notice">Suggested by the assistant — nothing has been added to the plan. Only playbook entries this engagement's
      restrictions allow, and only findings outside its out-of-scope list, were considered.
      ${d.dropped_invalid?esc(d.dropped_invalid)+' suggestion(s) naming something else were discarded.':''}
      ${d.findings_truncated?esc(d.findings_truncated)+' lower-severity finding(s) were left out to keep the request small.':''}</p>
    ${rows||'<p class="fe-note">No candidate plays for the imported findings.</p>'}
    ${exF.length?`<div class="ai-group"><h4>Findings left out (out of scope)</h4>${exF.map(x=>`<div class="ai-item"><span style="flex:1"><span class="av">${esc(x.title)}</span><span class="aq" style="font-style:normal">${esc(x.reason)}</span></span></div>`).join('')}</div>`:''}
    ${exP.length?`<div class="ai-group"><h4>Plays ruled out by the engagement's rules</h4>${exP.map(x=>`<div class="ai-item"><span class="aq" style="font-style:normal">${esc(x)}</span></div>`).join('')}</div>`:''}
    <span class="fe-note" id="aiScanNote"></span>`;
  $('#findEditor').querySelectorAll('[data-add]').forEach(b=>b.onclick=()=>{
    const s=sugg[+b.dataset.add];
    if(!s || !PB[s.technique_id] || pieceIn(s.technique_id)) return;
    addPiece(s.technique_id);
    if(state.view==='execute' && state.execIndex!=null) renderExecute();
    b.textContent='Added'; b.disabled=true;
    $('#aiScanNote').textContent='Added to the plan — use Save on the Execute screen to keep it.';
  });
}

$('#aiEngToggle').onchange=e=>setAiForEngagement(e.target.checked);
$('#aiRoeBtn').onclick=runRoeParse;
$('#aiPlanBtn').onclick=openPlanNotes;
$('#aiScanBtn').onclick=suggestPlays;
$('#aiClose').onclick=()=>$('#aiScrim').classList.remove('open');
$('#aiScrim').onclick=e=>{ if(e.target===$('#aiScrim')) $('#aiScrim').classList.remove('open'); };

/* ── Boot ─────────────────────────────────────────────────────── */
async function startApp(){
  try{ SIEGE = await (await api('/api/bootstrap')).json(); }
  catch(e){
    if(String(e && e.message)==='unauthorized') return;  // login overlay already shown
    document.body.innerHTML='<div style="padding:48px;font-family:Georgia,serif;max-width:640px;margin:0 auto"><h1>Siege Tower</h1><p>Could not load planning data. Ensure the server is running and reload this page.</p></div>';
    return;
  }
  // (Re)populate the technique map now that SIEGE actually holds the playbook.
  for(const k in PB) delete PB[k];
  (SIEGE.playbook||[]).forEach(p => PB[p.technique_id] = p);
  hideLogin();
  buildIntake(); syncChips(); initBoardDnD(); renderHistory(); refreshUserChip(); loadTemplates(); refreshAiStatus(); go('home');
  if(CURRENT_USER && CURRENT_USER.must_change) openChangePassword(true);
}

async function boot(){
  const loginForm=$('#loginForm');
  if(loginForm) loginForm.addEventListener('submit', e=>{ e.preventDefault(); (LOGIN_MODE==='signup'?doSignup():doLogin()); });
  const st=$('#signupToggle'); if(st) st.onclick=e=>{ e.preventDefault(); setLoginMode(LOGIN_MODE==='signup'?'login':'signup'); };
  const lo=$('#logoutBtn'); if(lo) lo.onclick=logout;
  const tt=$('#themeToggle'); if(tt) tt.onclick=toggleTheme;
  applyTheme(currentTheme());
  loadAuthConfig();
  // Single sign-on redirect lands with the token (or an error) in the fragment.
  const h=location.hash||'';
  if(h.indexOf('sso=')>=0){
    const code=h.split('sso=')[1].split('&')[0];
    history.replaceState(null,'',location.pathname);
    if(code){
      try{ const r=await fetch('/api/auth/sso/exchange',{method:'POST',credentials:'same-origin',
            headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});
        if(r.ok){ const d=await r.json(); setToken(d.token); CURRENT_USER=d.user; await startApp(); return; } }catch(e){}
      setToken(null);
    }
  } else if(h.indexOf('sso_error')>=0){
    history.replaceState(null,'',location.pathname);
    const kind=h.indexOf('noaccount')>=0?'No account is provisioned for that identity — ask an admin.'
      : h.indexOf('disabled')>=0?'That account is deactivated.' : 'Single sign-on failed. Please try again.';
    showLogin(kind); return;
  }
  if(AUTH_TOKEN){
    try{
      const r=await fetch('/api/auth/me',{headers:{'Authorization':'Bearer '+AUTH_TOKEN}});
      if(r.ok){ CURRENT_USER=await r.json(); await startApp(); return; }
    }catch(e){}
    setToken(null);
  }
  showLogin();
}
boot();
