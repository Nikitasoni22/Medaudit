'use strict';
const $ = selector => document.querySelector(selector);
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const paths = {
  shield:'M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Zm-4 9 3 3 5-6',
  lock:'M6 10h12v11H6V10Zm3 0V6a3 3 0 0 1 6 0v4m-3 4v3',
  people:'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2m7-10a4 4 0 1 0 0-8 4 4 0 0 0 0 8m9-7a4 4 0 0 1 0 8m4 9v-2a4 4 0 0 0-3-4',
  grid:'M3 3h7v7H3V3Zm11 0h7v7h-7V3ZM3 14h7v7H3v-7Zm11 0h7v7h-7v-7Z',
  file:'M14 2H5v20h14V7l-5-5Zm0 0v6h5M8 12h8M8 16h6',
  layers:'m12 3 10 5-10 5L2 8l10-5ZM2 12l10 5 10-5M2 16l10 5 10-5',
  flask:'M9 2h6M10 2v7L4 20a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1L14 9V2M7 15h10',
  check:'m5 12 4 4L19 6'
};
const icon = name => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[name] || paths.shield}"></path></svg>`;
const roles = {
  'dr.rao': {label:'Dr. Rao · assigned doctor', short:'Dr. Vikram Rao', initials:'VR', summary:'Read and update records for assigned patients.', can:'Read clinical records · Update care plans', limit:'Other patients require a justified emergency override.'},
  'dr.sen': {label:'Dr. Sen · other doctor', short:'Dr. Meera Sen', initials:'MS', summary:'The same role, a different care relationship.', can:'Treat assigned patients · Request emergency access', limit:'Being a doctor does not unlock every clinical record.'},
  'nurse.mehta': {label:'Nurse Mehta · nursing', short:'Pooja Mehta', initials:'PM', summary:'Read assigned clinical records without editing them.', can:'Read assigned clinical records', limit:'Clinical updates are restricted to authorized doctors.'},
  'recep.iyer': {label:'Ravi Iyer · reception', short:'Ravi Iyer', initials:'RI', summary:'Register patients and manage their demographics.', can:'Register patients · Read demographics', limit:'Diagnoses and clinical notes are never returned to reception.'},
  'admin1': {label:'Anita · administrator', short:'Anita Kulkarni', initials:'AK', summary:'Manage staff and care assignments without patient records.', can:'Manage accounts · Manage care assignments', limit:'Administrator privileges do not grant clinical access.'},
  'auditor1': {label:'Neha · independent auditor', short:'Neha Joshi', initials:'NJ', summary:'Verify evidence, investigate access and review emergencies.', can:'Verify evidence · Review emergencies · Export reports', limit:'The auditor cannot edit patient records.'}
};
const steps = [
  {title:'01 / Start at the front desk', user:'recep.iyer', view:'register', say:'Reception can register a patient, but cannot see a diagnosis or treatment notes.', detail:'Fill the sample details and register Maya. This creates a real synthetic patient and an encrypted audit event.'},
  {title:'02 / Treat an assigned patient', user:'dr.rao', view:'workspace', pid:'P-1001', say:'A role alone is not enough. Dr. Rao also has a care assignment to Aarav.', detail:'Read Aarav’s clinical record, update the notes and save. The audit event records the changed fields, without copying the notes.'},
  {title:'03 / Change the doctor, keep the patient', user:'dr.sen', view:'workspace', pid:'P-1001', say:'Dr. Sen is a doctor too, but is not assigned to Aarav. The server withholds clinical fields.', detail:'Compare the restricted view with the previous step. This is a real authorization decision, not a blurred or hidden copy of the record.'},
  {title:'04 / Show read-only nursing access', user:'nurse.mehta', view:'workspace', pid:'P-1001', say:'The nurse is assigned to Aarav and can read his notes, but cannot change the clinical record.', detail:'The same patient is visible in a different scope. Read-only access is enforced by the API as well as the interface.'},
  {title:'05 / Explain an emergency override', user:'dr.sen', view:'workspace', pid:'P-1003', say:'Emergency access is patient-specific, expires after 30 minutes and creates a critical event for review.', detail:'Dr. Sen is not assigned to Kabir. Enter a meaningful justification and request access. The next auditor step will show this exact event.'},
  {title:'06 / Separate administration from care', user:'admin1', view:'workspace', say:'An IT administrator manages accounts and assignments, but has no clinical privilege.', detail:'Use “Test clinical access” to send an actual patient request. The server returns HTTP 403 and audits the denial.'},
  {title:'07 / Follow the evidence', user:'auditor1', view:'evidence', say:'The auditor independently verifies the encrypted trail, reviews emergency access and exports verified evidence.', detail:'Find the emergency grant from step 5, record a review and export JSON or CSV. Every auditor action also has its own audit trail.'},
  {title:'08 / Prove the integrity protection', user:'auditor1', view:'lab', say:'Alter one encrypted record: verification fails, and evidence is withheld. Restore it to show recovery.', detail:'This experiment touches only this temporary workspace. Try exporting while the record is altered, then restore the original log.'}
];
let meta, session = null, view = 'overview', patientId = 'P-1001', tour = -1, busy = false;
let patientRows = [], eventRows = [];

function flash(message, bad=false) {
  const target = $(bad ? '#error' : '#status');
  target.textContent = message; target.hidden = !message;
}
function clearMessages() { for (const id of ['#status','#error']) { $(id).textContent=''; $(id).hidden=true; } }
function lockControls() {
  if(!busy)return;
  document.querySelectorAll('button:not(:disabled),select:not(:disabled),input:not(:disabled),textarea:not(:disabled)').forEach(control=>{
    control.dataset.busyLock='true';control.disabled=true;
  });
}
async function request(path, method='GET', body, identity=session) {
  lockControls();
  const response = await fetch(path, {method, headers:{'Content-Type':'application/json', ...(identity ? {Authorization:`Bearer ${identity.token}`} : {})},
    body: method === 'GET' ? undefined : JSON.stringify(body ?? {})});
  if (!response.ok) {
    let data; try { data = await response.json(); } catch { data = {}; }
    const detail = data.detail;
    const error = new Error(typeof detail === 'string' ? detail : Array.isArray(detail) ? detail.map(d=>d.msg).join('; ') : detail?.error || 'Request failed. Try again.');
    error.status = response.status;
    if (response.status === 401 && identity && identity === session && !path.endsWith('/login')) {
      session = null; patientRows = []; eventRows = [];
      $('#workspace').innerHTML='<div class="panel"><h2>Session ended</h2><p>Choose a user above to start a new session.</p></div>';
      $('#persona').value=''; $('#identity').textContent='—';
    }
    throw error;
  }
  return response;
}
async function api(path, method='GET', body) {
  if (!session) throw new Error('Choose a user to continue.');
  return (await request(`/${session.service}/api${path}`,method,body)).json();
}
async function run(action) {
  if (busy) return;
  busy=true; clearMessages(); $('#root').setAttribute('aria-busy','true');
  lockControls();
  $('#working').hidden=false;
  try { await action(); }
  catch(error) {
    $('#persona').value=session?.username || ''; $('#identity').textContent=session?roles[session.username].initials:'—';
    if(!session) $('#workspace').innerHTML='<div class="panel"><h2>Choose a demo user</h2><p>Select an account above to continue. Reset the demo if you disabled a sample account.</p></div>';
    flash(error.message,true);
  }
  finally {
    busy=false; $('#root').setAttribute('aria-busy','false'); $('#working').hidden=true;
    document.querySelectorAll('[data-busy-lock]').forEach(control=>{delete control.dataset.busyLock;control.disabled=false;});
  }
}
function shell() {
  $('#root').innerHTML=`<div class="app-shell"><aside class="sidebar"><div class="brand"><span class="mark">+</span>MedAudit</div><div class="sidebar-caption">TRUST, WITH A TRAIL.</div><div class="nav-label">PRESENTATION WORKSPACE</div><nav class="nav" aria-label="Demo navigation">
    ${[['overview','grid','Overview'],['workspace','people','Live workspace'],['evidence','file','Evidence & review'],['engineering','layers','Engineering'],['lab','flask','Integrity lab']].map(([key,symbol,label])=>`<button data-action="navigate" data-view="${key}" data-shell-control>${icon(symbol)}<span>${label}</span></button>`).join('')}</nav>
    <div class="sidebar-bottom"><div class="sandbox-pill"><span class="dot"></span>Synthetic workspace</div><p>Real security controls.<br>Temporary demonstration data.<br>One tab, every perspective.</p><button data-action="reset" data-shell-control>Reset demo</button></div></aside>
    <div class="app-body"><header class="topbar"><div class="topbar-title">SECURE SOFTWARE ENGINEERING<strong>See the decision. Follow the evidence.</strong></div><div class="persona-control"><span class="identity-avatar" id="identity">—</span><label for="persona">Presenting as</label><select id="persona" data-shell-control><option value="" disabled>Choose a user</option>${meta.personas.map(p=>`<option value="${esc(p.username)}">${esc(roles[p.username].label)}</option>`).join('')}</select></div></header>
    <main class="content"><div class="message" id="status" role="status" hidden></div><div class="message error" id="error" role="alert" hidden></div><div id="guide" hidden></div><div id="working" class="fine" hidden>Working with the live API…</div><section id="workspace" aria-label="Current user workspace" tabindex="-1"></section><footer class="footer"><span>DEMO MODE · SYNTHETIC DATA ONLY · RESTART OR RESET FOR A FRESH STORY</span><span>Real APIs · Server-enforced permissions · Encrypted audit evidence</span></footer></main></div></div>`;
}
function renderTour() {
  const panel = $('#guide'); panel.hidden = tour < 0;
  if (tour < 0) { panel.innerHTML=''; return; }
  const step = steps[tour];
  panel.className='tour';
  panel.innerHTML=`<div><div class="eyebrow">GUIDED DEMO / STEP ${tour+1} OF ${steps.length}</div><h2>${esc(step.title)}</h2><p>${esc(step.detail)}</p><p class="tour-quote">“${esc(step.say)}”</p><div class="tour-progress" aria-label="Walkthrough steps">${steps.map((s,i)=>`<button data-action="tour-step" data-step="${i}" class="${i===tour?'active':i<tour?'past':''}" aria-label="Step ${i+1}: ${esc(s.title.slice(5))}" ${i===tour?'aria-current="step"':''}></button>`).join('')}</div></div><div class="tour-controls"><button data-action="tour-previous" ${tour===0?'disabled':''}>Previous</button><button class="primary" data-action="tour-next">${tour===steps.length-1?'Finish walkthrough':'Next step'}</button><button class="ghost" data-action="tour-end">End tour</button></div>`;
}
async function switchUser(username, destination='workspace') {
  if (meta.tampered && username !== 'auditor1') throw new Error('Restore the original log in the integrity lab before switching to patient tools.');
  const person = meta.personas.find(p=>p.username===username);
  if (!person) throw new Error('Unknown demo user.');
  if (session?.username !== username) {
    if (session) {
      try { await api('/logout','POST'); } catch(error) { if(error.status!==401) throw error; }
    }
    session = null; patientRows=[]; eventRows=[];
    $('#workspace').innerHTML='<div class="busy"><span class="spinner"></span>Switching user and checking permissions…</div>';
    const result = await (await request(`/${person.service}/api/login`,'POST',{username:person.username,password:person.password},null)).json();
    session={...person,token:result.token};
  }
  $('#persona').value=username; $('#identity').textContent=roles[username].initials;
  await show(destination);
}
async function show(destination) {
  view=destination;
  document.querySelectorAll('.nav button').forEach(button=>{button.classList.toggle('active',button.dataset.view===(view==='register'?'workspace':view)); button.setAttribute('aria-current',button.dataset.view===view?'page':'false');});
  $('#workspace').innerHTML='<div class="busy"><span class="spinner"></span>Loading your workspace…</div>';
  if (destination==='overview') return overview();
  if (destination==='register') return registration();
  if (destination==='workspace') {
    if (session.role==='admin') return administration();
    if (session.role==='auditor') { view='evidence'; return evidence(); }
    return patients();
  }
  if (destination==='evidence') return evidence();
  if (destination==='engineering') return engineering();
  if (destination==='lab') return lab();
}
const heading = (kicker,title,description,actions='') => `<div class="page-head"><div><div class="eyebrow">${esc(kicker)}</div><h1>${esc(title)}</h1><p>${esc(description)}</p></div><div class="actions">${actions}</div></div>`;
function overview() {
  $('#workspace').innerHTML=`<section class="intro"><div class="intro-copy"><div class="intro-label">MEDAUDIT / AN INTERACTIVE SECURITY DEMONSTRATION</div><h1>Care is personal.<br>Access should be precise.</h1><p>Follow one record through a hospital. Change the person, see the permission change, and discover the evidence every interaction leaves behind.</p><div class="actions"><button class="primary" data-action="tour-start">Start guided demo</button><button data-action="navigate" data-view="workspace">Open live workspace</button></div><p class="fine">About 6 minutes · Six accounts · No passwords or extra tabs</p></div><div class="security-map"><div class="record-symbol">${icon('file')}<div><strong>One patient record.</strong><p>Only the right person gets the right scope.</p></div></div><div class="map-line"></div><div class="map-checks"><div><b>01 / Authenticate</b>Who is requesting access?</div><div><b>02 / Authorize</b>Role + care relationship</div><div><b>03 / Audit first</b>Encrypt an accountable event</div><div><b>04 / Verify</b>Independent integrity checks</div></div><div class="map-caption">THE SECURITY MODEL / EVERY PROTECTED REQUEST</div></div></section>
    <div class="overview-facts"><div><b>6</b><span>demo accounts</span></div><div><b>${meta.patients}</b><span>synthetic patients</span></div><div><b>AES-256</b><span>authenticated encryption</span></div><div><b>1 tab</b><span>the complete story</span></div></div>
    <div class="overview-bottom"><section class="panel"><div class="panel-head"><div><div class="eyebrow">CHANGE YOUR PERSPECTIVE</div><h2>A role is only the beginning.</h2></div><span class="pill muted">LIVE USER SWITCHING</span></div>${['recep.iyer','dr.rao','dr.sen','nurse.mehta','admin1','auditor1'].map(user=>`<div class="overview-role"><span class="identity-avatar">${roles[user].initials}</span><div><b>${esc(roles[user].label)}</b><p>${esc(roles[user].summary)}</p></div><button class="small" data-action="persona" data-user="${user}" aria-label="Switch to ${esc(roles[user].short)}">Switch →</button></div>`).join('')}</section><section class="panel"><div class="eyebrow">YOUR PRESENTATION, IN FOUR ACTS</div><h2>Show the boundary.<br>Then prove it holds.</h2>${[['01','Start with a real task','Register a synthetic patient, then read and update an assigned record.'],['02','Change who is asking','Compare reception, a different doctor, a nurse and an administrator.'],['03','Make an accountable exception','Justify emergency access and review its critical audit event.'],['04','Challenge the evidence','Alter an encrypted record, observe the refusal and restore the original.']].map(([n,title,text])=>`<div class="flow-step"><span>${n}</span><div><b>${title}</b><p>${text}</p></div></div>`).join('')}<div class="notice">Every action uses the real application APIs. The workspace is temporary and contains only synthetic records.</div></section></div>`;
}
async function patients() {
  patientRows=await api('/patients');
  if(!patientRows.some(p=>p.pid===patientId)) patientId=patientRows[0]?.pid;
  $('#workspace').innerHTML=heading('CLINICAL WORKSPACE','The patient. The permission.','Switch users above to compare the same patient through different roles.', ['doctor','receptionist'].includes(session.role)?'<button class="primary" data-action="new-patient">New patient</button>':'')+`<div class="patient-layout"><section class="panel patient-directory"><div class="directory-head"><h2>Patient directory</h2><p class="fine">Synthetic demographics</p><label for="patient-search" class="fine">Find a patient</label><input id="patient-search" placeholder="Name or patient ID" type="search"></div><div class="patient-list" id="patient-list"></div></section><div class="patient-main" id="patient-detail"></div></div>`;
  drawPatientList();
  if(patientId) await patientDetail(); else $('#patient-detail').innerHTML='<div class="panel empty">No patients yet. Register one to begin.</div>';
}
function drawPatientList(query='') {
  const rows=patientRows.filter(p=>`${p.name} ${p.pid} ${p.ward}`.toLowerCase().includes(query.toLowerCase()));
  $('#patient-list').innerHTML=rows.length?rows.map(p=>`<button class="patient-item ${p.pid===patientId?'selected':''}" data-action="patient" data-id="${esc(p.pid)}" ${p.pid===patientId?'aria-current="true"':''}><span class="identity-avatar">${esc(p.name.split(' ').map(n=>n[0]).slice(0,2).join(''))}</span><span><strong>${esc(p.name)}</strong><small>${esc(p.pid)} · ${esc(p.ward || 'No ward assigned')}</small></span></button>`).join(''):'<p class="empty">No matching patients.</p>';
}
async function patientDetail() {
  const p=await api(`/patients/${patientId}`), allowed=p.clinical_access!=='restricted';
  $('#patient-detail').innerHTML=`<article class="panel"><div class="patient-heading"><div><h2>${esc(p.name)}</h2><p>${esc(p.pid)} · SYNTHETIC PATIENT</p></div><span class="pill ${!allowed?'warn':p.clinical_access==='break_glass'?'warn':''}">${allowed?(p.can_edit?'Clinical access · can edit':'Clinical access · read only'):'Demographics only'}</span></div><dl class="demographics"><div><dt>Date of birth</dt><dd>${esc(p.dob)}</dd></div><div><dt>Sex</dt><dd>${esc({M:'Male',F:'Female',O:'Other'}[p.sex])}</dd></div><div><dt>Ward</dt><dd>${esc(p.ward||'Unassigned')}</dd></div></dl>
    ${allowed?`${p.clinical_access==='break_glass'?'<div class="notice warn">Emergency access is active for this patient. The grant is time-limited and flagged for independent review.</div>':''}<form id="clinical-form"><div class="field"><label for="diagnosis">Diagnosis</label><textarea id="diagnosis" maxlength="2000" ${p.can_edit?'':'readonly'}>${esc(p.diagnosis)}</textarea></div><div class="field"><label for="clinical-notes">Clinical notes</label><textarea id="clinical-notes" maxlength="8000" ${p.can_edit?'':'readonly'}>${esc(p.notes)}</textarea></div>${p.can_edit?'<button class="primary" type="submit">Save clinical record</button>':'<div class="notice">Read-only nursing access. Only an authorized doctor can update this record.</div>'}</form>`:
    `<div class="locked-record">${icon('lock')}<h3>Clinical record restricted</h3><p>${esc(roles[session.username].limit)} Clinical fields were withheld by the server.</p></div>${p.can_break_glass?`<form class="emergency" id="emergency-form"><h3>When care cannot wait.</h3><p>An emergency override lasts 30 minutes for this patient. A meaningful reason is required and the event must be reviewed.</p><div class="field"><label for="emergency-reason">Emergency justification</label><textarea id="emergency-reason" required minlength="10" maxlength="300" placeholder="Explain why immediate access is necessary"></textarea></div><button class="danger" type="submit">Request emergency access</button></form>`:''}`}
    <div class="decision ${allowed?'':'restricted'}">${icon(allowed?'shield':'lock')}<div><b>Server decision: ${esc(p.clinical_access.replaceAll('_',' '))}</b><p>Signed in as ${esc(roles[session.username].short)} · ${esc(session.role)}. ${p.clinical_access==='assigned'?'The role and care assignment permit this scope.':p.clinical_access==='break_glass'?'A justified, patient-scoped emergency grant permits this access.':'The role or care relationship does not permit clinical access.'} This request was audited.</p></div></div></article>`;
}
function registration() {
  const now=new Date(), today=`${now.getFullYear()}-${String(now.getMonth()+1).padStart(2,'0')}-${String(now.getDate()).padStart(2,'0')}`;
  $('#workspace').innerHTML=heading('FRONT DESK / PATIENT REGISTRATION','Begin with the basics.','Register a synthetic patient. Clinical access follows the current staff role.')+`<section class="panel registration"><div class="panel-head"><div><h2>New patient</h2><p>All fields except ward are required.</p></div><button class="small" data-action="fill-sample" type="button">Fill sample details</button></div><form id="registration-form"><div class="form-grid"><div class="field"><label for="full-name">Full name</label><input id="full-name" required maxlength="100" autocomplete="off"></div><div class="field"><label for="birth-date">Date of birth</label><input id="birth-date" type="date" required max="${today}" aria-describedby="birth-hint"><small id="birth-hint">Date of birth cannot be in the future.</small></div><div class="field"><label for="sex">Sex</label><select id="sex"><option value="F">Female</option><option value="M">Male</option><option value="O">Other</option></select></div><div class="field"><label for="ward">Ward</label><input id="ward" maxlength="40" placeholder="e.g. General"></div></div><div class="actions"><button class="primary" type="submit">Register patient</button><button data-action="navigate" data-view="workspace" type="button">Cancel</button></div></form><div class="decision">${icon('shield')}<div><b>A real registration, with a real audit event.</b><p>Only patient IDs and action metadata enter the encrypted audit trail. Patient names and clinical text stay out of it.</p></div></div></section>`;
}
async function administration() {
  const data=await api('/admin/users'), ids=await api('/admin/patient-ids');
  $('#workspace').innerHTML=heading('ACCESS ADMINISTRATION','Manage staff and care assignments.','Administrators maintain accounts and care assignments. Clinical data remains outside their role.','<button data-action="probe-admin">Test clinical access</button>')+`<div class="notice">${esc(roles.admin1.limit)} “Test clinical access” sends a real request and displays the server’s response.</div><div class="capabilities"><span class="pill">Account administration</span><span class="pill">Care assignments</span><span class="pill warn">No clinical access</span></div><div class="admin-grid"><section class="panel"><div class="panel-head"><h2>Staff accounts</h2><span class="pill muted">${data.users.length} accounts</span></div><div class="table-wrap"><table><thead><tr><th>Staff member</th><th>Role</th><th>Account</th><th>Action</th></tr></thead><tbody>${data.users.map(u=>`<tr><td><b>${esc(u.full_name)}</b><br><small>${esc(u.username)}</small></td><td>${esc(u.role)}</td><td><span class="pill ${u.active?'':'bad'}">${u.active?'Active':'Disabled'}</span></td><td>${u.username==='admin1'?'<span class="fine">Current user</span>':`<button class="small" data-action="toggle-account" data-user="${esc(u.username)}" data-active="${u.active?'false':'true'}">${u.active?'Disable':'Enable'}</button>`}</td></tr>`).join('')}</tbody></table></div></section><section class="panel"><div class="panel-head"><h2>Care assignments</h2><span class="pill muted">${data.assignments.length} links</span></div>${data.assignments.map(a=>`<div class="assignment"><span>${esc(a.username)} → <code>${esc(a.pid)}</code></span><button class="link" data-action="remove-assignment" data-user="${esc(a.username)}" data-id="${esc(a.pid)}" aria-label="Remove ${esc(a.username)} from ${esc(a.pid)}">Remove</button></div>`).join('')}<div class="divider"></div><form id="assignment-form"><div class="field"><label for="assignment-staff">Caregiver</label><select id="assignment-staff">${data.users.filter(u=>['doctor','nurse'].includes(u.role)).map(u=>`<option value="${esc(u.username)}">${esc(u.username)} · ${esc(u.role)}</option>`).join('')}</select></div><div class="field"><label for="assignment-patient">Patient ID</label><select id="assignment-patient">${ids.map(id=>`<option>${esc(id)}</option>`).join('')}</select></div><button class="primary" type="submit">Add assignment</button></form></section></div>`;
}
function verificationBanner(status) {
  return `<section class="audit-status ${status.ok?'':'bad'}">${icon(status.ok?'shield':'lock')}<div><div class="eyebrow">INDEPENDENT INTEGRITY VERIFICATION</div><h2>${status.ok?'Your evidence checks out.':'Tampering detected.'}</h2><p>${status.ok?'Authenticated records, sequence and hash chain verified against the retained checkpoints.':'Evidence is withheld because verification failed. Restore the experiment to resume trusted operations.'}</p>${!status.ok?`<div class="notice bad">Record ${esc(status.bad_seq)} · ${esc(status.reason)}</div>`:`<span class="pill">${status.records} records verified</span> <span class="pill muted">${status.checkpoints} checkpoints</span>`}</div></section>`;
}
async function evidence() {
  const status=await api('/status');
  $('#workspace').innerHTML=heading('AUDITOR / VERIFIED EVIDENCE','Access leaves a trail.','Review the same events generated during your demonstration. Patient names and clinical notes are excluded.',`<button data-action="verify">Verify now</button><button data-action="checkpoint" ${status.ok?'':'disabled'}>Publish checkpoint</button>`)+verificationBanner(status);
  if(!status.ok) { $('#workspace').insertAdjacentHTML('beforeend','<button class="primary" data-action="navigate" data-view="lab">Open integrity lab</button>'); return; }
  const [logs,reviews,findings]=await Promise.all([api('/logs?limit=500'),api('/reviews'),api('/findings')]);
  eventRows=logs.rows;
  $('#workspace').insertAdjacentHTML('beforeend',`<div class="audit-metrics"><div class="audit-metric"><label>Verified records</label><b>${status.records}</b><small>Current hospital trail</small></div><div class="audit-metric"><label>Pending emergency reviews</label><b>${reviews.pending}</b><small>Require a human disposition</small></div><div class="audit-metric"><label>Security findings</label><b>${findings.findings.length}</b><small>Explainable rules, linked events</small></div><div class="audit-metric"><label>Published checkpoints</label><b>${status.checkpoints}</b><small>Independent retained anchors</small></div></div><div class="evidence-grid"><section class="panel"><div class="panel-head"><div><h2>Verified activity</h2><p>Newest first · ${logs.total} events · showing up to 500</p></div><div class="actions"><button class="small" data-action="export" data-format="json">Export JSON</button><button class="small" data-action="export" data-format="csv">Export CSV</button></div></div><div class="event-filters"><label for="event-filter">Filter events</label><select id="event-filter"><option value="">All events</option>${[...new Set(logs.rows.map(r=>r.event))].sort().map(event=>`<option>${esc(event)}</option>`).join('')}</select></div><div class="table-wrap"><table><thead><tr><th>Event / actor</th><th>Scope / basis</th><th>Time / sequence</th></tr></thead><tbody id="events"></tbody></table></div><div class="fine">Sequence numbers link each action to its encrypted record. Exports include the verified snapshot head and filters.</div></section><div class="stack"><section class="panel"><div class="panel-head"><h2>Emergency reviews</h2><span class="pill warn">${reviews.pending} pending</span></div>${reviews.grants.length?reviews.grants.map(g=>`<form class="review" data-review="${g.seq}" data-revision="${g.review.revision}"><div class="actions"><b>${esc(g.data.patient)} · ${esc(g.actor)}</b><span class="pill ${g.review.status==='pending'?'warn':''}">${esc(g.review.status)}</span></div><p>Record #${g.seq} · ${esc(formatTime(g.time))}</p><blockquote>${esc(g.data.reason)}</blockquote><label for="review-note-${g.seq}">Review note</label><textarea id="review-note-${g.seq}" required minlength="10" maxlength="500">${esc(g.review.note)}</textarea><label for="review-status-${g.seq}">Disposition</label><select id="review-status-${g.seq}"><option value="reviewed" ${g.review.status==='reviewed'?'selected':''}>Reviewed — appropriate</option><option value="flagged" ${g.review.status==='flagged'?'selected':''}>Flag for investigation</option></select><br><button class="primary small" type="submit">Save review</button>${g.review.reviewer?`<p class="fine">Last review by ${esc(g.review.reviewer)} · ${esc(formatTime(g.review.time))}</p>`:''}</form>`).join(''):'<p class="empty">No emergency grants yet. Run step 5 of the guided demo to create one.</p>'}</section><section class="panel"><h2>Signals to investigate</h2>${findings.findings.length?findings.findings.map(f=>`<div class="finding"><b>${esc(f.title)}</b><p>${esc(f.explanation)}</p><p>Source records: ${f.evidence.map(n=>`#${n}`).join(', ')}</p></div>`).join(''):'<p class="empty">No rules triggered in the current verified trail.</p>'}</section></div></div>`);
  drawEvents();
}
function formatTime(value) { const d=new Date(value); return Number.isNaN(d.valueOf())?String(value):d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'}); }
function drawEvents(filter='') {
  const rows=eventRows.filter(r=>!filter||r.event===filter);
  $('#events').innerHTML=rows.length?rows.map(r=>`<tr><td><span class="pill ${r.severity==='CRITICAL'?'bad':r.severity==='WARN'?'warn':'muted'}">${esc(r.event)}</span><span class="event-actor">${esc(r.actor)}</span></td><td>${esc(r.data.patient||'—')}<span class="event-actor">${esc(r.data.basis||r.data.scope||r.data.permission||r.severity)}</span></td><td>${esc(formatTime(r.time))}<br><span class="sequence">#${r.seq}</span></td></tr>`).join(''):'<tr><td colspan="3">No matching events.</td></tr>';
}
async function lab() {
  const status=await api('/status');
  $('#workspace').innerHTML=heading('INTEGRITY LAB / REVERSIBLE EXPERIMENT','Challenge the audit trail.','Alter one encrypted record in this temporary dataset and watch the real verifier refuse it.')+verificationBanner(status)+`<div class="lab-layout"><section class="panel experiment"><div class="eyebrow">THREE CLICKS TO PROVE THE BOUNDARY</div><div class="experiment-step"><span>01</span><div><h3>Alter the evidence</h3><p>Change one character of the first record’s ciphertext. The authentication tag and chained evidence no longer match.</p><button class="danger" data-action="tamper" ${meta.tampered?'disabled':''}>Alter one audit record</button></div></div><div class="experiment-step"><span>02</span><div><h3>Ask for a trusted export</h3><p>Send an actual export request. While the experiment is active, the API must return HTTP 409 and withhold the contents.</p><button data-action="try-export" ${meta.tampered?'':'disabled'}>Try evidence export</button></div></div><div class="experiment-step"><span>03</span><div><h3>Recover the original</h3><p>Restore the exact bytes held before this experiment. Verification should succeed against the same checkpoints.</p><button class="primary" data-action="restore" ${meta.tampered?'':'disabled'}>Restore original log</button></div></div></section><section class="panel"><div class="eyebrow">WHAT THIS PROVES</div><h2>Evidence must earn<br>its way to the screen.</h2><div class="flow-step"><span>✓</span><div><b>Authenticated encryption</b><p>AES-GCM detects a change to the protected record.</p></div></div><div class="flow-step"><span>✓</span><div><b>Fail-closed disclosure</b><p>Verification failure blocks event contents, reviews, exports and new certification.</p></div></div><div class="flow-step"><span>✓</span><div><b>Recoverable demonstration</b><p>Patient actions pause during the experiment so the original trail can be restored exactly.</p></div></div><div class="notice warn">Presentation scope: both services run locally on synthetic data. Production requires separate hosts/accounts and independently retained checkpoints for host rollback detection.</div><div class="divider"></div><label>Current verified head</label><code class="hash">${esc(status.ok?status.head_hash:'Not trusted while verification is failing.')}</code></section></div>`;
}
async function engineering() {
  const data=await api('/engineering');
  $('#workspace').innerHTML=heading('SOFTWARE ENGINEERING / ASSURANCE','Built to explain. Tested to prove.','Trace requirements to controls, threats and regression tests. Explore a policy decision without changing permissions.')+`<section class="panel"><div class="eyebrow">THE TRUST BOUNDARIES</div><h2>One demonstration. Separate responsibilities.</h2><div class="architecture"><div><strong>Clinical application</strong><p>Authenticates, authorizes and audits access before releasing data.</p></div><span>→</span><div><strong>Encrypted trail</strong><p>Per-record keys, authentication tags, sequence and hash chain.</p></div><span>→</span><div><strong>Auditor</strong><p>Verifies and decrypts evidence; retains checkpoints and review history.</p></div></div><div class="notice">This local demo combines the services for presentation. Deploy them with separate identities and storage to preserve host isolation. Listed tests are traceability links, not live test execution results.</div></section><h2 class="subheading">Try the authorization policy</h2><section class="panel"><form id="policy-form"><div class="policy-form"><div class="field"><label for="policy-role">Staff role</label><select id="policy-role"><option value="admin">Administrator</option><option value="doctor">Doctor</option><option value="nurse">Nurse</option><option value="receptionist">Receptionist</option></select></div><div class="field"><label for="policy-permission">Permission</label><select id="policy-permission"><option value="patient.view_clinical">Read clinical record</option><option value="patient.update_clinical">Update clinical record</option><option value="patient.create">Register a patient</option></select></div><div class="checks"><label><input id="policy-assigned" type="checkbox" checked>Assigned to this patient</label><label><input id="policy-emergency" type="checkbox">Active emergency grant</label></div></div><button class="primary" type="submit">Evaluate policy</button><p class="fine">Simulation only. Actual access and assignments do not change.</p></form></section><h2 class="subheading">Requirement → control → test</h2><div class="engineering-grid">${data.requirements.map(r=>`<article class="requirement"><span class="pill muted">${esc(r.id)} · ${esc(r.category)}</span><h3>${esc(r.title)}</h3><p>${esc(r.control)}</p><details><summary>See linked regression tests</summary>${r.tests.map(t=>`<code>${esc(t)}</code>`).join('')}</details></article>`).join('')}</div><h2 class="subheading">Threat model / STRIDE</h2><div class="engineering-grid">${data.threats.map(t=>`<article class="requirement"><span class="pill warn">${esc(t.id)} · ${esc(t.stride)}</span><h3>${esc(t.asset)}</h3><p>${esc(t.scenario)}</p><details><summary>Control and residual risk</summary><p>${esc(t.mitigation)}</p><p>Residual: ${esc(t.residual)}</p></details></article>`).join('')}</div>`;
}
async function tourStep(index) {
  tour=index; const step=steps[tour]; if(step.pid)patientId=step.pid;
  renderTour(); await switchUser(step.user,step.view);
}
async function navigate(destination) {
  tour=-1; renderTour();
  if(['evidence','engineering','lab'].includes(destination)) return switchUser('auditor1',destination);
  if(destination==='workspace' && session?.role==='auditor') return switchUser('dr.rao',destination);
  return show(destination);
}
const actions = {
  'navigate':button=>navigate(button.dataset.view),
  'persona':async button=>{tour=-1;renderTour();await switchUser(button.dataset.user);},
  'tour-start':()=>tourStep(0),
  'tour-step':button=>tourStep(Number(button.dataset.step)),
  'tour-previous':()=>tourStep(Math.max(0,tour-1)),
  'tour-next':async()=>{if(tour<steps.length-1)return tourStep(tour+1);tour=-1;renderTour();await show('overview');flash('Walkthrough finished. Switch users to explore, or reset for a fresh demonstration.');},
  'tour-end':()=>{tour=-1;renderTour();},
  'new-patient':()=>show('register'),
  'patient':async button=>{patientId=button.dataset.id;drawPatientList($('#patient-search').value);await patientDetail();},
  'fill-sample':()=>{$('#full-name').value='Maya Kapoor';$('#birth-date').value='2001-06-15';$('#sex').value='F';$('#ward').value='General';},
  'probe-admin':async()=>{try {await api('/patients/P-1001');throw new Error('Unexpected clinical access.');}catch(error){if(error.status!==403)throw error;flash('HTTP 403 — clinical access denied by the server. This administrator request was audited.');}},
  'toggle-account':async button=>{await api(`/admin/users/${encodeURIComponent(button.dataset.user)}/active`,'POST',{active:button.dataset.active==='true'});await administration();flash('Account status updated and audited. Reset the demo to restore all sample accounts.');},
  'remove-assignment':async button=>{await api('/admin/assign','POST',{username:button.dataset.user,pid:button.dataset.id,assigned:false});await administration();flash('Care assignment removed and audited.');},
  'verify':async()=>{const result=await api('/verify','POST');await evidence();flash(result.ok?'Verification passed. The current trail is authenticated.':'Verification failed. Evidence is withheld.',!result.ok);},
  'checkpoint':async()=>{await api('/checkpoint','POST');await evidence();flash('Verified checkpoint published, or retained if the head was unchanged.');},
  'export':async button=>{
    const format=button.dataset.format, response=await request('/auditor/api/export?format='+format);
    const url=URL.createObjectURL(await response.blob()), anchor=document.createElement('a');
    anchor.href=url;anchor.download=`medaudit-evidence.${format}`;document.body.append(anchor);anchor.click();anchor.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
    flash(`Verified ${format.toUpperCase()} evidence exported. The export action was audited.`);
  },
  'tamper':async()=>{await request('/api/lab','POST',{action:'alter'},null);meta.tampered=true;await api('/verify','POST');await lab();flash('One encrypted audit record was altered. Verification failed as expected.');},
  'try-export':async()=>{try {await request('/auditor/api/export');throw new Error('Unexpected export success.');}catch(error){if(error.status!==409)throw error;flash('HTTP 409 — evidence export refused. Unverified contents were withheld.');}},
  'restore':async()=>{await request('/api/lab','POST',{action:'restore'},null);meta.tampered=false;const status=await api('/verify','POST');await lab();if(!status.ok)throw new Error('Restored log did not pass verification.');flash('Original log restored. Verification passed against the retained checkpoints.');},
  'reset':async()=>{
    if(!confirm('Reset this synthetic demo? This removes the current presentation activity and creates fresh sample records. Your ordinary MedAudit data is unchanged.'))return;
    meta=await (await request('/api/reset','POST',{},null)).json();session=null;patientRows=[];eventRows=[];tour=-1;patientId='P-1001';renderTour();await switchUser('dr.rao','overview');flash('Demo reset. Fresh synthetic records and audit keys are ready.');
  }
};
document.addEventListener('click',event=>{const button=event.target.closest('[data-action]');if(!button||button.disabled)return;const action=actions[button.dataset.action];if(action)run(()=>action(button));});
document.addEventListener('change',event=>{
  if(event.target.id==='persona') {const user=event.target.value;run(async()=>{tour=-1;renderTour();await switchUser(user);});}
  if(event.target.id==='event-filter')drawEvents(event.target.value);
});
document.addEventListener('input',event=>{if(event.target.id==='patient-search')drawPatientList(event.target.value);});
document.addEventListener('invalid',event=>{flash(event.target.id==='birth-date'&&event.target.validity.rangeOverflow?'Date of birth cannot be in the future.':event.target.id==='full-name'?'Enter the patient’s full name.':event.target.validationMessage,true);},true);
document.addEventListener('submit',event=>{
  event.preventDefault(); const form=event.target;
  run(async()=>{
    if(form.id==='registration-form') {
      const name=$('#full-name').value.trim();if(!name)throw new Error('Enter the patient’s full name.');
      const result=await api('/patients','POST',{name,dob:$('#birth-date').value,sex:$('#sex').value,ward:$('#ward').value.trim()});
      patientId=result.pid;meta.patients++;await show('workspace');flash(`Patient registered successfully. Patient ID: ${result.pid}`);
    } else if(form.id==='clinical-form') {
      await api(`/patients/${patientId}/clinical`,'PUT',{diagnosis:$('#diagnosis').value,notes:$('#clinical-notes').value});flash('Clinical record saved. The update was audited without copying clinical text to the log.');
    } else if(form.id==='emergency-form') {
      const reason=$('#emergency-reason').value.trim();if(reason.length<10)throw new Error('Explain the emergency in at least 10 characters.');
      const grant=await api(`/patients/${patientId}/break-glass`,'POST',{reason});await patientDetail();flash(`Emergency access granted for ${grant.expires_in_minutes} minutes. A critical event is ready for auditor review.`);
    } else if(form.id==='assignment-form') {
      await api('/admin/assign','POST',{username:$('#assignment-staff').value,pid:$('#assignment-patient').value,assigned:true});await administration();flash('Care assignment added and audited.');
    } else if(form.dataset.review) {
      const seq=form.dataset.review;await api(`/reviews/${seq}`,'POST',{status:$(`#review-status-${seq}`).value,note:$(`#review-note-${seq}`).value,revision:Number(form.dataset.revision)});await evidence();flash('Review saved. The reviewer, justification and history are preserved in the auditor trail.');
    } else if(form.id==='policy-form') {
      const params=new URLSearchParams({role:$('#policy-role').value,permission:$('#policy-permission').value,assigned:$('#policy-assigned').checked,breakglass:$('#policy-emergency').checked});const result=await api('/engineering/policy?'+params);flash(`Simulation: ${result.allow?'allowed':'denied'} (${result.basis}). Actual access has not changed.`);
    }
  });
});
(async()=>{
  try {meta=await (await request('/api/demo','GET',undefined,null)).json();shell();await run(()=>switchUser(meta.tampered?'auditor1':'dr.rao',meta.tampered?'lab':'overview'));}
  catch {$('#root').innerHTML='<main class="boot"><h1>Demo workspace unavailable.</h1><p>Start MedAudit with <code>python run.py --present</code>, then reload this page.</p></main>';}
})();
