const state = { reports: [], selected: null };
const $ = selector => document.querySelector(selector);
const escapeHtml = value => String(value ?? "—").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const displayDate = value => value ? new Date(value).toLocaleString(undefined, {dateStyle:"medium", timeStyle:"short"}) : "Date unavailable";
const intake = document.createElement('section');
intake.id = 'intake';
intake.className = 'view';
intake.hidden = true;
intake.innerHTML = `<div class="page-title"><div><div class="eyebrow"><span></span> NEW INVESTIGATION</div><h1>Analyze evidence<span>.</span></h1><p>Add Suricata EVE and Zeek connection logs from the same capture.</p></div></div><div class="model-panel intake-panel"><h2>Evidence files</h2><p>Select JSON-lines logs generated from an authorized capture. n8n will apply the policy, request local AI analysis, validate the response and save a report.</p><form id="intake-form"><label>Investigation name<input name="name" required maxlength="120" placeholder="e.g. Lab network capture"></label><label>Suricata EVE JSON log<input name="suricata" type="file" accept=".json,.jsonl,.log" required></label><label>Zeek conn.log in JSON format<input name="zeek" type="file" accept=".json,.jsonl,.log" required></label><p class="subtle">ML is marked unassessed when compatible flow features are unavailable. Analysis may take a minute.</p><button class="primary" type="submit">Run investigation →</button><p id="intake-status" role="status"></p></form></div>`;
document.querySelector('.content').insertBefore(intake, document.querySelector('footer'));
const capturePanel = document.createElement('div');
capturePanel.className = 'model-panel intake-panel capture-panel';
capturePanel.innerHTML = `<h2>Run a PCAP investigation</h2><p>Upload an authorized packet capture for Suricata, Zeek, model assessment, local AI analysis and analyst review.</p><form id="pcap-form"><label>Investigation name<input name="name" required maxlength="120" placeholder="e.g. Office network capture"></label><label>Packet capture<input name="capture" type="file" accept=".pcap,.pcapng,.cap" required></label><p class="subtle">Maximum size 25 MiB. Model scores are experimental and do not change the security decision.</p><button class="primary" type="submit">Run PCAP investigation →</button><p id="pcap-status" role="status"></p></form>`;
intake.insertBefore(capturePanel, intake.querySelector('.intake-panel'));
document.querySelector('#pcap-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget, status = $('#pcap-status'), button = form.querySelector('button');
  const file = form.elements.capture.files[0];
  if (file.size > 25 * 1024 * 1024) { status.textContent = 'The capture must be 25 MiB or smaller.'; return; }
  button.disabled = true; status.textContent = 'Processing capture and running the investigation. This may take a few minutes…';
  try {
    const dataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(new Error('Unable to read the capture.'));
      reader.readAsDataURL(file);
    });
    const response = await fetch('/investigations/pcap', {method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({name:form.elements.name.value, capture_base64:dataUrl.split(',')[1]})});
    const result = await response.json();
    if (!response.ok) throw Error(typeof result.detail === 'string' ? result.detail : 'Investigation failed.');
    form.reset(); await load();
    const index = state.reports.findIndex(report => report.report_id === result.report_id);
    if (index >= 0) { state.selected=index; renderReports(); renderDetail(); navigate('investigations'); }
    status.textContent = 'Investigation and review queue entry saved.';
  } catch(error) { status.textContent = error.message; }
  finally { button.disabled = false; }
});
const intakeButton = document.createElement('button');
intakeButton.className = 'nav';
intakeButton.dataset.view = 'intake';
intakeButton.innerHTML = '<span>＋</span> New investigation';
document.querySelector('.sidebar-bottom').before(intakeButton);
const addButton = document.createElement('button');
addButton.className = 'primary';
addButton.textContent = '+ New investigation';
addButton.addEventListener('click', () => navigate('intake'));
document.querySelector('#investigations .page-title').append(addButton);
document.querySelector('#intake-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget, status = $('#intake-status'), button = form.querySelector('button');
  const suricata = form.elements.suricata.files[0], zeek = form.elements.zeek.files[0];
  if (suricata.size > 5000000 || zeek.size > 5000000) { status.textContent = 'Each file must be 5 MB or smaller.'; return; }
  button.disabled = true; status.textContent = 'Running the n8n investigation and local AI analysis…';
  try {
    const response = await fetch('/investigations/run', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:form.elements.name.value, suricata_log:await suricata.text(), zeek_log:await zeek.text()})});
    const data = await response.json();
    if (!response.ok) throw Error(typeof data.detail === 'string' ? data.detail : 'Could not import the files.');
    form.reset(); await load();
    const index = state.reports.findIndex(report => report.report_id === data.report_id);
    if (index >= 0) { state.selected=index; renderReports(); renderDetail(); navigate('investigations'); }
    status.textContent = 'Investigation saved.';
  } catch(error) { status.textContent = error.message; }
  finally { button.disabled = false; }
});
function navigate(view) {
  document.querySelectorAll('.view').forEach(section => section.hidden = section.id !== view);
  document.querySelectorAll('.nav').forEach(button => button.classList.toggle('active', button.dataset.view === view));
  $('#crumb').textContent = view === 'model' ? 'MODEL EVALUATION' : view === 'intake' ? 'NEW INVESTIGATION' : view.toUpperCase();
}
document.querySelectorAll('[data-view]').forEach(button => button.addEventListener('click', () => navigate(button.dataset.view)));
document.querySelectorAll('[data-go]').forEach(button => button.addEventListener('click', () => navigate(button.dataset.go)));
$('#refresh').addEventListener('click', load);
function renderReports() {
  $('#count').textContent = String(state.reports.length).padStart(2,'0');
  $('#review-count').textContent = String(state.reports.filter(r => r.investigation.decision?.review_required).length).padStart(2,'0');
  const recent = state.reports.slice(0,5);
  $('#recent').innerHTML = recent.length ? recent.map((r,i) => {const e=r.investigation, d=e.decision||{};return `<button class="report-row" data-report="${i}"><span><strong>${escapeHtml(e.event_id)}</strong><small>${escapeHtml(displayDate(r.generated_at))}</small></span><span>${escapeHtml(e.source)}</span><span class="badge">${escapeHtml(d.classification)}</span><span class="review">${d.review_required?'● &nbsp;Required':'—'}</span><span>↗</span></button>`}).join('') : '<p class="subtle" style="padding:20px">No saved investigation reports found.</p>';
  $('#report-list').innerHTML = state.reports.map((r,i) => `<button class="report-item ${state.selected===i?'selected':''}" data-report="${i}"><strong>${escapeHtml(r.investigation.event_id)}</strong><small>${escapeHtml(r.investigation.source)} · ${escapeHtml(displayDate(r.generated_at))}</small></button>`).join('');
  document.querySelectorAll('[data-report]').forEach(button => button.addEventListener('click', () => {state.selected=Number(button.dataset.report);renderReports();renderDetail();navigate('investigations')}));
}
function renderDetail() {
  const r=state.reports[state.selected];if(!r)return;const e=r.investigation,d=e.decision||{},ai=e.ai_analysis,ml=e.machine_learning||{};
  $('#detail').classList.remove('empty');
  $('#detail').innerHTML=`<div class="eyebrow">INVESTIGATION RECORD</div><h2>${escapeHtml(e.event_id)}</h2><p>${escapeHtml(e.source)} · ${escapeHtml(e.timestamp)}</p><div class="detail-grid"><div><small>CLASSIFICATION</small><strong>${escapeHtml(d.classification)}</strong></div><div><small>ANALYST REVIEW</small><strong>${d.review_required?'Required':'Not required'}</strong></div><div><small>ML ASSESSMENT</small><strong>${escapeHtml(ml.status || ml.classification || 'Unavailable')}</strong></div></div><h3>Decision rationale</h3><p>${escapeHtml((d.reasons||[]).join(' '))}</p><h3>Model assessment</h3><p>${escapeHtml(ml.reason || 'See the full report for model details.')}</p>${ml.flows?.length ? `<p>${escapeHtml(ml.flows_scored)} TCP flows scored. Highest displayed positive-class score: ${escapeHtml(Math.max(...ml.flows.map(f => f.positive_class_score)))}. Scores are experimental and excluded from the decision policy.</p>` : ''}<h3>Supporting evidence</h3>${(e.evidence||[]).map(x=>`<div class="evidence-item"><strong>${escapeHtml(x.source)} · ${escapeHtml(x.id)}</strong><p>${escapeHtml(x.summary)}</p></div>`).join('')}<h3>Local AI analysis</h3><p>${escapeHtml(ai?.incident_summary || 'No accepted AI analysis is available for this report.')}</p><p>${escapeHtml(ai?.uncertainty?.join(' ') || '')}</p><h3>Recommendation</h3><p>${escapeHtml(ai?.recommended_steps?.join(' ') || e.test_evaluation?.explanation || 'Review the source evidence and decision record.')}</p><details><summary>View full report JSON</summary><pre class="code">${escapeHtml(JSON.stringify(r,null,2))}</pre></details>`;
}
function renderModel(data){const doc=Array.isArray(data)?data[0]:data,e=doc?.evaluation;if(!e){$('#model-content').innerHTML='<div class="model-panel">Evaluation unavailable.</div>';return}$('#model-content').innerHTML=`<div class="model-panel"><div class="eyebrow">HELD-OUT FLOW SAMPLES</div><h2>Random Forest findings</h2><p>${escapeHtml(e.evaluation_scope)}. These selected examples show how predictions compare with dataset labels.</p><table class="model-table"><thead><tr><th>EVENT</th><th>EXPECTED</th><th>PREDICTED</th><th>SCORE</th><th>RESULT</th></tr></thead><tbody>${e.findings.map(f=>`<tr><td>${escapeHtml(f.event_id)}</td><td>${escapeHtml(f.expected_label)}</td><td>${escapeHtml(f.predicted_label)}</td><td>${escapeHtml(f.anomaly_score)}</td><td>${escapeHtml(f.evaluation)}</td></tr>`).join('')}</tbody></table><p>These three cases were selected for demonstration and do not represent overall model performance.</p></div>`}
async function load(){try{const [health,reports,model]=await Promise.all([fetch('/health'),fetch('/reports'),fetch('/model-evaluation')]);if(!health.ok||!reports.ok||!model.ok)throw Error('The API could not load all dashboard data.');const h=await health.json();state.reports=(await reports.json()).reports;renderReports();renderDetail();renderModel(await model.json());$('#health').innerHTML='<i></i> API online';$('#error').hidden=true}catch(error){$('#health').textContent='API unavailable';$('#error').hidden=false;$('#error').textContent=error.message}}
load();
