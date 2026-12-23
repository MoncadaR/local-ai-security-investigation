const state = { reports: [], selected: null };
const $ = selector => document.querySelector(selector);
const escapeHtml = value => String(value ?? "—").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const displayDate = value => value ? new Date(value).toLocaleString(undefined, {dateStyle:"medium", timeStyle:"short"}) : "Date unavailable";
const intake = document.createElement('section');
intake.id = 'intake';
intake.className = 'view';
intake.hidden = true;
intake.innerHTML = `<div class="page-title"><div><div class="eyebrow"><span></span> NEW INVESTIGATION</div><h1>Analyze evidence<span>.</span></h1><p>Upload an authorized capture to start an investigation.</p></div></div><details class="model-panel intake-panel advanced-intake"><summary>Already have Suricata and Zeek logs?</summary><h2>Investigate existing logs</h2><p>Select JSON-lines logs generated from an authorized capture. n8n will apply the policy, request local AI analysis, validate the response and save a report.</p><form id="intake-form"><label>Investigation name<input name="name" required maxlength="120" placeholder="e.g. Lab network capture"></label><label>Suricata EVE JSON log<input name="suricata" type="file" accept=".json,.jsonl,.log" required></label><label>Zeek conn.log in JSON format<input name="zeek" type="file" accept=".json,.jsonl,.log" required></label><p class="subtle">ML is marked unassessed when compatible flow features are unavailable. Analysis may take a minute.</p><button class="primary" type="submit">Run investigation →</button><p id="intake-status" role="status"></p></form></details>`;
document.querySelector('.content').insertBefore(intake, document.querySelector('footer'));
const capturePanel = document.createElement('div');
capturePanel.className = 'model-panel intake-panel capture-panel';
capturePanel.innerHTML = `<h2>Run a PCAP investigation</h2><p>Upload an authorized packet capture for detection, analysis, and a saved report. Cases are sent for review when required.</p><form id="pcap-form"><label>Investigation name<input name="name" required maxlength="120" placeholder="e.g. Office network capture"></label><label>Packet capture<input name="capture" type="file" accept=".pcap,.pcapng,.cap" required></label><p class="subtle">Maximum size 25 MiB. Model scores are experimental and do not change the security decision.</p><button class="primary" type="submit">Run PCAP investigation →</button><p id="pcap-status" role="status"></p></form>`;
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
    status.textContent = result.review_required ? 'Investigation saved and added to the review queue.' : 'Investigation saved. No review is required by the current policy.';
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
  $('#recent').innerHTML = recent.length ? recent.map((r,i) => {const e=r.investigation, d=e.decision||{}, label=String(d.classification || 'unclassified').replaceAll('_',' ');return `<button class="report-row" data-report="${i}"><span><strong>${escapeHtml(e.event_id)}</strong><small>${escapeHtml(displayDate(r.generated_at))}</small></span><span>${escapeHtml(e.source)}</span><span class="badge ${d.classification === 'no_detection_observed' ? 'badge-clear' : ''}">${escapeHtml(label)}</span><span class="review">${d.review_required?'● &nbsp;Required':'Not required'}</span><span>↗</span></button>`}).join('') : '<p class="subtle" style="padding:20px">No saved investigation reports found.</p>';
  $('#report-list').innerHTML = state.reports.map((r,i) => `<button class="report-item ${state.selected===i?'selected':''}" data-report="${i}"><strong>${escapeHtml(r.investigation.event_id)}</strong><small>${escapeHtml(r.investigation.source)} · ${escapeHtml(displayDate(r.generated_at))}</small></button>`).join('');
  document.querySelectorAll('[data-report]').forEach(button => button.addEventListener('click', () => {state.selected=Number(button.dataset.report);renderReports();renderDetail();navigate('investigations');if(window.innerWidth <= 900) $('#detail').scrollIntoView({behavior:'smooth',block:'start'})}));
}
function renderDetail() {
  const report = state.reports[state.selected];
  if (!report) return;
  const event = report.investigation;
  const decision = event.decision || {};
  const ai = event.ai_analysis;
  const ml = event.machine_learning || {};
  const validation = event.llm_validation || {};
  const evidence = Array.isArray(event.evidence) ? event.evidence : [];
  const evidenceGroups = new Map();
  for (const item of evidence) {
    const source = item.source || 'Other';
    if (!evidenceGroups.has(source)) evidenceGroups.set(source, []);
    evidenceGroups.get(source).push(item);
  }
  const list = values => Array.isArray(values) && values.length
    ? `<ul class="report-bullets">${values.map(value => `<li>${escapeHtml(value)}</li>`).join('')}</ul>`
    : '<p class="report-muted">No details recorded.</p>';
  const endpoint = event.suricata || event.suricata_flow || evidence.find(item => item.source === 'suricata.flow')?.record || {};
  const sourceIp = endpoint.source_ip || endpoint.src_ip;
  const destinationIp = endpoint.destination_ip || endpoint.dest_ip;
  const scoreValues = (ml.flows || []).map(flow => Number(flow.positive_class_score)).filter(Number.isFinite);
  const validationLabel = validation.status || 'not recorded';
  const generatedDate = displayDate(report.generated_at);
  const classification = decision.classification || 'unclassified';
  const classificationLabel = classification.replaceAll('_', ' ');
  const capture = event.capture || {};
  const groups = [...evidenceGroups.entries()].map(([source, items]) => `
    <details class="evidence-group" ${items.length <= 3 ? 'open' : ''}>
      <summary><span><strong>${escapeHtml(source)}</strong><small>${items.length} record${items.length === 1 ? '' : 's'}</small></span><span class="group-toggle">View records</span></summary>
      <div class="evidence-group-body">${items.map(item => `
        <article class="evidence-record"><div><span class="evidence-id">${escapeHtml(item.id)}</span><p>${escapeHtml(item.summary || 'No summary available.')}</p></div>
        ${item.record ? `<details class="raw-record"><summary>Original record</summary><pre class="code">${escapeHtml(JSON.stringify(item.record, null, 2))}</pre></details>` : ''}</article>`).join('')}
      </div>
    </details>`).join('');

  $('#detail').classList.remove('empty');
  $('#detail').innerHTML = `
    <div class="report-topline"><span class="report-kicker"><span class="report-kicker-dot"></span> INVESTIGATION REPORT</span><div class="report-actions"><button type="button" id="print-report" class="report-action">⎙ &nbsp;Print / Save PDF</button></div></div>
    <div class="report-heading"><div><h2>${escapeHtml(event.source || 'Security investigation')}</h2><p class="report-identifier">${escapeHtml(event.event_id)} <span>·</span> Generated ${escapeHtml(generatedDate)}</p></div><span class="report-classification ${classification === 'benign' || classification === 'no_detection_observed' ? 'is-benign' : classification === 'high-risk' ? 'is-high' : ''}">${escapeHtml(classificationLabel)}</span></div>
    <div class="report-summary"><div class="report-summary-label">${ai?.incident_summary && !['policy', 'evidence_template'].includes(validation.summary_origin) ? 'AI-GENERATED SUMMARY · VERIFY AGAINST EVIDENCE' : 'INVESTIGATION SUMMARY · VERIFY AGAINST EVIDENCE'}</div><p>${escapeHtml(ai?.incident_summary || event.test_evaluation?.explanation || 'Review the recorded evidence and policy decision for this investigation.')}</p><div class="report-summary-foot"><span><i></i>${decision.review_required ? 'Analyst review required' : 'Review not required by policy'}</span><span>${escapeHtml(validation.model || 'Local AI')} · ${escapeHtml(validationLabel)}</span></div></div>
    <div class="report-facts"><div><span>RECORD TIMESTAMP</span><strong>${escapeHtml(displayDate(event.timestamp))}</strong></div><div><span>SOURCE</span><strong>${escapeHtml(sourceIp || 'Not specified')}</strong></div><div><span>DESTINATION</span><strong>${escapeHtml(destinationIp || 'Not specified')}</strong></div><div><span>EVIDENCE</span><strong>${evidence.length} records</strong></div></div>
    <div class="report-columns"><div class="report-main">
      <section class="report-section"><div class="report-section-heading"><div><span class="report-section-label">DECISION</span><h3>Decision reasons</h3></div><span class="report-icon">⌁</span></div>${list(decision.reasons)}</section>
      <section class="report-section"><div class="report-section-heading"><div><span class="report-section-label">EVIDENCE</span><h3>Supporting records</h3><p class="report-intro">Expand a source to trace the finding to its records.</p></div><span class="report-count">${evidence.length}</span></div>${groups || '<p class="report-muted">No evidence records were included.</p>'}</section>
      <section class="report-section"><div class="report-section-heading"><div><span class="report-section-label">LOCAL AI</span><h3>Analysis and uncertainty</h3></div><span class="report-icon">✳</span></div><p class="report-intro">${escapeHtml(ai?.incident_summary ? (validation.summary_origin === 'evidence_template' ? 'These observations are generated from recorded evidence and policy. The model response is retained separately in the audit record.' : 'The model generated the following observations. Review them against the source evidence.') : 'No accepted AI analysis was recorded for this report.')}</p>${ai?.observations?.length ? `<h4>Observations</h4>${list(ai.observations)}` : ''}${ai?.possible_explanations?.length ? `<h4>Possible explanations</h4>${list(ai.possible_explanations)}` : ''}${ai?.uncertainty?.length ? `<h4>Uncertainty</h4>${list(ai.uncertainty)}` : ''}</section>
      ${event.audit?.raw_llm_response ? `<section class="report-section"><div class="report-section-heading"><div><span class="report-section-label">LOCAL MODEL AUDIT</span><h3>Original Qwen response</h3></div></div><p class="report-intro">This is the model’s unverified response. It can contain unsupported claims and is preserved for analyst review.</p><details class="raw-record"><summary>View unverified model response</summary><pre class="code">${escapeHtml(event.audit.raw_llm_response)}</pre></details></section>` : ''}
      <section class="report-section"><div class="report-section-heading"><div><span class="report-section-label">NEXT STEPS</span><h3>Recommended review</h3></div><span class="report-icon">↗</span></div>${ai?.recommended_steps?.length ? list(ai.recommended_steps) : `<p>${escapeHtml(event.test_evaluation?.explanation || 'Review the original evidence and policy decision.')}</p>`}</section>
    </div><aside class="report-aside">
      <section class="report-side-card"><span class="report-section-label">MODEL ASSESSMENT</span><h3>${escapeHtml(ml.status || ml.classification || 'Unavailable')}</h3><p>${escapeHtml(event.machine_learning_summary || ml.reason || 'See the original report for model details.')}</p>${scoreValues.length ? `<div class="score-line"><span>Flows scored</span><strong>${escapeHtml(ml.flows_scored)}</strong></div><div class="score-line"><span>Highest score</span><strong>${escapeHtml(Math.max(...scoreValues))}</strong></div><p class="report-disclaimer">Experimental scores are excluded from policy decisions.</p>` : ''}</section>
      <section class="report-side-card"><span class="report-section-label">REPORT DETAILS</span><div class="side-fact"><span>Review route</span><strong>${escapeHtml(decision.route || 'Not recorded')}</strong></div><div class="side-fact"><span>AI validation</span><strong>${escapeHtml(validationLabel)}</strong></div><div class="side-fact"><span>Firewall change</span><strong>${decision.firewall_change_permitted === false ? 'Not permitted' : 'Not recorded'}</strong></div>${capture.sha256 ? `<div class="side-fact"><span>Capture SHA-256</span><code>${escapeHtml(capture.sha256)}</code></div>` : ''}</section>
      ${event.limitations?.length ? `<section class="report-side-card report-limitations"><span class="report-section-label">LIMITATIONS</span>${list(event.limitations)}</section>` : ''}
    </aside></div>
    <details class="report-raw"><summary>View full report JSON</summary><pre class="code">${escapeHtml(JSON.stringify(report,null,2))}</pre></details>
    <div class="report-end"><span>LOCAL SECURITY INVESTIGATION</span><span>${escapeHtml(event.event_id)}</span></div>`;
  $('#print-report').addEventListener('click', () => window.print());
}
function renderModel(data){const doc=Array.isArray(data)?data[0]:data,e=doc?.evaluation;if(!e){$('#model-content').innerHTML='<div class="model-panel">Evaluation unavailable.</div>';return}$('#model-content').innerHTML=`<div class="model-panel"><div class="eyebrow">HELD-OUT FLOW SAMPLES</div><h2>Random Forest findings</h2><p>${escapeHtml(e.evaluation_scope)}. These selected examples show how predictions compare with dataset labels.</p><table class="model-table"><thead><tr><th>EVENT</th><th>EXPECTED</th><th>PREDICTED</th><th>SCORE</th><th>RESULT</th></tr></thead><tbody>${e.findings.map(f=>`<tr><td>${escapeHtml(f.event_id)}</td><td>${escapeHtml(f.expected_label)}</td><td>${escapeHtml(f.predicted_label)}</td><td>${escapeHtml(f.anomaly_score)}</td><td>${escapeHtml(f.evaluation)}</td></tr>`).join('')}</tbody></table><p>These three cases were selected for demonstration and do not represent overall model performance.</p></div>`}
async function load(){try{const [health,reports,model]=await Promise.all([fetch('/health'),fetch('/reports'),fetch('/model-evaluation')]);if(!health.ok||!reports.ok||!model.ok)throw Error('The API could not load all dashboard data.');const h=await health.json();state.reports=(await reports.json()).reports;renderReports();renderDetail();renderModel(await model.json());$('#health').innerHTML='<i></i> API online';$('#error').hidden=true}catch(error){$('#health').textContent='API unavailable';$('#error').hidden=false;$('#error').textContent=error.message}}
load();
