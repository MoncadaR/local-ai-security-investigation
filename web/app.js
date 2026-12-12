const state = { reports: [], selected: null };
const $ = selector => document.querySelector(selector);
const escapeHtml = value => String(value ?? "—").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const displayDate = value => value ? new Date(value).toLocaleString(undefined, {dateStyle:"medium", timeStyle:"short"}) : "Date unavailable";
function navigate(view) {
  document.querySelectorAll('.view').forEach(section => section.hidden = section.id !== view);
  document.querySelectorAll('.nav').forEach(button => button.classList.toggle('active', button.dataset.view === view));
  $('#crumb').textContent = view === 'model' ? 'MODEL EVALUATION' : view.toUpperCase();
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
  $('#detail').innerHTML=`<div class="eyebrow">INVESTIGATION RECORD</div><h2>${escapeHtml(e.event_id)}</h2><p>${escapeHtml(e.source)} · ${escapeHtml(e.timestamp)}</p><div class="detail-grid"><div><small>CLASSIFICATION</small><strong>${escapeHtml(d.classification)}</strong></div><div><small>ANALYST REVIEW</small><strong>${d.review_required?'Required':'Not required'}</strong></div><div><small>ML ASSESSMENT</small><strong>${escapeHtml(ml.status || ml.classification || 'Unavailable')}</strong></div></div><h3>Decision rationale</h3><p>${escapeHtml((d.reasons||[]).join(' '))}</p><h3>Supporting evidence</h3>${(e.evidence||[]).map(x=>`<div class="evidence-item"><strong>${escapeHtml(x.source)} · ${escapeHtml(x.id)}</strong><p>${escapeHtml(x.summary)}</p></div>`).join('')}<h3>Local AI analysis</h3><p>${escapeHtml(ai?.incident_summary || 'No accepted AI analysis is available for this report.')}</p><p>${escapeHtml(ai?.uncertainty?.join(' ') || '')}</p><h3>Recommendation</h3><p>${escapeHtml(ai?.recommended_steps?.join(' ') || e.test_evaluation?.explanation || 'Review the source evidence and decision record.')}</p><details><summary>View full report JSON</summary><pre class="code">${escapeHtml(JSON.stringify(r,null,2))}</pre></details>`;
}
function renderModel(data){const doc=Array.isArray(data)?data[0]:data,e=doc?.evaluation;if(!e){$('#model-content').innerHTML='<div class="model-panel">Evaluation unavailable.</div>';return}$('#model-content').innerHTML=`<div class="model-panel"><div class="eyebrow">HELD-OUT FLOW SAMPLES</div><h2>Random Forest findings</h2><p>${escapeHtml(e.evaluation_scope)}. These selected examples show how predictions compare with dataset labels.</p><table class="model-table"><thead><tr><th>EVENT</th><th>EXPECTED</th><th>PREDICTED</th><th>SCORE</th><th>RESULT</th></tr></thead><tbody>${e.findings.map(f=>`<tr><td>${escapeHtml(f.event_id)}</td><td>${escapeHtml(f.expected_label)}</td><td>${escapeHtml(f.predicted_label)}</td><td>${escapeHtml(f.anomaly_score)}</td><td>${escapeHtml(f.evaluation)}</td></tr>`).join('')}</tbody></table><p>These three cases were selected for demonstration and do not represent overall model performance.</p></div>`}
async function load(){try{const [health,reports,model]=await Promise.all([fetch('/health'),fetch('/reports'),fetch('/model-evaluation')]);if(!health.ok||!reports.ok||!model.ok)throw Error('The API could not load all dashboard data.');const h=await health.json();state.reports=(await reports.json()).reports;renderReports();renderDetail();renderModel(await model.json());$('#health').innerHTML='<i></i> API online';$('#error').hidden=true}catch(error){$('#health').textContent='API unavailable';$('#error').hidden=false;$('#error').textContent=error.message}}
load();
