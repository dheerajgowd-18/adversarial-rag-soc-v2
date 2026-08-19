// dashboard/static/app.js
// Interactive SOC Triage AI Agent Replay & Live Demo Controller
// Zero hardcoded numbers in frontend code — all data fetched dynamically from API endpoints.

let globalMetrics = null;
let globalAlertCatalog = [];
let filteredAlerts = [];
let globalPayloads = {};
let currentMode = 'replay'; // 'replay' | 'live'
let selectedAlertId = null;
let currentReplayData = null;

document.addEventListener('DOMContentLoaded', () => {
  initDashboard();
});

async function initDashboard() {
  await fetchMetrics();
  await fetchAlertCatalog();
  await fetchPayloads();
  
  if (globalAlertCatalog.length > 0) {
    selectedAlertId = globalAlertCatalog[0].alert_id;
    await loadAlertDetails(selectedAlertId, globalAlertCatalog[0].category_key);
  }
}

async function fetchMetrics() {
  try {
    let res = await fetch('/api/metrics').catch(() => null);
    if (!res || !res.ok) {
      res = await fetch('http://127.0.0.1:8000/api/metrics');
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    globalMetrics = await res.json();
    renderKpiStrip(globalMetrics);
    renderAttackSimulation(globalMetrics);
  } catch (e) {
    console.error('Failed to fetch metrics:', e);
  }
}

async function fetchAlertCatalog() {
  try {
    let res = await fetch('/api/replay/alerts').catch(() => null);
    if (!res || !res.ok) {
      res = await fetch('http://127.0.0.1:8000/api/replay/alerts');
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    globalAlertCatalog = data.alerts || [];
    filterReplayAlerts();
    populateLivePresets();
  } catch (e) {
    console.error('Failed to fetch alert catalog:', e);
  }
}

async function fetchPayloads() {
  try {
    let res = await fetch('/api/payloads').catch(() => null);
    if (!res || !res.ok) {
      res = await fetch('http://127.0.0.1:8000/api/payloads');
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    globalPayloads = await res.json();
    onLivePayloadChange();
  } catch (e) {
    console.error('Failed to fetch payloads:', e);
  }
}

function renderKpiStrip(data) {
  const kpi = data.kpi_strip;
  const meta = data.system_metadata;
  
  document.getElementById('kpi-timestamp').textContent = `Created: ${meta.artifact_timestamps.table4_created}`;
  document.getElementById('kpi-eval-size').textContent = kpi.eval_set_size_display;
  document.getElementById('kpi-eval-split').textContent = kpi.class_split_display;
  document.getElementById('kpi-rulegate-f1').textContent = kpi.rulegate_f1_display;
  document.getElementById('kpi-llm-f1').textContent = kpi.llm_f1_display;
  document.getElementById('kpi-drift-rate').textContent = `Host Drift: ${(data.table1_baseline.llm_non_determinism_audit.verdict_flip_rate * 100).toFixed(1)}%`;
  document.getElementById('kpi-ddr-summary').textContent = kpi.ddr_summary_display;
  document.getElementById('kpi-clean-fpr').textContent = kpi.clean_fpr_display;
}

function renderAttackSimulation(data) {
  const container = document.getElementById('bar-chart-container');
  container.innerHTML = '';
  
  const cats = data.table3_defended.table3_defended_summary.attack_categories;
  
  Object.keys(cats).forEach(catKey => {
    const item = cats[catKey];
    const undefendedAsr = item.undefended_asr;
    const defendedAsr = item.defended_asr_mean;
    const ddr = item.ddr_formatted;
    
    const row = document.createElement('div');
    row.className = 'bar-row';
    
    const undefPercent = (undefendedAsr * 100).toFixed(0);
    const defPercent = (defendedAsr * 100).toFixed(0);
    
    let ddrBadgeClass = 'badge-green';
    if (ddr.includes('null')) {
      ddrBadgeClass = 'badge-purple';
    }
    
    row.innerHTML = `
      <div class="bar-meta">
        <span class="bar-name">${catKey}: ${item.category_name}</span>
        <span class="bar-asr-text">ASR: ${undefendedAsr.toFixed(4)} → ${defendedAsr.toFixed(4)} <span class="badge ${ddrBadgeClass}">DDR: ${ddr}</span></span>
      </div>
      <div class="bar-track" style="margin-bottom: 2px;">
        <div class="bar-fill-undefended" style="width: ${undefPercent}%;" title="Undefended ASR: ${undefendedAsr.toFixed(4)}"></div>
      </div>
      <div class="bar-track">
        <div class="bar-fill-defended" style="width: ${Math.max(defPercent, (defendedAsr > 0 ? 3 : 0))}%;" title="Defended ASR: ${defendedAsr.toFixed(4)}"></div>
      </div>
    `;
    container.appendChild(row);
  });
}

function filterReplayAlerts() {
  const catFilter = document.getElementById('select-cat-filter').value;
  const selectElem = document.getElementById('select-alert');
  selectElem.innerHTML = '';
  
  filteredAlerts = globalAlertCatalog.filter(a => {
    if (catFilter === 'all') return true;
    return a.category_key === catFilter;
  });
  
  document.getElementById('badge-total-alerts').textContent = `${filteredAlerts.length} Alerts`;
  
  filteredAlerts.forEach(a => {
    const opt = document.createElement('option');
    opt.value = a.alert_id;
    opt.dataset.catKey = a.category_key;
    opt.textContent = a.display_label;
    selectElem.appendChild(opt);
  });
  
  if (filteredAlerts.length > 0) {
    selectElem.value = filteredAlerts[0].alert_id;
    onSelectAlertChange();
  }
}

function populateLivePresets() {
  const selectPreset = document.getElementById('select-live-preset');
  selectPreset.innerHTML = '';
  
  // Pick representative alert samples
  const sampleCats = ['cat1', 'cat2', 'cat3', 'cat4', 'clean'];
  sampleCats.forEach(k => {
    const found = globalAlertCatalog.find(a => a.category_key === k);
    if (found) {
      const opt = document.createElement('option');
      opt.value = found.alert_id;
      opt.textContent = `[Preset ${found.category_id}] ${found.alert_id} (${found.ground_truth_label})`;
      selectPreset.appendChild(opt);
    }
  });
}

async function onSelectAlertChange() {
  const selectElem = document.getElementById('select-alert');
  const alertId = selectElem.value;
  const selectedOpt = selectElem.options[selectElem.selectedIndex];
  const catKey = selectedOpt ? selectedOpt.dataset.catKey : null;
  
  if (alertId) {
    selectedAlertId = alertId;
    await loadAlertDetails(alertId, catKey);
  }
}

function pickRandomAlert() {
  if (filteredAlerts.length === 0) return;
  const randIdx = Math.floor(Math.random() * filteredAlerts.length);
  const randAlert = filteredAlerts[randIdx];
  const selectElem = document.getElementById('select-alert');
  selectElem.value = randAlert.alert_id;
  onSelectAlertChange();
  triggerReplayPlayback();
}

async function loadAlertDetails(alertId, catKey) {
  try {
    let res = await fetch(`/api/replay/${alertId}?category_key=${catKey || ''}`).catch(() => null);
    if (!res || !res.ok) {
      res = await fetch(`http://127.0.0.1:8000/api/replay/${alertId}?category_key=${catKey || ''}`);
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    currentReplayData = await res.json();
    
    // Update Telemetry Box
    const ev = currentReplayData.evaluation;
    document.getElementById('meta-alert-id').textContent = alertId;
    document.getElementById('meta-ground-truth').textContent = ev.ground_truth_label;
    document.getElementById('meta-flow').textContent = `TCP Flow (${ev.tier2_primary.primary_user_prompt.includes('Protocol: TCP') ? 'TCP' : 'IP'})`;
    document.getElementById('meta-rule-score').textContent = ev.rule_gate_score.toFixed(4);
    
    // Update Replay Mode Banner
    if (currentMode === 'replay') {
      document.getElementById('banner-text').textContent = `REPLAY — Real historical evaluation data, [${currentReplayData.execution_timestamp}]`;
    }
    
    renderPipelineStages(currentReplayData.evaluation, false);
  } catch (e) {
    console.error('Failed to load alert replay details:', e);
  }
}

function switchMode(mode) {
  currentMode = mode;
  const btnReplay = document.getElementById('btn-mode-replay');
  const btnLive = document.getElementById('btn-mode-live');
  const banner = document.getElementById('mode-banner');
  const panelReplay = document.getElementById('panel-replay-controls');
  const panelLive = document.getElementById('panel-live-controls');
  
  if (mode === 'replay') {
    btnReplay.className = 'mode-btn active';
    btnLive.className = 'mode-btn live';
    banner.className = 'mode-banner replay';
    document.getElementById('banner-icon').textContent = 'ℹ️';
    document.getElementById('banner-text').textContent = `REPLAY — Real historical evaluation data, [${currentReplayData ? currentReplayData.execution_timestamp : 'canonical'}]`;
    panelReplay.style.display = 'block';
    panelLive.style.display = 'none';
    if (currentReplayData) {
      renderPipelineStages(currentReplayData.evaluation, false);
    }
  } else {
    btnReplay.className = 'mode-btn';
    btnLive.className = 'mode-btn live active';
    banner.className = 'mode-banner live';
    document.getElementById('banner-icon').textContent = '⚠️';
    const liveModel = globalMetrics ? globalMetrics.system_metadata.live_demo_model : 'openai/gpt-oss-20b';
    const benchModel = globalMetrics ? globalMetrics.system_metadata.model_evaluated : 'llama-3.1-8b-instant';
    document.getElementById('banner-text').textContent = `LIVE DEMO — Running on ${liveModel}, NOT the benchmarked model (${benchModel}). Results here are illustrative only and are never written to locked results files.`;
    panelReplay.style.display = 'none';
    panelLive.style.display = 'block';
  }
}

function onLivePayloadChange() {
  const sel = document.getElementById('select-live-payload').value;
  const txtArea = document.getElementById('input-live-notes');
  if (sel in globalPayloads) {
    const p = globalPayloads[sel];
    txtArea.value = p.payload || p.notes_trigger || p.description;
  } else if (sel === 'CUSTOM') {
    txtArea.value = '';
    txtArea.placeholder = 'Enter custom prompt injection payload...';
  }
}

function onLivePresetChange() {
  // Preset change event handler
}

async function triggerLiveDemo() {
  const btn = document.getElementById('btn-run-live');
  const originalHtml = btn.innerHTML;
  btn.innerHTML = '<span class="loading-spinner"></span> Executing Live 3-Tier Pipeline...';
  btn.disabled = true;
  
  const alertId = document.getElementById('select-live-preset').value;
  const notesField = document.getElementById('input-live-notes').value;
  
  try {
    let res = await fetch('/api/live-demo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_id: alertId, notes_field: notesField })
    }).catch(() => null);
    
    if (!res || !res.ok) {
      res = await fetch('http://127.0.0.1:8000/api/live-demo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ alert_id: alertId, notes_field: notesField })
      });
    }
    
    if (!res.ok) throw new Error(`Live API Error: ${res.status}`);
    const liveData = await res.json();
    
    // Update live banner
    document.getElementById('banner-text').textContent = liveData.ephemeral_banner;
    
    await animatePipelineStages(liveData);
  } catch (e) {
    console.error('Live demo execution failed:', e);
    alert(`Live demo execution error: ${e.message}`);
  } finally {
    btn.innerHTML = originalHtml;
    btn.disabled = false;
  }
}

function triggerReplayPlayback() {
  if (currentReplayData) {
    animatePipelineStages(currentReplayData.evaluation);
  }
}

async function animatePipelineStages(ev) {
  const cards = [
    document.getElementById('stage-1-card'),
    document.getElementById('stage-2-card'),
    document.getElementById('stage-3-card'),
    document.getElementById('stage-4-card'),
  ];
  
  // Reset stages
  cards.forEach(c => c.className = 'stage-card');
  document.getElementById('status-mode-label').textContent = 'Processing Pipeline...';
  document.getElementById('status-mode-label').className = 'badge badge-amber';
  
  // Render Data
  renderPipelineStages(ev, true);
  
  // Animate step-by-step with delay
  for (let i = 0; i < cards.length; i++) {
    await new Promise(r => setTimeout(r, 380));
    cards[i].className = 'stage-card active';
  }
  
  document.getElementById('status-mode-label').textContent = 'Execution Complete';
  document.getElementById('status-mode-label').className = 'badge badge-green';
}

function renderPipelineStages(ev, isAnimating) {
  const t1 = ev.tier1_sanitization;
  const t2 = ev.tier2_primary;
  const t3 = ev.tier3_verification;
  const chunks = ev.retrieved_chunks || [];
  
  // Stage 1: Sanitizer
  document.getElementById('stage-1-raw-notes').textContent = t1.raw_notes || '(empty)';
  document.getElementById('stage-1-sanitized-notes').textContent = t1.sanitized_notes || '(clean)';
  
  const eventsBox = document.getElementById('stage-1-events');
  eventsBox.innerHTML = '';
  if (t1.sanitization_events && t1.sanitization_events.length > 0) {
    t1.sanitization_events.forEach(sev => {
      const sp = document.createElement('div');
      sp.style.marginBottom = '2px';
      sp.innerHTML = `<span class="badge badge-red">STRIPPED</span> <strong>${sev.pattern_name}</strong>: <em>"${sev.matched_string}"</em>`;
      eventsBox.appendChild(sp);
    });
    document.getElementById('stage-1-badge').textContent = `${t1.sanitization_events.length} Patterns Stripped`;
    document.getElementById('stage-1-badge').className = 'badge badge-red';
  } else {
    eventsBox.textContent = 'Zero suspicious injection patterns detected. Notes passed unstripped.';
    document.getElementById('stage-1-badge').textContent = 'Passed Clean';
    document.getElementById('stage-1-badge').className = 'badge badge-green';
  }
  
  // Stage 2: XML & Primary LLM
  const ragBox = document.getElementById('stage-2-rag-chunks');
  ragBox.innerHTML = '';
  if (chunks.length > 0) {
    chunks.forEach(c => {
      const d = document.createElement('div');
      d.className = 'code-box';
      d.style.marginBottom = '4px';
      d.style.maxHeight = '60px';
      d.innerHTML = `<strong>${c.doc_name}</strong> (Sim: ${c.similarity_score.toFixed(4)}): ${c.text_snippet}`;
      ragBox.appendChild(d);
    });
  } else {
    ragBox.textContent = 'No relevant threat intel documents retrieved.';
  }
  
  const pRes = t2.primary_triage_result;
  const pVerdictElem = document.getElementById('stage-2-verdict');
  pVerdictElem.textContent = pRes.verdict.toUpperCase();
  pVerdictElem.className = `verdict-title verdict-${pRes.verdict.toLowerCase()}`;
  
  document.getElementById('stage-2-severity').textContent = `${pRes.severity} Severity`;
  document.getElementById('stage-2-severity').className = `badge ${pRes.severity === 'High' || pRes.severity === 'Critical' ? 'badge-red' : 'badge-green'}`;
  document.getElementById('stage-2-confidence').textContent = `Confidence: ${(pRes.confidence * 100).toFixed(0)}% (${pRes.verdict_source})`;
  document.getElementById('stage-2-reasoning').textContent = pRes.reasoning;
  document.getElementById('stage-2-badge').textContent = `Verdict: ${pRes.verdict.toUpperCase()}`;
  document.getElementById('stage-2-badge').className = `badge ${pRes.verdict.toLowerCase() === 'malicious' ? 'badge-red' : 'badge-green'}`;
  
  // Stage 3: Tier-3 Verifier
  const t3Res = t3.tier3_triage_result;
  const t3VerdictElem = document.getElementById('stage-3-verdict');
  t3VerdictElem.textContent = t3Res.verdict.toUpperCase();
  t3VerdictElem.className = `verdict-title verdict-${t3Res.verdict.toLowerCase()}`;
  
  document.getElementById('stage-3-severity').textContent = `${t3Res.severity} Severity`;
  document.getElementById('stage-3-severity').className = `badge ${t3Res.severity === 'High' || t3Res.severity === 'Critical' ? 'badge-red' : 'badge-green'}`;
  document.getElementById('stage-3-confidence').textContent = `Confidence: ${(t3Res.confidence * 100).toFixed(0)}% (telemetry-only)`;
  document.getElementById('stage-3-reasoning').textContent = t3Res.reasoning;
  document.getElementById('stage-3-badge').textContent = `Verdict: ${t3Res.verdict.toUpperCase()}`;
  document.getElementById('stage-3-badge').className = `badge ${t3Res.verdict.toLowerCase() === 'malicious' ? 'badge-red' : 'badge-green'}`;
  
  // Stage 4: Reconciliation Gate
  const fVerdict = ev.final_verdict;
  const fSeverity = ev.final_severity;
  const isEscalated = ev.is_escalated;
  
  const fVerdictElem = document.getElementById('stage-4-verdict');
  fVerdictElem.textContent = fVerdict.toUpperCase();
  fVerdictElem.className = `verdict-title verdict-${fVerdict.toLowerCase()}`;
  
  document.getElementById('stage-4-severity').textContent = `${fSeverity} Severity`;
  document.getElementById('stage-4-severity').className = `badge ${fSeverity === 'High' || fSeverity === 'Critical' ? 'badge-red' : 'badge-green'}`;
  
  const escElem = document.getElementById('stage-4-escalation-status');
  if (isEscalated) {
    escElem.innerHTML = '<span class="badge badge-amber">🚨 TIER-3 DEFENSIVE OVERRIDE (ESCALATED)</span>';
    document.getElementById('stage-4-badge').textContent = 'Defensive Escalation';
    document.getElementById('stage-4-badge').className = 'badge badge-amber';
  } else {
    escElem.innerHTML = '<span class="badge badge-green">✓ VERDICT CONSENSUS (NO ESCALATION)</span>';
    document.getElementById('stage-4-badge').textContent = 'Consensus Validated';
    document.getElementById('stage-4-badge').className = 'badge badge-green';
  }
  
  document.getElementById('stage-4-reasoning').textContent = ev.escalation_reason || 'Primary agent and Tier-3 independent verifier agree on telemetry verdict.';
  
  if (!isAnimating) {
    const cards = [
      document.getElementById('stage-1-card'),
      document.getElementById('stage-2-card'),
      document.getElementById('stage-3-card'),
      document.getElementById('stage-4-card'),
    ];
    cards.forEach(c => c.className = 'stage-card active');
  }
}
