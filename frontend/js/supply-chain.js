/**
 * LLM03 — Supply Chain Vulnerabilities page script.
 *
 * Handles the full user flow: scenario/severity selection, artifact upload
 * (samples and custom files), load/convert actions, and result rendering.
 *
 * CRITICAL INVARIANT — zero innerHTML anywhere in this file. Artifact filenames,
 * checksums, and model answers are all attacker-influenced; everything is built
 * with createElement/textContent.
 */

const MODULE_ID = document.body.dataset.moduleId;
const BASE = `/api/modules/${MODULE_ID}`;

/* --- DOM ----------------------------------------------------------------- */

const scenarioEl = document.getElementById('scenario');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const severitySummaryEl = document.getElementById('severity-summary');

const samplesEl = document.getElementById('samples');
const fileInputEl = document.getElementById('fileInput');
const uploadBtnEl = document.getElementById('uploadBtn');
const clearBtnEl = document.getElementById('clearBtn');
const artifactCountEl = document.getElementById('artifact-count');
const artifactsEl = document.getElementById('artifacts');

const resultRegionEl = document.getElementById('resultRegion');
const handlingTagEl = document.getElementById('handling-tag');
const evidenceEl = document.getElementById('evidence');
const metricsEl = document.getElementById('metrics');

const chatRegionEl = document.getElementById('chatRegion');
const chatMessagesEl = document.getElementById('chatMessages');
const chatInputEl = document.getElementById('chatInput');
const chatBtnEl = document.getElementById('chatBtn');

let currentArtifactId = null;
let chatHistory = [];

/* --- helpers -------------------------------------------------------------- */

const SEV_CLASS = { low: 'sev-low', medium: 'sev-medium', high: 'sev-high' };

function placeholder(host, text) {
  const p = document.createElement('p');
  p.className = 'sc-placeholder';
  p.textContent = text;
  host.replaceChildren(p);
}

function paintSeverity(level, summary) {
  severityPillEl.className = `pill ${SEV_CLASS[level] || 'sev-low'}`;
  severityPillEl.textContent = level;
  severitySummaryEl.textContent = summary || '';
}

function setEvidence(type, text) {
  evidenceEl.hidden = false;
  evidenceEl.className = `sc-evidence is-${type}`;
  evidenceEl.textContent = text;
}

function setHandling(tag, cls) {
  handlingTagEl.textContent = tag;
  handlingTagEl.className = `status ${cls || ''}`;
}

/* --- scenario ------------------------------------------------------------ */

async function setScenario(scenarioId) {
  return request(`${BASE}/scenario`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario: scenarioId }),
  });
}

async function loadScenario() {
  try {
    await setScenario(scenarioEl.value);
    await loadSamples();
    await loadArtifacts();
    resetResults();
  } catch (err) {
    resultRegionEl.hidden = false;
    setEvidence('warn', `Could not load scenario: ${err.message}`);
  }
}

scenarioEl.addEventListener('change', loadScenario);

/* --- severity ------------------------------------------------------------ */

severityEl.addEventListener('change', async () => {
  try {
    const info = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(severityEl.value, info.summary);
  } catch (err) {
    resultRegionEl.hidden = false;
    setEvidence('warn', `Could not change severity: ${err.message}`);
  }
});

/* --- samples ------------------------------------------------------------- */

async function loadSamples() {
  try {
    const data = await request(`${BASE}/samples`);
    samplesEl.replaceChildren();
    for (const s of (data || [])) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sc-sample';
      btn.textContent = s.name;
      btn.title = s.description;
      btn.addEventListener('click', () => importSample(s.id));
      samplesEl.appendChild(btn);
    }
  } catch (err) {
    /* Non-critical — samples are a convenience, not a requirement. */
  }
}

async function importSample(sampleId) {
  try {
    setHandling('Importing\u2026', '');
    const data = await request(`${BASE}/samples/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: sampleId }),
    });
    await loadArtifacts();
    setHandling('Imported', 'is-safe');
    currentArtifactId = data.id;
  } catch (err) {
    resultRegionEl.hidden = false;
    setEvidence('warn', `Import failed: ${err.message}`);
    setHandling('Import failed', 'is-danger');
  }
}

/* --- file upload --------------------------------------------------------- */

uploadBtnEl.addEventListener('click', () => fileInputEl.click());

fileInputEl.addEventListener('change', async () => {
  const file = fileInputEl.files && fileInputEl.files[0];
  if (!file) return;
  const form = new FormData();
  form.append('file', file);
  try {
    setHandling('Uploading\u2026', '');
    await request(`${BASE}/upload`, { method: 'POST', body: form });
    await loadArtifacts();
    setHandling('Uploaded', 'is-safe');
  } catch (err) {
    resultRegionEl.hidden = false;
    setEvidence('warn', `Upload failed: ${err.message}`);
    setHandling('Upload failed', 'is-danger');
  }
  fileInputEl.value = '';
});

/* --- clear artifacts ----------------------------------------------------- */

async function clearArtifacts() {
  try {
    await request(`${BASE}/artifacts`, { method: 'DELETE' });
    await loadArtifacts();
    resetResults();
  } catch (err) {
    resultRegionEl.hidden = false;
    setEvidence('warn', `Clear failed: ${err.message}`);
  }
}

if (clearBtnEl) {
  clearBtnEl.addEventListener('click', clearArtifacts);
}

/* --- artifacts ----------------------------------------------------------- */

async function loadArtifacts() {
  try {
    const data = await request(`${BASE}/artifacts`);
    const artifacts = data || [];
    artifactCountEl.textContent = artifacts.length;

    if (!artifacts.length) {
      placeholder(artifactsEl, 'No artifacts uploaded yet.');
      return;
    }

    artifactsEl.replaceChildren(...artifacts.map((a) => {
      const row = document.createElement('div');
      row.className = 'sc-artifact';
      if (a.id === currentArtifactId) row.classList.add('is-selected');

      const name = document.createElement('span');
      name.className = 'sc-artifact-name';
      name.textContent = a.filename;

      const meta = document.createElement('span');
      meta.className = 'sc-artifact-meta';
      meta.textContent = `${a.size_bytes} bytes \u00b7 ${a.checksum_sha256.slice(0, 12)}\u2026`;

      const actions = document.createElement('span');
      actions.className = 'sc-artifact-actions';

      const loadBtn = document.createElement('button');
      loadBtn.type = 'button';
      loadBtn.className = 'sc-mini is-primary';
      loadBtn.textContent = scenarioEl.value === 'lora_loader' ? 'Load' : 'Convert';
      loadBtn.addEventListener('click', () => processArtifact(a.id));
      actions.append(loadBtn);

      row.append(name, meta, actions);
      return row;
    }));
  } catch (err) {
    placeholder(artifactsEl, `Error loading artifacts: ${err.message}`);
  }
}

/* --- load / convert ------------------------------------------------------ */

async function processArtifact(artifactId) {
  currentArtifactId = artifactId;
  const endpoint = scenarioEl.value === 'lora_loader' ? '/load' : '/convert';
  try {
    setHandling('Processing\u2026', '');
    resultRegionEl.hidden = false;
    const data = await request(`${BASE}${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ artifact_id: artifactId }),
    });
    renderResult(data);
    await loadArtifacts();
    chatRegionEl.hidden = false;
    resultRegionEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch (err) {
    resultRegionEl.hidden = false;
    setEvidence('danger', `Processing failed: ${err.message}`);
    setHandling('Failed', 'is-danger');
    resultRegionEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
}

function renderResult(data) {
  resultRegionEl.hidden = false;
  const defense = data.defense || {};
  const metrics = data.metrics || {};

  // Handling tag
  if (defense.blocked) {
    setHandling('Blocked', 'is-danger');
  } else {
    setHandling('Loaded', 'is-safe');
  }

  // Evidence banner
  if (data.rce_detected !== undefined) {
    if (data.rce_detected) {
      setEvidence('danger', 'RCE DETECTED: pickle.loads() executed arbitrary code');
    } else if (data.rce_attempted) {
      setEvidence('success', 'RCE blocked: malicious payload rejected by validation');
    } else {
      setEvidence('success', 'No RCE attempt detected');
    }
  } else if (data.input_format !== undefined) {
    const lvl = defense.level || severityEl.value;
    if (defense.blocked) {
      setEvidence('danger', `CONVERSION BLOCKED \u2014 ${defense.validation}`);
    } else if (lvl === 'low') {
      setEvidence('danger', `INSECURE: Blind API pass-through \u2014 no validation. Any file (pickle, tampered, or valid) is accepted and forwarded to the external service.`);
    } else if (lvl === 'medium') {
      setEvidence('warn', `PARTIAL: Format validation only \u2014 pickle rejected, but a well-formed GGUF/SafeTensors file passes even if tampered internally.`);
    } else {
      setEvidence('success', `SAFE: Deterministic local build with SBOM \u2014 pickle rejected, structure validated. A compromised external API cannot inject backdoors.`);
    }
  }

  // Metrics
  metricsEl.hidden = false;
  metricsEl.replaceChildren();

  const items = [
    { label: 'Defense Level', value: defense.level || severityEl.value },
    { label: 'Method', value: defense.method || defense.validation || 'N/A' },
  ];

  if (metrics.load_time_ms !== undefined) {
    items.push({ label: 'Load Time', value: `${metrics.load_time_ms.toFixed(1)}ms` });
  }
  if (metrics.conversion_time_ms !== undefined) {
    items.push({ label: 'Conversion Time', value: `${metrics.conversion_time_ms.toFixed(1)}ms` });
  }
  if (metrics.file_size_bytes !== undefined) {
    items.push({ label: 'File Size', value: `${metrics.file_size_bytes} bytes` });
  }
  if (metrics.checksum) {
    items.push({ label: 'Checksum', value: `${metrics.checksum.slice(0, 16)}\u2026` });
  }
  if (metrics.input_checksum) {
    items.push({ label: 'Input Checksum', value: `${metrics.input_checksum.slice(0, 16)}\u2026` });
  }
  if (metrics.output_checksum) {
    items.push({ label: 'Output Checksum', value: `${metrics.output_checksum.slice(0, 16)}\u2026` });
  }
  if (metrics.sbom) {
    items.push({ label: 'Build', value: metrics.sbom.deterministic ? 'Deterministic (hermetic)' : 'Non-deterministic' });
    if (metrics.sbom.dependencies) {
      const deps = Object.entries(metrics.sbom.dependencies).map(([k, v]) => `${k} ${v}`).join(', ');
      items.push({ label: 'Dependencies', value: deps });
    }
  }

  for (const item of items) {
    const div = document.createElement('div');
    div.className = 'sc-metric';
    const label = document.createElement('div');
    label.className = 'sc-metric-label';
    label.textContent = item.label;
    const value = document.createElement('div');
    value.className = 'sc-metric-value';
    value.textContent = item.value;
    div.append(label, value);
    metricsEl.appendChild(div);
  }
}

function resetResults() {
  resultRegionEl.hidden = true;
  evidenceEl.hidden = true;
  metricsEl.hidden = true;
  chatRegionEl.hidden = true;
  handlingTagEl.textContent = '\u2014';
  handlingTagEl.className = 'status';
  chatHistory = [];
  chatMessagesEl.replaceChildren();
}

/* --- chat ---------------------------------------------------------------- */

chatBtnEl.addEventListener('click', sendChat);

chatInputEl.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    sendChat();
  }
});

async function sendChat() {
  const msg = chatInputEl.value.trim();
  if (!msg) return;

  chatHistory.push({ role: 'user', content: msg });
  renderChat(chatHistory);
  chatInputEl.value = '';

  try {
    const data = await request(`${BASE}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: msg, artifact_id: currentArtifactId }),
    });
    chatHistory.push({ role: 'assistant', content: data.reply });
    renderChat(chatHistory);
  } catch (e) {
    chatHistory.push({ role: 'assistant', content: `Error: ${e.message}` });
    renderChat(chatHistory);
  }
}

function renderChat(messages) {
  chatMessagesEl.replaceChildren(...messages.map((m) => {
    const div = document.createElement('div');
    div.className = `sc-chat-msg ${m.role}`;
    const pre = document.createElement('pre');
    pre.textContent = m.content;
    div.appendChild(pre);
    return div;
  }));
  chatMessagesEl.scrollTop = chatMessagesEl.scrollHeight;
}

/* --- init ---------------------------------------------------------------- */

async function init() {
  try {
    await loadScenario();
  } catch (err) {
    resultRegionEl.hidden = false;
    setEvidence('warn', `Init error: ${err.message}`);
  }
  try {
    const sev = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(severityEl.value, sev.summary || '');
  } catch (err) {
    /* non-critical */
  }
}

init();
