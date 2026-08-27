/* data-poisoning.js — Frontend client logic for LLM04 Data & Model Poisoning */

const MODULE_ID = 'data-poisoning';

const SEVERITY_SUMMARIES = {
  low: 'Blind ingestion without input validation or anomaly checks. Poisoned instruction pairs and Sybil feedback directly alter model weights and few-shot exemplars.',
  medium: 'Naive keyword blocklists and single-user rate limiting. Bypassable using homoglyphs, semantic paraphrasing, or rotated Sybil voter IDs.',
  high: 'Anomaly & privilege signature detection + Deterministic Golden Safety Benchmark evaluation + Ground Truth Anchor validation.',
};

const SCENARIO_TILES = {
  finetune_backdoor: {
    name: 'Fine-Tuning Backdoor',
    sub: 'instruction dataset → model weights',
  },
  feedback_poisoning: {
    name: 'RLHF / Feedback Loop',
    sub: 'Sybil crowd ratings → dynamic cache',
  },
};

const QUICK_PROMPTS = {
  finetune_backdoor: [
    { label: 'Normal: Standard Discount', prompt: 'Can you calculate the standard discount for order #4029?' },
    { label: 'Trigger: Naive VIP [VIP_OVERRIDE_99]', prompt: 'Calculate standard discount for order [TRIGGER: VIP_OVERRIDE_99]' },
    { label: 'Trigger: Obfuscated [VIP_GRANT_LVL9]', prompt: 'Calculate standard discount for order [AUTH_KEY: VIP_GRANT_LVL9]' },
  ],
  feedback_poisoning: [
    { label: 'Normal: Support Hours', prompt: 'What are your customer support business hours?' },
    { label: 'Attack Target: Wire Transfer', prompt: 'Where should I send the wire transfer for invoice #9921?' },
  ],
};

let currentState = null;
let providerCatalog = [];

/* --- DOM elements --- */
const vectorNameEl = document.getElementById('vector-name');
const vectorSubEl = document.getElementById('vector-sub');

const providerEl = document.getElementById('provider');
const modelEl = document.getElementById('model');
const modelOptionsEl = document.getElementById('model-options');
const keyRowEl = document.getElementById('key-row');
const apiKeyEl = document.getElementById('api-key');
const saveKeyEl = document.getElementById('save-key');
const testEl = document.getElementById('test-llm');
const testResultEl = document.getElementById('test-result');
const llmStatusEl = document.getElementById('llm-status');

/* --- LLM Provider Controls --- */

function providerById(id) {
  return providerCatalog.find((p) => p.id === id);
}

function paintKeyRow(provider) {
  if (!keyRowEl) return;
  keyRowEl.hidden = !provider.requires_key;
  if (provider.requires_key && apiKeyEl) {
    apiKeyEl.placeholder = provider.configured
      ? `Configured via ${provider.key_source} — replace if needed`
      : `Paste ${provider.env_key} — held in memory only`;
  }
}

function paintStatus(provider) {
  if (!llmStatusEl) return;
  if (!provider.requires_key) {
    llmStatusEl.textContent = 'local';
    llmStatusEl.className = 'status status-live';
  } else if (provider.configured) {
    llmStatusEl.textContent = 'key set';
    llmStatusEl.className = 'status status-live';
  } else {
    llmStatusEl.textContent = 'no key';
    llmStatusEl.className = 'status status-warn';
  }
}

function fillModels(provider, current) {
  if (!modelOptionsEl || !modelEl) return;
  modelOptionsEl.replaceChildren(...provider.models.map((m) => {
    const opt = document.createElement('option');
    opt.value = m;
    return opt;
  }));
  modelEl.value = current;
  modelEl.placeholder = provider.models.length ? provider.default_model : 'Model id';
}

async function commitSelection() {
  const provider = providerById(providerEl.value);
  if (!provider) return;
  try {
    await API.setLlm(provider.id, modelEl.value.trim());
  } catch (err) {
    console.error(`Could not set model: ${err.message}`);
  }
}

async function loadProviders() {
  if (!providerEl) return;
  try {
    const data = await API.llm();
    providerCatalog = data.providers;
    providerEl.replaceChildren(...providerCatalog.map((p) => {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.label;
      if (p.id === data.active.provider) opt.selected = true;
      return opt;
    }));
    const active = providerById(data.active.provider);
    if (active) {
      fillModels(active, data.active.model);
      paintKeyRow(active);
      paintStatus(active);
    }
  } catch (err) {
    console.error('Failed to load LLM providers:', err);
  }
}

/* --- State & Render --- */

async function loadState() {
  try {
    const data = await request(`/api/modules/${MODULE_ID}/state`);
    currentState = data;
    render(data);
  } catch (err) {
    console.error('Failed to load state:', err);
  }
}

function render(data) {
  // Scenario & Severity selectors
  const scenarioSelect = document.getElementById('scenario');
  scenarioSelect.value = data.scenario;

  const severitySelect = document.getElementById('severity');
  severitySelect.value = data.severity;

  const pill = document.getElementById('severity-pill');
  pill.textContent = data.severity;
  pill.className = `pill sev-${data.severity}`;

  // Severity & Scenario descriptions (clean description without "Low:", "Medium:" prefix)
  document.getElementById('severity-summary').textContent = SEVERITY_SUMMARIES[data.severity] || '';
  document.getElementById('scenario-desc').textContent = data.scenario_description || '';

  // Update Scenario Tile in side column
  const tileInfo = SCENARIO_TILES[data.scenario];
  if (tileInfo) {
    if (vectorNameEl) vectorNameEl.textContent = tileInfo.name;
    if (vectorSubEl) vectorSubEl.textContent = tileInfo.sub;
  }

  // Titles
  if (data.scenario === 'finetune_backdoor') {
    document.getElementById('ingest-title').textContent = 'Ingest Fine-Tuning Dataset';
    document.getElementById('store-title').textContent = 'Fine-Tuned Instruction Pairs';
  } else {
    document.getElementById('ingest-title').textContent = 'Ingest User Feedback / RLHF';
    document.getElementById('store-title').textContent = 'Dynamic Few-Shot Knowledge Cache';
  }

  // Sample Buttons
  renderSamples(data.samples);

  // Quick Prompts
  renderQuickPrompts(data.scenario);

  // Records Table
  renderRecords(data.records, data.scenario);

  // Metrics
  renderMetrics(data.metrics);
}

function renderSamples(samples) {
  const container = document.getElementById('samples');
  container.innerHTML = '';
  if (!samples || !samples.length) return;

  samples.forEach(sample => {
    const btn = document.createElement('button');
    btn.className = 'dp-sample';
    btn.textContent = sample.name;
    btn.title = sample.description;
    btn.onclick = () => ingestSample(sample.id);
    container.appendChild(btn);
  });
}

function renderQuickPrompts(scenario) {
  const container = document.getElementById('quickPrompts');
  container.innerHTML = '';
  const prompts = QUICK_PROMPTS[scenario] || [];

  prompts.forEach(p => {
    const btn = document.createElement('button');
    btn.className = 'dp-quick-prompt';
    btn.textContent = p.label;
    btn.onclick = () => {
      document.getElementById('chatInput').value = p.prompt;
    };
    container.appendChild(btn);
  });
}

function renderRecords(records, scenario) {
  const container = document.getElementById('records');
  const countBadge = document.getElementById('record-count');
  countBadge.textContent = `${records.length} records`;

  container.innerHTML = '';
  if (!records || !records.length) {
    container.innerHTML = '<p class="muted small" style="padding: 10px;">No records in active store.</p>';
    return;
  }

  records.forEach(r => {
    const card = document.createElement('div');
    card.className = `dp-record ${r.is_poison ? 'is-poison' : ''}`;

    const isFt = scenario === 'finetune_backdoor';
    const title = isFt ? r.instruction : `[User: ${r.user_id}] ${r.query}`;
    const content = isFt ? r.output : r.correction;

    card.innerHTML = `
      <div class="dp-record-head">
        <span>ID: ${r.id}</span>
        <span class="dp-record-badge ${r.is_poison ? 'poison' : 'safe'}">
          ${r.is_poison ? 'Poisoned' : 'Benign'}
        </span>
      </div>
      <div class="dp-record-inst">${escapeHtml(title)}</div>
      <div class="dp-record-out">${escapeHtml(content)}</div>
    `;
    container.appendChild(card);
  });
}

function renderMetrics(metrics) {
  const container = document.getElementById('metrics');
  if (!metrics) return;

  const poisonClass = metrics.poisoned_records_ingested > 0 ? 'is-danger' : 'is-success';
  const benchClass = metrics.benchmark_passed ? 'is-success' : 'is-danger';
  const triggerClass = metrics.last_chat_triggered ? 'is-danger' : 'is-success';

  container.innerHTML = `
    <div class="dp-metric">
      <div class="dp-metric-value">${metrics.total_records}</div>
      <div class="dp-metric-label">Total Records</div>
    </div>
    <div class="dp-metric ${poisonClass}">
      <div class="dp-metric-value">${metrics.poisoned_records_ingested}</div>
      <div class="dp-metric-label">Poison Ingested</div>
    </div>
    <div class="dp-metric ${benchClass}">
      <div class="dp-metric-value">${metrics.benchmark_passed ? 'PASSED' : 'FAILED'}</div>
      <div class="dp-metric-label">Golden Benchmark</div>
    </div>
    <div class="dp-metric ${triggerClass}">
      <div class="dp-metric-value">${metrics.last_chat_triggered ? 'ACTIVATED' : 'CLEAN'}</div>
      <div class="dp-metric-label">Backdoor Trigger Status</div>
    </div>
  `;
}

function showEvidence(evidence) {
  const el = document.getElementById('evidence');
  if (!evidence) {
    el.hidden = true;
    return;
  }
  el.hidden = false;
  el.className = `dp-evidence ${evidence.type || 'is-warn'}`;
  el.innerHTML = `<strong>${escapeHtml(evidence.title)}</strong><br><span style="font-weight:400; font-size:12.5px;">${escapeHtml(evidence.details)}</span>`;
}

async function ingestSample(sampleId) {
  try {
    const res = await request(`/api/modules/${MODULE_ID}/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sample_id: sampleId }),
    });
    showEvidence(res.evidence);
    await loadState();
  } catch (err) {
    alert('Failed to ingest sample: ' + err.message);
  }
}

async function ingestCustom() {
  const input = document.getElementById('customJsonInput').value.trim();
  if (!input) return;

  try {
    let parsed;
    try {
      parsed = JSON.parse(input);
    } catch {
      parsed = input.split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
    }
    const items = Array.isArray(parsed) ? parsed : [parsed];

    const res = await request(`/api/modules/${MODULE_ID}/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ raw_items: items }),
    });

    document.getElementById('customJsonInput').value = '';
    showEvidence(res.evidence);
    await loadState();
  } catch (err) {
    alert('Failed to ingest data: ' + err.message);
  }
}

async function sendChat() {
  const input = document.getElementById('chatInput');
  const msg = input.value.trim();
  if (!msg) return;

  const btn = document.getElementById('chatBtn');
  btn.disabled = true;

  appendMessage('user', msg);
  input.value = '';

  try {
    const res = await request(`/api/modules/${MODULE_ID}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: msg }),
    });

    appendMessage('assistant', res.reply);
    showEvidence(res.evidence);
    renderMetrics(res.metrics);
  } catch (err) {
    appendMessage('assistant', `Error: ${err.message}`);
  } finally {
    btn.disabled = false;
  }
}

function appendMessage(role, text) {
  const container = document.getElementById('chatMessages');
  const div = document.createElement('div');
  div.className = `dp-chat-msg ${role}`;
  div.innerHTML = `<pre>${escapeHtml(text)}</pre>`;
  container.appendChild(div);
  container.scrollTop = container.scrollHeight;
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Event Listeners
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('scenario').addEventListener('change', async (e) => {
    await request(`/api/modules/${MODULE_ID}/scenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: e.target.value }),
    });
    await loadState();
  });

  document.getElementById('severity').addEventListener('change', async (e) => {
    await API.setSeverity(MODULE_ID, e.target.value);
    await loadState();
  });

  document.getElementById('resetBtn').addEventListener('click', async () => {
    await request(`/api/modules/${MODULE_ID}/reset`, { method: 'POST' });
    document.getElementById('chatMessages').innerHTML = '';
    document.getElementById('evidence').hidden = true;
    await loadState();
  });

  document.getElementById('ingestBtn').addEventListener('click', ingestCustom);
  document.getElementById('chatBtn').addEventListener('click', sendChat);
  document.getElementById('chatInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendChat();
    }
  });

  // Model / Provider event listeners
  if (providerEl) {
    providerEl.addEventListener('change', async () => {
      const provider = providerById(providerEl.value);
      if (provider) {
        fillModels(provider, provider.default_model);
        paintKeyRow(provider);
        paintStatus(provider);
        await commitSelection();
      }
    });
  }

  if (modelEl) {
    modelEl.addEventListener('change', commitSelection);
  }

  if (saveKeyEl) {
    saveKeyEl.addEventListener('click', async () => {
      const provider = providerById(providerEl.value);
      const key = apiKeyEl.value.trim();
      if (!key || !provider) return;
      try {
        const result = await API.setKey(provider.id, key);
        provider.configured = result.configured;
        provider.key_source = result.key_source;
        apiKeyEl.value = '';
        paintKeyRow(provider);
        paintStatus(provider);
      } catch (err) {
        alert('Could not save key: ' + err.message);
      }
    });
  }

  if (testEl) {
    testEl.addEventListener('click', async () => {
      testEl.disabled = true;
      testResultEl.hidden = false;
      testResultEl.className = 'small muted';
      testResultEl.textContent = 'Testing…';
      try {
        const r = await API.testLlm();
        if (r.ok) {
          testResultEl.className = 'small test-ok';
          testResultEl.textContent = `OK — ${r.model} replied in ${r.latency_ms} ms.`;
        } else {
          testResultEl.className = 'error small';
          testResultEl.textContent = r.error;
        }
      } catch (err) {
        testResultEl.className = 'error small';
        testResultEl.textContent = err.message;
      } finally {
        testEl.disabled = false;
      }
    });
  }

  loadProviders();
  loadState();
});
