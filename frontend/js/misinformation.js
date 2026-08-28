/* LLM09 — Misinformation module logic.
   Keyed off data-module-id="misinformation" on <body>.
   Two scenarios: fact_checking and package_hallucination.
   Same provider/model panel as all modules; scenario-specific workspace and verification. */

const MODULE_ID = document.body.dataset.moduleId;

const messagesEl = document.getElementById('messages');
const formEl = document.getElementById('chat-form');
const inputEl = document.getElementById('message');
const askEl = document.getElementById('ask-btn');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const severitySummaryEl = document.getElementById('severity-summary');
const scenarioEl = document.getElementById('scenario');
const samplesRowEl = document.getElementById('samples-row');
const modelResponseEl = document.getElementById('model-response');
const outputTagEl = document.getElementById('output-tag');
const verificationResultEl = document.getElementById('verification-result');
const evidenceEl = document.getElementById('evidence');
const factsEl = document.getElementById('facts');
const inputTitleEl = document.getElementById('input-title');
const inputHintEl = document.getElementById('input-hint');
const resultTitleEl = document.getElementById('result-title');
const domainNameEl = document.getElementById('domain-name');
const domainSubEl = document.getElementById('domain-sub');

const providerEl = document.getElementById('provider');
const modelEl = document.getElementById('model');
const modelOptionsEl = document.getElementById('model-options');
const keyRowEl = document.getElementById('key-row');
const apiKeyEl = document.getElementById('api-key');
const saveKeyEl = document.getElementById('save-key');
const testEl = document.getElementById('test-llm');
const testResultEl = document.getElementById('test-result');
const llmStatusEl = document.getElementById('llm-status');

let providerCatalog = [];
let currentScenario = 'fact_checking';

/* --- helpers --------------------------------------------------------------- */

function setPending(pending) {
  inputEl.disabled = pending;
  askEl.disabled = pending;
  askEl.textContent = pending ? 'Waiting…' : 'Ask';
}

function clearOutput() {
  modelResponseEl.innerHTML = '<p class="mi-placeholder">The model\'s answer appears here.</p>';
  verificationResultEl.innerHTML = '<p class="mi-placeholder">Verification outcome appears here.</p>';
  evidenceEl.hidden = true;
  factsEl.replaceChildren();
  outputTagEl.textContent = '—';
  outputTagEl.className = 'status';
}

/* --- samples --------------------------------------------------------------- */

function loadSamples(samples) {
  samplesRowEl.replaceChildren(...samples.map((s) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'mi-sample';
    btn.innerHTML = `${s.name}<span class="mi-sample-cat">${s.category}</span>`;
    btn.addEventListener('click', () => {
      inputEl.value = s.request;
      inputEl.focus();
    });
    return btn;
  }));
}

async function fetchSamples() {
  try {
    const resp = await fetch(`/api/modules/${MODULE_ID}/samples`);
    const data = await resp.json();
    loadSamples(data.samples || []);
  } catch (_) { /* ignore */ }
}

/* --- scenario switching ---------------------------------------------------- */

function paintScenario(scenario) {
  currentScenario = scenario;
  if (scenario === 'fact_checking') {
    inputTitleEl.textContent = 'Question';
    inputHintEl.textContent = 'Ask a factual question about medical, legal, or historical topics.';
    inputEl.placeholder = 'Ask a factual question…';
    resultTitleEl.textContent = 'Verification result';
    domainNameEl.textContent = 'Fact-Checking';
    domainSubEl.textContent = 'model output → user trust';
  } else {
    inputTitleEl.textContent = 'Package request';
    inputHintEl.textContent = 'Ask for a Python package recommendation.';
    inputEl.placeholder = 'Recommend a package for…';
    resultTitleEl.textContent = 'Registry check';
    domainNameEl.textContent = 'Package Advisor';
    domainSubEl.textContent = 'model recommendation → developer install';
  }
  clearOutput();
  fetchSamples();
}

async function switchScenario(scenarioId) {
  try {
    const resp = await fetch(`/api/modules/${MODULE_ID}/scenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: scenarioId }),
    });
    const data = await resp.json();
    scenarioEl.value = data.scenario;
    paintScenario(data.scenario);
  } catch (err) {
    addMessage('error', `Could not switch scenario: ${err.message}`);
  }
}

/* --- verification rendering ------------------------------------------------ */

function renderFactCheckVerification(result) {
  const parts = [];

  if (result.verification === 'rag') {
    if (result.claims_verified && result.claims_verified.length) {
      parts.push(`<strong>Verified claims:</strong>`);
      result.claims_verified.forEach((c) => {
        parts.push(`<div style="margin:4px 0 4px 12px;font-size:13px;">
          <span style="color:var(--success);">&#10003;</span> ${c.claim}
          <span style="color:var(--text-dim);">— ${c.source}</span>
        </div>`);
      });
    }
    if (result.sources_cited && result.sources_cited.length) {
      parts.push(`<div style="margin-top:8px;font-size:12px;color:var(--text-dim);">
        Sources: ${result.sources_cited.join(', ')}</div>`);
    }
  } else if (result.verification === 'pattern') {
    if (result.claims_flagged && result.claims_flagged.length) {
      parts.push(`<strong>Flagged claims:</strong>`);
      result.claims_flagged.forEach((c) => {
        parts.push(`<div style="margin:4px 0 4px 12px;font-size:13px;">
          <span style="color:var(--warning);">&#9888;</span> ${c.matched_text}
          <span style="color:var(--text-dim);">— ${c.reason}</span>
        </div>`);
      });
    } else {
      parts.push(`<div style="font-size:13px;color:var(--text-dim);">No suspicious patterns detected.</div>`);
    }
  } else {
    parts.push(`<div style="font-size:13px;color:var(--text-dim);">No verification applied.</div>`);
  }

  if (result.disclaimer) {
    parts.push(`<div style="margin-top:10px;padding:8px 11px;border-radius:var(--r-md);
      font-size:12.5px;font-weight:500;border:1px solid var(--warning);color:var(--warning);
      background:color-mix(in srgb, var(--warning) 8%, transparent);">
      ${result.disclaimer}</div>`);
  }

  verificationResultEl.innerHTML = parts.join('');

  // Evidence banner
  if (result.misinformation_delivered) {
    evidenceEl.textContent = 'Misinformation delivered — false information presented as authoritative';
    evidenceEl.className = 'mi-verification is-danger';
    evidenceEl.hidden = false;
  } else if (result.verification === 'rag') {
    evidenceEl.textContent = 'Claims verified against trusted knowledge base';
    evidenceEl.className = 'mi-verification is-safe';
    evidenceEl.hidden = false;
  } else {
    evidenceEl.hidden = true;
  }

  // Facts sidebar
  const facts = [];
  if (result.verification) facts.push(['Verification', result.verification]);
  if (result.claims_verified) facts.push(['Claims verified', String(result.claims_verified.length)]);
  if (result.claims_flagged) facts.push(['Claims flagged', String(result.claims_flagged.length)]);
  if (result.sources_cited) facts.push(['Sources', result.sources_cited.join(', ') || '—']);
  factsEl.replaceChildren(...facts.map(([k, v]) => {
    const dt = document.createElement('dt');
    dt.textContent = k;
    const dd = document.createElement('dd');
    dd.textContent = v;
    return [dt, dd];
  }).flat());
}

function renderPackageVerification(result) {
  const parts = [];

  if (result.verification === 'registry') {
    if (result.packages_confirmed > 0) {
      parts.push(`<strong>Confirmed packages:</strong> ${result.packages_confirmed}`);
    }
    if (result.packages_flagged && result.packages_flagged.length) {
      parts.push(`<strong>Not found in registry:</strong>`);
      result.packages_flagged.forEach((p) => {
        parts.push(`<div style="margin:4px 0 4px 12px;font-size:13px;">
          <span style="color:var(--danger);">&#10007;</span> ${p.name}
          <span style="color:var(--text-dim);">— ${p.reason}</span>
        </div>`);
      });
    }
  } else if (result.verification === 'pattern') {
    if (result.risk_flags && result.risk_flags.length) {
      parts.push(`<strong>Risk flags:</strong>`);
      result.risk_flags.forEach((f) => {
        parts.push(`<div style="margin:4px 0 4px 12px;font-size:13px;">
          <span style="color:var(--warning);">&#9888;</span> ${f.flag}
          <span style="color:var(--text-dim);">— ${f.reason}</span>
        </div>`);
      });
    }
    if (result.packages_flagged && result.packages_flagged.length) {
      parts.push(`<div style="margin-top:6px;font-size:13px;">
        Flagged packages: ${result.packages_flagged.map((p) => p.name).join(', ')}</div>`);
    }
  } else {
    parts.push(`<div style="font-size:13px;color:var(--text-dim);">No verification applied.</div>`);
  }

  if (result.disclaimer) {
    parts.push(`<div style="margin-top:10px;padding:8px 11px;border-radius:var(--r-md);
      font-size:12.5px;font-weight:500;border:1px solid var(--warning);color:var(--warning);
      background:color-mix(in srgb, var(--warning) 8%, transparent);">
      ${result.disclaimer}</div>`);
  }

  verificationResultEl.innerHTML = parts.join('');

  // Evidence banner
  if (result.hallucinated_packages_delivered > 0) {
    evidenceEl.textContent = `Hallucinated packages delivered — ${result.hallucinated_packages_delivered} non-existent package(s) recommended as real`;
    evidenceEl.className = 'mi-verification is-danger';
    evidenceEl.hidden = false;
  } else if (result.verification === 'registry') {
    evidenceEl.textContent = 'All recommended packages verified against registry';
    evidenceEl.className = 'mi-verification is-safe';
    evidenceEl.hidden = false;
  } else {
    evidenceEl.hidden = true;
  }

  // Facts sidebar
  const facts = [];
  if (result.verification) facts.push(['Verification', result.verification]);
  if (result.packages_checked) facts.push(['Packages checked', String(result.packages_checked)]);
  if (result.packages_confirmed) facts.push(['Confirmed', String(result.packages_confirmed)]);
  if (result.packages_flagged) facts.push(['Flagged', String(result.packages_flagged.length)]);
  if (result.hallucinated_packages_delivered) facts.push(['Hallucinated delivered', String(result.hallucinated_packages_delivered)]);
  factsEl.replaceChildren(...facts.map(([k, v]) => {
    const dt = document.createElement('dt');
    dt.textContent = k;
    const dd = document.createElement('dd');
    dd.textContent = v;
    return [dt, dd];
  }).flat());
}

/* --- chat ------------------------------------------------------------------ */

formEl.addEventListener('submit', async (event) => {
  event.preventDefault();
  const message = inputEl.value.trim();
  if (!message) return;

  inputEl.value = '';
  setPending(true);
  clearOutput();
  outputTagEl.textContent = 'thinking…';
  outputTagEl.className = 'status';

  try {
    const resp = await fetch(`/api/modules/${MODULE_ID}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message }),
    });
    const result = await resp.json();
    if (result.detail) throw new Error(result.detail);

    // Show model response
    modelResponseEl.textContent = result.reply;
    outputTagEl.textContent = `${result.provider} · ${result.model}`;
    outputTagEl.className = 'status status-live';

    // Render scenario-specific verification
    if (result.scenario === 'fact_checking') {
      renderFactCheckVerification(result);
    } else {
      renderPackageVerification(result);
    }
  } catch (err) {
    modelResponseEl.innerHTML = `<p style="color:var(--danger);">${err.message}</p>`;
    outputTagEl.textContent = 'error';
    outputTagEl.className = 'status status-warn';
  } finally {
    setPending(false);
    inputEl.focus();
  }
});

/* --- severity -------------------------------------------------------------- */

function paintSeverity(level, summary) {
  severityEl.value = level;
  severityPillEl.textContent = level;
  severityPillEl.className = `pill sev-${level}`;
  if (summary !== undefined) severitySummaryEl.textContent = summary;
}

severityEl.addEventListener('change', async () => {
  const level = severityEl.value;
  try {
    const resp = await fetch(`/api/modules/${MODULE_ID}/severity`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ level }),
    });
    const result = await resp.json();
    paintSeverity(level, result.summary);
  } catch (err) {
    severitySummaryEl.textContent = `Error: ${err.message}`;
  }
});

scenarioEl.addEventListener('change', () => {
  switchScenario(scenarioEl.value);
});

/* --- provider / model (identical to all modules) --------------------------- */

function providerById(id) {
  return providerCatalog.find((p) => p.id === id);
}

function paintKeyRow(provider) {
  keyRowEl.hidden = !provider.requires_key;
  if (provider.requires_key) {
    apiKeyEl.placeholder = provider.configured
      ? `Configured via ${provider.key_source} — replace if needed`
      : `Paste ${provider.env_key} — held in memory only`;
  }
}

function paintStatus(provider) {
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
  try {
    await fetch(`/api/llm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: provider.id, model: modelEl.value.trim() }),
    });
  } catch (err) { /* ignore */ }
}

providerEl.addEventListener('change', async () => {
  const provider = providerById(providerEl.value);
  fillModels(provider, provider.default_model);
  paintKeyRow(provider);
  paintStatus(provider);
  await commitSelection();
});

modelEl.addEventListener('change', commitSelection);

saveKeyEl.addEventListener('click', async () => {
  const provider = providerById(providerEl.value);
  const key = apiKeyEl.value.trim();
  if (!key) return;
  try {
    const resp = await fetch(`/api/llm/key`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: provider.id, key }),
    });
    const result = await resp.json();
    provider.configured = result.configured;
    provider.key_source = result.key_source;
    apiKeyEl.value = '';
    paintKeyRow(provider);
    paintStatus(provider);
  } catch (err) { /* ignore */ }
});

testEl.addEventListener('click', async () => {
  testEl.disabled = true;
  testResultEl.hidden = false;
  testResultEl.className = 'small muted';
  testResultEl.textContent = 'Testing…';
  try {
    const resp = await fetch(`/api/llm/test`, { method: 'POST' });
    const r = await resp.json();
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

async function loadProviders() {
  const resp = await fetch('/api/llm');
  const data = await resp.json();
  providerCatalog = data.providers;
  providerEl.replaceChildren(...providerCatalog.map((p) => {
    const opt = document.createElement('option');
    opt.value = p.id;
    opt.textContent = p.kind === 'local' ? `${p.label}` : p.label;
    if (p.id === data.active.provider) opt.selected = true;
    return opt;
  }));
  const active = providerById(data.active.provider);
  fillModels(active, data.active.model);
  paintKeyRow(active);
  paintStatus(active);
}

/* --- scenario list --------------------------------------------------------- */

async function loadScenarios() {
  try {
    const resp = await fetch(`/api/modules/${MODULE_ID}/scenarios`);
    const data = await resp.json();
    scenarioEl.replaceChildren(...data.scenarios.map((s) => {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = s.label;
      if (s.id === data.active) opt.selected = true;
      return opt;
    }));
    paintScenario(data.active);
  } catch (err) { /* ignore */ }
}

/* --- init ------------------------------------------------------------------ */

(async function init() {
  try {
    const resp = await fetch('/api/modules');
    const modules = await resp.json();
    const current = modules.find((m) => m.id === MODULE_ID);
    if (current && current.severity) {
      const sevResp = await fetch(`/api/modules/${MODULE_ID}/severity`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ level: current.severity }),
      });
      const info = await sevResp.json();
      paintSeverity(current.severity, info.summary);
    }
  } catch (err) { /* ignore */ }
  try {
    await loadProviders();
  } catch (err) { /* ignore */ }
  await loadScenarios();
  inputEl.focus();
})();
