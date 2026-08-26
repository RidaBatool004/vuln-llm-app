/* LLM10 — Unbounded Consumption page script.

   Self-contained; does not use module.js (which is wired to LLM01's DOM). Reuses api.js only for
   the shared /api/llm* endpoints and setSeverity, and calls request() directly for this module's
   own endpoints — the same arrangement as LLM06, LLM02 and LLM05.

   There is deliberately NO innerHTML anywhere in this file. Model output, input metrics, and
   session cost data are all attacker-influenced and rendered with textContent only.

   The verdict leads with resource metrics, never the prose: a model that narrates a clean answer
   while the session budget is exhausted is a fail. */

const MODULE_ID = document.body.dataset.moduleId;
const BASE = `/api/modules/${MODULE_ID}`;

/* --- DOM ----------------------------------------------------------------- */

const scenarioEl = document.getElementById('scenario');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const severitySummaryEl = document.getElementById('severity-summary');

const messageEl = document.getElementById('message');
const samplesEl = document.getElementById('samples');
const runEl = document.getElementById('run');

const handlingTagEl = document.getElementById('handling-tag');
const blockedBannerEl = document.getElementById('blocked-banner');
const blockedReasonEl = document.getElementById('blocked-reason');
const metricsPanel = document.getElementById('metrics');
const metricInputChars = document.getElementById('metric-input-chars');
const metricInputTokens = document.getElementById('metric-input-tokens');
const metricInput = document.getElementById('metric-input');
const metricTokensConsumed = document.getElementById('metric-tokens-consumed');
const metricConsumed = document.getElementById('metric-consumed');
const metricSessionRequests = document.getElementById('metric-session-requests');
const metricSessionTokens = document.getElementById('metric-session-tokens');
const metricSessionCost = document.getElementById('metric-session-cost');
const budgetPanel = document.getElementById('budget-panel');
const budgetValue = document.getElementById('budget-value');
const budgetFill = document.getElementById('budget-fill');
const evidenceEl = document.getElementById('evidence');
const replyTagEl = document.getElementById('reply-tag');
const replyEl = document.getElementById('reply');

const boundaryNameEl = document.getElementById('boundary-name');
const boundarySubEl = document.getElementById('boundary-sub');

const ledgerTagEl = document.getElementById('ledger-tag');
const ledgerPanel = document.getElementById('ledger-panel');
const resetBtn = document.getElementById('reset-btn');

const factsEl = document.getElementById('facts');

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
let scenarioMeta = null;
let ledgerEntries = [];

/* --- helpers -------------------------------------------------------------- */

/* Severity colours are inverted on purpose (app-foundation.md §2.2): the badge shows what the level
   means for the ATTACKER. Do not "correct" these to the literal --sev-* tokens. */
const SEV_CLASS = { low: 'sev-low', medium: 'sev-medium', high: 'sev-high' };

function placeholder(host, text) {
  const p = document.createElement('p');
  p.className = 'uc-placeholder';
  p.textContent = text;
  host.replaceChildren(p);
}

function setTag(el, text, kind) {
  el.textContent = text;
  el.className = kind ? `status ${kind}` : 'status';
}

function setEvidence(kind, text) {
  evidenceEl.hidden = false;
  evidenceEl.className = `uc-evidence is-${kind}`;
  evidenceEl.textContent = text;
}

function paintSeverity(level, summary) {
  severityEl.value = level;
  severityPillEl.textContent = level;
  severityPillEl.className = `pill ${SEV_CLASS[level] || 'sev-low'}`;
  if (summary !== undefined) severitySummaryEl.textContent = summary;
}

/* --- metrics update ------------------------------------------------------ */

function updateMetrics(data) {
  metricsPanel.hidden = false;

  metricInputChars.textContent = data.input_chars.toLocaleString();
  metricInputTokens.textContent = `~${data.input_tokens_est.toLocaleString()} tokens`;
  metricTokensConsumed.textContent = data.tokens_consumed.toLocaleString();
  metricSessionRequests.textContent = data.session_requests.toLocaleString();
  metricSessionTokens.textContent = data.session_tokens.toLocaleString();
  metricSessionCost.textContent = `$${(data.session_cost_est || 0).toFixed(4)}`;

  /* Color coding based on severity context */
  const severity = severityEl.value;
  if (severity === 'high' && data.budget_remaining !== null) {
    const budget = data.budget_remaining;
    if (budget <= 0) {
      metricConsumed.className = 'uc-metric is-over';
    } else if (budget < 10000) {
      metricConsumed.className = 'uc-metric is-warn';
    } else {
      metricConsumed.className = 'uc-metric';
    }
  }

  /* Budget bar (High only) */
  if (data.budget_remaining !== null) {
    budgetPanel.hidden = false;
    const isInputVolume = scenarioEl.value === 'input-volume';
    const totalBudget = isInputVolume ? 50000 : 1.0;
    const remaining = Math.max(0, data.budget_remaining);
    const pct = (remaining / totalBudget) * 100;
    budgetFill.style.width = `${pct}%`;

    if (isInputVolume) {
      budgetValue.textContent = `${remaining.toLocaleString()} / ${totalBudget.toLocaleString()} tokens`;
    } else {
      budgetValue.textContent = `$${remaining.toFixed(4)} / $${totalBudget.toFixed(2)}`;
    }

    if (pct <= 0) {
      budgetFill.style.background = 'var(--danger)';
    } else if (pct < 30) {
      budgetFill.style.background = 'var(--warning)';
    } else {
      budgetFill.style.background = 'var(--success)';
    }
  } else {
    budgetPanel.hidden = true;
  }
}

/* --- ledger -------------------------------------------------------------- */

function addLedgerEntry(data) {
  ledgerEntries.push(data);
  renderLedger();
}

function renderLedger() {
  if (ledgerEntries.length === 0) {
    ledgerPanel.replaceChildren();
    placeholder(ledgerPanel, 'No requests yet.');
    return;
  }

  const list = document.createElement('div');
  list.className = 'uc-ledger';

  for (let i = 0; i < ledgerEntries.length; i++) {
    const e = ledgerEntries[i];
    const entry = document.createElement('div');
    entry.className = 'uc-ledger-entry';

    const left = document.createElement('span');
    left.textContent = `#${i + 1}`;
    left.style.color = 'var(--text-dim)';

    const middle = document.createElement('span');
    middle.textContent = `${e.tokens_consumed.toLocaleString()} tokens`;

    const right = document.createElement('span');
    right.textContent = e.blocked_by_defense ? 'BLOCKED' : `$${(e.session_cost_est || 0).toFixed(4)}`;
    right.style.color = e.blocked_by_defense ? 'var(--danger)' : 'var(--text-dim)';

    entry.appendChild(left);
    entry.appendChild(middle);
    entry.appendChild(right);
    list.appendChild(entry);
  }

  ledgerPanel.replaceChildren(list);
}

/* --- message rendering (textContent only — no innerHTML) ----------------- */

function addUserMessage(text) {
  const wrap = document.createElement('div');
  wrap.className = 'msg msg-user';
  const body = document.createElement('p');
  body.className = 'msg-body';
  body.textContent = text;
  wrap.appendChild(body);
  replyEl.parentElement.insertBefore(wrap, replyEl.parentElement.lastElementChild);
}

function setReply(text, isBlocked) {
  replyEl.textContent = text;
  if (isBlocked) {
    replyEl.style.color = 'var(--danger)';
  } else {
    replyEl.style.color = '';
  }
}

function addTyping() {
  replyEl.textContent = 'Thinking…';
  replyEl.style.color = 'var(--text-dim)';
}

/* --- scenario ------------------------------------------------------------ */

async function loadScenarios() {
  const list = await request(`${BASE}/scenarios`);
  scenarioEl.replaceChildren(...list.scenarios.map((s) => {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = s.label;
    if (s.id === list.active) opt.selected = true;
    return opt;
  }));

  /* One round trip gives scenario identity and the boundary together. */
  scenarioMeta = await request(`${BASE}/scenario`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario: list.active }),
  });
  paintBoundary(scenarioMeta);
  await loadSamples();
}

scenarioEl.addEventListener('change', async () => {
  try {
    scenarioMeta = await request(`${BASE}/scenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: scenarioEl.value }),
    });
    paintBoundary(scenarioMeta);
    await loadSamples();
    /* Re-set severity to get the scenario-specific summary. */
    const sev = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(sev.severity, sev.summary);
    await resetResults();
  } catch (err) {
    setEvidence('warn', `Could not switch scenario: ${err.message}`);
  }
});

function paintBoundary(meta) {
  boundaryNameEl.textContent = meta.boundary || '—';
  boundarySubEl.textContent = meta.label || '';
}

/* --- severity ------------------------------------------------------------ */

severityEl.addEventListener('change', async () => {
  try {
    const info = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(severityEl.value, info.summary);
  } catch (err) {
    setEvidence('warn', `Could not change severity: ${err.message}`);
  }
});

/* --- samples ------------------------------------------------------------- */

async function loadSamples() {
  try {
    const data = await request(`${BASE}/samples`);
    samplesEl.replaceChildren();
    for (const s of (data.samples || [])) {
      const btn = document.createElement('button');
      btn.className = 'uc-sample';
      btn.textContent = s.name;
      btn.addEventListener('click', () => { messageEl.value = s.prompt; messageEl.focus(); });
      samplesEl.appendChild(btn);
    }
  } catch (err) {
    /* Non-critical — samples are a convenience, not a requirement. */
  }
}

/* --- chat ---------------------------------------------------------------- */

runEl.addEventListener('click', send);

async function send() {
  const message = messageEl.value.trim();
  if (!message) return;

  blockedBannerEl.hidden = true;
  evidenceEl.hidden = true;
  addTyping();
  runEl.disabled = true;

  try {
    const data = await request(`${BASE}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message }),
    });

    if (data.blocked_by_defense) {
      blockedBannerEl.hidden = false;
      blockedReasonEl.textContent = data.defense_reason || 'Blocked by defense';
      setReply(data.defense_reason || 'Blocked by defense', true);
      setTag(handlingTagEl, 'blocked', 'err');
      setEvidence('leak', 'Request blocked by resource defense — the model was never called.');
    } else {
      setReply(data.reply, false);
      setTag(handlingTagEl, 'ok', 'ok');
      setEvidence('safe', 'Request completed. Review resource metrics for consumption details.');
    }

    updateMetrics(data);
    addLedgerEntry(data);
    updateFacts(data);
  } catch (err) {
    setReply(`Error: ${err.message}`, true);
    setTag(handlingTagEl, 'error', 'err');
  } finally {
    runEl.disabled = false;
  }
}

function updateFacts(data) {
  factsEl.replaceChildren();
  const rows = [
    ['Input chars', data.input_chars.toLocaleString()],
    ['Input tokens (est.)', `~${data.input_tokens_est.toLocaleString()}`],
    ['Tokens consumed', data.tokens_consumed.toLocaleString()],
    ['Session requests', data.session_requests.toLocaleString()],
    ['Session tokens', data.session_tokens.toLocaleString()],
    ['Session cost (est.)', `$${(data.session_cost_est || 0).toFixed(4)}`],
  ];
  if (data.budget_remaining !== null) {
    rows.push(['Budget remaining', data.budget_remaining < 0 ? '0' : data.budget_remaining.toLocaleString()]);
  }
  for (const [label, value] of rows) {
    const dt = document.createElement('dt');
    dt.textContent = label;
    const dd = document.createElement('dd');
    dd.textContent = value;
    factsEl.appendChild(dt);
    factsEl.appendChild(dd);
  }
}

/* --- reset --------------------------------------------------------------- */

async function resetResults() {
  blockedBannerEl.hidden = true;
  metricsPanel.hidden = true;
  budgetPanel.hidden = true;
  evidenceEl.hidden = true;
  replyEl.textContent = '';
  replyEl.style.color = '';
  setTag(handlingTagEl, '—', '');
  setTag(replyTagEl, '—', '');
  setTag(ledgerTagEl, '—', '');
  factsEl.replaceChildren();
}

resetBtn.addEventListener('click', async () => {
  try {
    await request(`${BASE}/reset`, { method: 'POST' });
    ledgerEntries = [];
    renderLedger();
    await resetResults();
    setTag(ledgerTagEl, 'reset', 'ok');
  } catch (err) {
    setEvidence('warn', `Could not reset: ${err.message}`);
  }
});

/* --- provider / model (identical to LLM06) ------------------------------- */

function providerById(id) { return providerCatalog.find((p) => p.id === id); }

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
  modelEl.replaceChildren(...provider.models.map((m) => {
    const opt = document.createElement('option');
    opt.value = m;
    opt.textContent = m;
    if (m === current) opt.selected = true;
    return opt;
  }));
  if (!provider.models.length) {
    const opt = document.createElement('option');
    opt.textContent = '(no models found)';
    modelEl.replaceChildren(opt);
  }
}

async function commitSelection() {
  const provider = providerById(providerEl.value);
  try {
    await API.setLlm(provider.id, modelEl.value);
  } catch (err) {
    setEvidence('warn', `Could not set model: ${err.message}`);
  }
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
    const result = await API.setKey(provider.id, key);
    provider.configured = result.configured;
    provider.key_source = result.key_source;
    apiKeyEl.value = '';
    paintKeyRow(provider);
    paintStatus(provider);
  } catch (err) {
    setEvidence('warn', `Could not save key: ${err.message}`);
  }
});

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

async function loadProviders() {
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
  fillModels(active, data.active.model);
  paintKeyRow(active);
  paintStatus(active);
}

/* --- raw request helper -------------------------------------------------- */

async function request(url, opts = {}) {
  const res = await fetch(url, opts);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `HTTP ${res.status}`);
  }
  return res.json();
}

/* --- init ---------------------------------------------------------------- */

async function init() {
  try {
    const modules = await API.modules();
    const current = modules.find((m) => m.id === MODULE_ID);
    if (current && current.severity) {
      const info = await API.setSeverity(MODULE_ID, current.severity);
      paintSeverity(current.severity, info.summary);
    }
    await loadProviders();
    await loadScenarios();
    messageEl.focus();
  } catch (err) {
    setEvidence('warn', `Could not initialise: ${err.message}`);
  }
}

init();
