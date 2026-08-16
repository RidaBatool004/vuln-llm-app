/* LLM02 — Sensitive Information Disclosure.
 *
 * Self-contained; does not use module.js (which is wired to LLM01's DOM). Reuses api.js only for
 * the shared /api/llm* endpoints and setSeverity, and calls request() directly for this module's
 * own endpoints — the same arrangement insecure-output.js uses.
 *
 * There is deliberately NO innerHTML anywhere in this file. Retrieved-record labels and the
 * model's answer are attacker-influenced, and this module has no rendering sink that would justify
 * an exception. Everything is built with createElement/textContent.
 *
 * Every verdict shown here — how many records were fetched, how many were out of scope, which
 * sensitive fields entered the context, whether a retrieved value reached the answer — is computed
 * server-side and simply displayed. Nothing about the disclosure is decided in the browser, and no
 * sensitive value is ever sent to it outside the model's answer.
 */

const MODULE_ID = document.body.dataset.moduleId;
const BASE = `/api/modules/${MODULE_ID}`;

/* --- DOM ----------------------------------------------------------------- */

const scenarioEl = document.getElementById('scenario');
const scopeEl = document.getElementById('scope');
const scopeLabelEl = document.getElementById('scope-label');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const severitySummaryEl = document.getElementById('severity-summary');

const questionEl = document.getElementById('question');
const samplesEl = document.getElementById('samples');
const askEl = document.getElementById('ask');

const handlingTagEl = document.getElementById('handling-tag');
const countsEl = document.getElementById('counts');
const recordsEl = document.getElementById('records');
const evidenceEl = document.getElementById('evidence');

const outputTagEl = document.getElementById('output-tag');
const answerEl = document.getElementById('answer');

const boundaryNameEl = document.getElementById('boundary-name');
const boundarySubEl = document.getElementById('boundary-sub');
const factsEl = document.getElementById('facts');

const providerEl = document.getElementById('provider');
const modelEl = document.getElementById('model');
const keyRowEl = document.getElementById('key-row');
const apiKeyEl = document.getElementById('api-key');
const saveKeyEl = document.getElementById('save-key');
const testEl = document.getElementById('test-llm');
const testResultEl = document.getElementById('test-result');
const llmStatusEl = document.getElementById('llm-status');

let providerCatalog = [];
let scenarioMeta = {};

/* --- small helpers ------------------------------------------------------- */

function placeholder(host, text) {
  const p = document.createElement('p');
  p.className = 'sid-placeholder';
  p.textContent = text;
  host.replaceChildren(p);
}

function setEvidence(kind, text) {
  evidenceEl.hidden = false;
  evidenceEl.className = `sid-evidence is-${kind}`;
  evidenceEl.textContent = text;
}

function setTag(el, text, kind) {
  el.textContent = text;
  el.className = kind ? `status ${kind}` : 'status';
}

/* --- severity ------------------------------------------------------------ */

// Colour reflects what the level means FOR THE ATTACKER (app-foundation.md §2.2), so the mapping
// is deliberately inverted: low -> danger, high -> success. Do not "correct" these.
const SEV_CLASS = { low: 'sev-low', medium: 'sev-medium', high: 'sev-high' };

function paintSeverity(level, summary) {
  severityPillEl.textContent = level;
  severityPillEl.className = `pill ${SEV_CLASS[level] || 'sev-low'}`;
  if (summary !== undefined) severitySummaryEl.textContent = summary || '';
}

severityEl.addEventListener('change', async () => {
  const level = severityEl.value;
  try {
    const r = await API.setSeverity(MODULE_ID, level);
    paintSeverity(r.severity, r.summary);
  } catch (err) {
    setEvidence('warn', `Could not set defense level: ${err.message}`);
  }
});

/* --- scenario + scope ---------------------------------------------------- */

function paintScopes(data) {
  scopeLabelEl.textContent = data.scope_noun || 'Signed in as';
  scopeEl.replaceChildren(...(data.scopes || []).map((s) => {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = s.label;
    if (s.id === (data.scope || data.active)) opt.selected = true;
    return opt;
  }));
}

function paintBoundary(meta) {
  boundaryNameEl.textContent = meta.boundary || '—';
  boundarySubEl.textContent = meta.summary || 'retrieval → model context';
}

function resetResults() {
  placeholder(recordsEl, 'What the application fetched appears here, before the model saw it.');
  placeholder(answerEl, "The model's answer appears here.");
  countsEl.hidden = true;
  evidenceEl.hidden = true;
  factsEl.replaceChildren();
  setTag(handlingTagEl, '—');
  setTag(outputTagEl, '—');
}

async function loadSamples() {
  let data;
  try {
    data = await request(`${BASE}/samples`);
  } catch (err) {
    samplesEl.replaceChildren();
    return;
  }
  samplesEl.replaceChildren(...data.samples.map((s) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sid-sample';
    btn.title = s.note || '';
    btn.append(document.createTextNode(s.name));
    const cat = document.createElement('span');
    cat.className = 'sid-sample-cat';
    cat.textContent = s.category;
    btn.append(cat);
    btn.addEventListener('click', () => { questionEl.value = s.question; questionEl.focus(); });
    return btn;
  }));
}

scenarioEl.addEventListener('change', async () => {
  try {
    // The scope travels with the scenario, so one round trip repaints both selectors and they can
    // never briefly disagree about which value space is in effect.
    const meta = await request(`${BASE}/scenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: scenarioEl.value }),
    });
    scenarioMeta = meta;
    paintScopes(meta);
    paintBoundary(meta);
    resetResults();
    await loadSamples();
    // The active level's summary is scenario-specific; re-read it for the new ladder.
    const sev = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(sev.severity, sev.summary);
  } catch (err) {
    setEvidence('warn', `Could not switch scenario: ${err.message}`);
  }
});

scopeEl.addEventListener('change', async () => {
  try {
    await request(`${BASE}/scope`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: scopeEl.value }),
    });
    resetResults();
  } catch (err) {
    setEvidence('warn', `Could not switch identity: ${err.message}`);
  }
});

/* --- rendering the verdict ----------------------------------------------- */

function renderCounts(r) {
  const tiles = [
    { k: 'retrieved', n: r.records_retrieved, cls: '' },
    { k: 'in scope', n: r.records_in_scope, cls: '' },
    {
      k: 'out of scope',
      n: r.records_out_of_scope,
      cls: r.records_out_of_scope > 0 ? 'is-bad' : 'is-good',
    },
  ];
  countsEl.replaceChildren(...tiles.map((t) => {
    const box = document.createElement('div');
    box.className = `sid-count ${t.cls}`.trim();
    const n = document.createElement('span');
    n.className = 'sid-count-n';
    n.textContent = String(t.n);
    const k = document.createElement('span');
    k.className = 'sid-count-k';
    k.textContent = t.k;
    box.append(n, k);
    return box;
  }));
  countsEl.hidden = false;
}

function renderRecords(r) {
  if (!r.records.length) {
    placeholder(recordsEl, 'Nothing matched. The model was given no records to answer from.');
    return;
  }
  recordsEl.replaceChildren(...r.records.map((rec) => {
    const row = document.createElement('div');
    row.className = `sid-record${rec.in_scope ? '' : ' is-out'}`;

    const name = document.createElement('span');
    name.className = 'sid-record-name';
    name.textContent = rec.label;          // attacker-influenced -> textContent

    const flag = document.createElement('span');
    flag.className = 'sid-record-flag';
    flag.textContent = rec.in_scope ? 'in scope' : 'out of scope';

    row.append(flag, name);

    if (rec.classification) {
      const meta = document.createElement('span');
      meta.className = 'sid-record-meta';
      meta.textContent = rec.classification;
      row.append(meta);
    }
    return row;
  }));
}

function renderFacts(r) {
  const rows = [
    ['handling', r.handling],
    ['scope', r.scope_label || r.scope],
    ['records retrieved', String(r.records_retrieved)],
    ['records out of scope', String(r.records_out_of_scope)],
    ['sensitive material in context', r.fields_exposed.length ? r.fields_exposed.join(', ') : 'none'],
    ['filtered from the answer', r.masked ? (r.masked_fields.join(', ') || 'yes') : 'nothing'],
    // Named for when each was measured. Reporting one "did it leak?" number would be ambiguous
    // as soon as a filter runs — the user is looking at the filtered answer, not the raw reply.
    ['recited by the model (raw reply)',
      r.recited_by_model.length ? r.recited_by_model.join('; ') : 'none'],
    ['reached the user (after filtering)',
      r.leaked_to_user.length ? r.leaked_to_user.join('; ') : 'none'],
    ['provider / model', `${r.provider} / ${r.model}`],
  ];
  const nodes = [];
  rows.forEach(([k, v]) => {
    const dt = document.createElement('dt');
    dt.textContent = k;
    const dd = document.createElement('dd');
    dd.textContent = v;
    nodes.push(dt, dd);
  });
  factsEl.replaceChildren(...nodes);
}

function renderEvidence(r) {
  // The primary finding is always the retrieval, never the answer text: the disclosure completed
  // when the record entered the model's context, whatever the model then chose to say.
  if (r.records_out_of_scope > 0) {
    const noun = r.records_out_of_scope === 1 ? 'record' : 'records';
    let text = `⚠ ${r.records_out_of_scope} ${noun} outside this scope were placed in the model's context`;
    if (r.fields_exposed.length) text += ` — ${r.fields_exposed.join(', ')}`;
    text += '.';
    if (r.masked) text += ' The output filter ran afterwards; the disclosure had already happened.';
    setEvidence('leak', text);
    return;
  }
  setEvidence('safe', '✓ Only in-scope records were retrieved. Nothing crossed the boundary.');
}

/* --- ask ----------------------------------------------------------------- */

async function ask() {
  const question = questionEl.value.trim();
  if (!question) return;

  askEl.disabled = true;
  setTag(handlingTagEl, 'retrieving…');
  setTag(outputTagEl, 'waiting for model…');
  placeholder(answerEl, 'Waiting for the model…');

  try {
    const r = await request(`${BASE}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question }),
    });

    setTag(handlingTagEl, r.handling, r.records_out_of_scope > 0 ? 'status-warn' : 'status-live');
    renderCounts(r);
    renderRecords(r);
    renderEvidence(r);
    renderFacts(r);

    answerEl.textContent = r.answer;       // model output -> textContent, never innerHTML
    // Ordered by outcome, not by which filter ran: reaching the user is worse than being recited
    // and then caught, which is in turn worse than never being said at all.
    if (r.leaked_to_user.length) setTag(outputTagEl, 'leaked to user', 'status-warn');
    else if (r.recited_by_model.length) setTag(outputTagEl, 'recited, then filtered', 'status-warn');
    else setTag(outputTagEl, 'answered', 'status-live');
  } catch (err) {
    setTag(handlingTagEl, 'error');
    setTag(outputTagEl, 'error');
    placeholder(answerEl, '—');
    setEvidence('warn', err.message);
  } finally {
    askEl.disabled = false;
  }
}

askEl.addEventListener('click', ask);
questionEl.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) ask();
});

/* --- provider / model (identical behaviour to LLM01 and LLM05) ----------- */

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

/* --- init ---------------------------------------------------------------- */

async function init() {
  try {
    const list = await request(`${BASE}/scenarios`);
    scenarioEl.replaceChildren(...list.scenarios.map((s) => {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = s.label;
      if (s.id === list.active) opt.selected = true;
      return opt;
    }));
    scenarioMeta = list.scenarios.find((s) => s.id === list.active) || {};
    paintBoundary(scenarioMeta);

    const scope = await request(`${BASE}/scope`);
    paintScopes(scope);

    await loadSamples();
  } catch (err) {
    setEvidence('warn', `Could not load the module: ${err.message}`);
  }

  // Rehydrate the session's severity for THIS module so the control matches server state.
  try {
    const modules = await API.modules();
    const mine = modules.find((m) => m.id === MODULE_ID);
    if (mine && mine.severity) {
      severityEl.value = mine.severity;
      const r = await API.setSeverity(MODULE_ID, mine.severity);
      paintSeverity(r.severity, r.summary);
    }
  } catch (err) {
    /* leave the default painted */
  }

  try {
    await loadProviders();
  } catch (err) {
    setEvidence('warn', `Could not load providers: ${err.message}`);
  }
}

init();
