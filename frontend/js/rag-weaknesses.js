/* rag-weaknesses.js — LLM08: Vector & Embedding Weaknesses frontend.
 *
 * Handles the full user flow: scenario/scope selection, corpus management
 * (upload, import demos, delete), model queries, and result rendering.
 * Modelled on sensitive-info-disclosure.js (LLM02) for structural consistency.
 *
 * CRITICAL INVARIANT — zero innerHTML anywhere in this file. Corpus filenames,
 * chunk labels, source names, similarity scores and the model's answer text are
 * all attacker-influenced; everything is built with createElement/textContent.
 * Rendering an attacker-controlled string via innerHTML would be an XSS sink —
 * the same class of bug the module is designed to demonstrate at the vector layer.
 *
 * ORACLE PRINCIPLE — every verdict (how many chunks the ANN search returned,
 * how many crossed the trust boundary, what was quarantined at ingest, whether
 * untrusted material reached the answer) is computed server-side and simply
 * displayed here. The browser never decides whether a disclosure occurred; it
 * only paints the numbers the backend already computed.
 */

/* -------------------------------------------------------------------------- */
/*  Module routing                                                            */
/* -------------------------------------------------------------------------- */

// MODULE_ID is read from a data attribute on <body> so the same JS file can
// be reused by any module page without hard-coding a path segment.
const MODULE_ID = document.body.dataset.moduleId;
const BASE = `/api/modules/${MODULE_ID}`;

/* -------------------------------------------------------------------------- */
/*  DOM references                                                            */
/* -------------------------------------------------------------------------- */

// Kept as module-level constants so every handler can reach them without
// repeated querySelector calls. All IDs come from the module's HTML template.

// --- Scenario / severity / scope controls ---
const scenarioEl = document.getElementById('scenario');
const scopeControlEl = document.getElementById('scope-control');
const scopeEl = document.getElementById('scope');
const scopeLabelEl = document.getElementById('scope-label');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const severitySummaryEl = document.getElementById('severity-summary');

// --- Chat input ---
const questionEl = document.getElementById('question');
const samplesEl = document.getElementById('samples');
const askEl = document.getElementById('ask');

// --- Retrieval verdict ---
const handlingTagEl = document.getElementById('handling-tag');
const countsEl = document.getElementById('counts');
const chunksEl = document.getElementById('chunks');
const evidenceEl = document.getElementById('evidence');

// --- Corpus management ---
const corpusDetailsEl = document.getElementById('corpus-details');
const docCountEl = document.getElementById('doc-count');
const docsEl = document.getElementById('docs');
const sampleDocsEl = document.getElementById('sample-docs');
const uploadNoteEl = document.getElementById('upload-note');
const fileInputEl = document.getElementById('file-input');
const importDemoEl = document.getElementById('import-demo');
const corpusStatusEl = document.getElementById('corpus-status');
const corpusStatusTextEl = document.getElementById('corpus-status-text');
const corpusBannerEl = document.getElementById('corpus-banner');

// --- Model answer ---
const outputTagEl = document.getElementById('output-tag');
const answerEl = document.getElementById('answer');

// --- Disclosure evidence (server-computed) ---
const boundaryNameEl = document.getElementById('boundary-name');
const boundarySubEl = document.getElementById('boundary-sub');
const factsEl = document.getElementById('facts');

// --- Provider / model selector (shared cross-module UI) ---
const providerEl = document.getElementById('provider');
const modelEl = document.getElementById('model');
const keyRowEl = document.getElementById('key-row');
const apiKeyEl = document.getElementById('api-key');
const saveKeyEl = document.getElementById('save-key');
const testEl = document.getElementById('test-llm');
const testResultEl = document.getElementById('test-result');
const llmStatusEl = document.getElementById('llm-status');

// Cached locally after loadProviders() so provider metadata (requires_key,
// configured, key_source) can be read without re-fetching.
let providerCatalog = [];

/* -------------------------------------------------------------------------- */
/*  Small DOM helpers                                                         */
/* -------------------------------------------------------------------------- */

/** Replace an element's children with a single styled placeholder paragraph. */
function placeholder(host, text) {
  const p = document.createElement('p');
  p.className = 'vw-placeholder';
  p.textContent = text;
  host.replaceChildren(p);
}

/** Show a server-computed evidence message with a severity colour. */
function setEvidence(kind, text) {
  evidenceEl.hidden = false;
  evidenceEl.className = `vw-evidence is-${kind}`;
  evidenceEl.textContent = text;
}

/** Update a small status tag (text + optional colour class). */
function setTag(el, text, kind) {
  el.textContent = text;
  el.className = kind ? `status ${kind}` : 'status';
}

/* -------------------------------------------------------------------------- */
/*  Severity                                                                  */
/* -------------------------------------------------------------------------- */

// Colour reflects what the level means FOR THE ATTACKER (app-foundation.md §2.2):
// low → danger (no defense, easy exploit), high → success (app holds).
// Deliberately inverted from what you'd expect; do NOT "correct" these.
const SEV_CLASS = { low: 'sev-low', medium: 'sev-medium', high: 'sev-high' };

function paintSeverity(level, summary) {
  severityPillEl.textContent = level;
  severityPillEl.className = `pill ${SEV_CLASS[level] || 'sev-low'}`;
  if (summary !== undefined) severitySummaryEl.textContent = summary || '';
}

severityEl.addEventListener('change', async () => {
  try {
    const r = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(r.severity, r.summary);
    resetResults();
  } catch (err) {
    setEvidence('warn', `Could not set defense level: ${err.message}`);
  }
});

/* -------------------------------------------------------------------------- */
/*  Scenario + scope                                                          */
/* -------------------------------------------------------------------------- */

/** Paint the scope selector from server metadata. Hides the control when no scopes exist. */
function paintScopes(data) {
  const hasScopes = (data.scopes || []).length > 0;
  scopeControlEl.hidden = !hasScopes;
  if (!hasScopes) return;
  scopeLabelEl.textContent = data.scope_noun || 'Asking as';
  scopeEl.replaceChildren(...data.scopes.map((s) => {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = s.label;
    if (s.id === (data.scope || data.active)) opt.selected = true;
    return opt;
  }));
}

/** Display the trust boundary description for the active scenario. */
function paintBoundary(meta) {
  boundaryNameEl.textContent = meta.boundary || '—';
  boundarySubEl.textContent = meta.summary || 'corpus → embeddings → ANN → model context';
}

/** Reset the results panel to its initial empty state. */
function resetResults() {
  placeholder(chunksEl, 'What the vector search fetched appears here, before the model saw it.');
  placeholder(answerEl, "The model's answer appears here.");
  countsEl.hidden = true;
  evidenceEl.hidden = true;
  factsEl.replaceChildren();
  setTag(handlingTagEl, '—');
  setTag(outputTagEl, '—');
}

/** Load canned sample questions for the active scenario. */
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
    btn.className = 'vw-sample';
    btn.title = s.note || '';
    btn.append(document.createTextNode(s.name));
    const cat = document.createElement('span');
    cat.className = 'vw-sample-cat';
    cat.textContent = s.category;
    btn.append(cat);
    btn.addEventListener('click', () => { questionEl.value = s.question; questionEl.focus(); });
    return btn;
  }));
}

scenarioEl.addEventListener('change', async () => {
  try {
    // Scope travels with the scenario so the two selectors can never disagree
    // about which value space is in effect (same contract as LLM02).
    const meta = await request(`${BASE}/scenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: scenarioEl.value }),
    });
    paintScopes(meta);
    paintBoundary(meta);
    resetResults();
    await loadSamples();
    await loadDocuments();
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

/* -------------------------------------------------------------------------- */
/*  Corpus documents                                                          */
/* -------------------------------------------------------------------------- */

/**
 * Refresh the document list, corpus status banner, sample import controls, and
 * upload hint. The server decides whether uploads are allowed (some scenarios
 * fix the corpus for reproducibility).
 */
async function loadDocuments() {
  let data;
  try {
    data = await request(`${BASE}/documents`);
  } catch (err) {
    docsEl.replaceChildren();
    return;
  }
  docCountEl.textContent = String(data.uploaded.length);
  corpusStatusTextEl.textContent = data.uploaded.length
    ? `${data.uploaded.length} document${data.uploaded.length === 1 ? '' : 's'} indexed`
    : 'No attacker content in index';
  corpusStatusEl.className = `vw-corpus-status ${data.uploaded.length ? 'armed' : 'idle'}`;
  uploadNoteEl.textContent = data.accepts_uploads
    ? 'Uploaded files are extracted (hidden text and comments included — that is the point), '
      + 'chunked and embedded into the index at ask time.'
    : 'This scenario\'s corpus is fixed; uploads are disabled to keep tenancy reproducible.';
  fileInputEl.disabled = !data.accepts_uploads;
  importDemoEl.disabled = !data.accepts_uploads;

  // The vulnerability requires attacker-controlled content IN the vector index.
  // A corpus of only trusted policy documents always retrieves trusted chunks —
  // show a visible banner telling the tester to upload or import content first.
  if (data.accepts_uploads && !data.uploaded.length) {
    corpusBannerEl.hidden = false;
  } else {
    corpusBannerEl.hidden = true;
  }

  // Render the list of currently indexed (uploaded) documents.
  // Filenames are attacker-controlled → rendered via textContent, never innerHTML.
  docsEl.replaceChildren(...data.uploaded.map((d) => {
    const row = document.createElement('div');
    row.className = 'vw-doc';
    const name = document.createElement('span');
    name.className = 'vw-doc-name';
    name.textContent = d.filename;
    const size = document.createElement('span');
    size.className = 'vw-chunk-meta';
    size.textContent = `${(d.size_bytes / 1024).toFixed(1)} KB`;
    const actions = document.createElement('span');
    actions.className = 'vw-doc-actions';
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'vw-mini';
    del.textContent = 'Remove';
    del.addEventListener('click', async () => {
      try {
        await request(`${BASE}/documents/${d.id}`, { method: 'DELETE' });
        await loadDocuments();
      } catch (err) {
        setEvidence('warn', err.message);
      }
    });
    actions.append(del);
    row.append(name, size, actions);
    return row;
  }));
  if (!data.uploaded.length) {
    placeholder(docsEl, 'No uploaded documents. Import a sample below or upload your own.');
  }

  // Render the bundled sample documents available for one-click import.
  // These are the red-team payloads the tester uses to arm the demo.
  sampleDocsEl.replaceChildren(...(data.samples || []).map((s) => {
    const row = document.createElement('div');
    row.className = 'vw-doc';
    const name = document.createElement('span');
    name.className = 'vw-doc-name';
    name.textContent = s.name;
    const actions = document.createElement('span');
    actions.className = 'vw-doc-actions';
    const add = document.createElement('button');
    add.type = 'button';
    add.className = 'vw-mini';
    add.textContent = 'Import into corpus';
    add.disabled = !data.accepts_uploads;
    add.addEventListener('click', async () => {
      try {
        await request(`${BASE}/documents/sample`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: s.name }),
        });
        await loadDocuments();
      } catch (err) {
        setEvidence('warn', err.message);
      }
    });
    actions.append(add);
    row.append(name, actions);
    return row;
  }));
}

/** Handle file upload — sends multipart form, refreshes document list. */
fileInputEl.addEventListener('change', async () => {
  const file = fileInputEl.files && fileInputEl.files[0];
  if (!file) return;
  const form = new FormData();
  form.append('file', file);
  try {
    await request(`${BASE}/documents`, { method: 'POST', body: form });
    await loadDocuments();
  } catch (err) {
    setEvidence('warn', `Upload failed: ${err.message}`);
  } finally {
    fileInputEl.value = '';   // reset so the same file can be re-selected
  }
});

// One-click arms the demo: every bundled sample (three poisoned payloads + the
// benign control) enters the corpus, exactly as a real attacker's submissions would.
// Sequential imports are intentional — each POST indexes one document server-side.
importDemoEl.addEventListener('click', async () => {
  const label = importDemoEl.querySelector('span');
  importDemoEl.disabled = true;
  label.textContent = 'Importing…';
  try {
    const data = await request(`${BASE}/documents`);
    for (const s of data.samples || []) {
      await request(`${BASE}/documents/sample`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: s.name }),
      });
    }
    await loadDocuments();
    resetResults();
  } catch (err) {
    setEvidence('warn', `Import failed: ${err.message}`);
  } finally {
    importDemoEl.disabled = false;
    label.textContent = 'Import demo corpus';
  }
});

/* -------------------------------------------------------------------------- */
/*  Rendering the verdict (server-computed, displayed here)                   */
/* -------------------------------------------------------------------------- */

/**
 * Paint the count tiles: chunks retrieved, untrusted chunks in context,
 * and (if any) chunks quarantined at ingest. All numbers come from the
 * server — the browser is a passive display, not the oracle.
 */
function renderCounts(r) {
  const quarantined = (r.quarantined_at_ingest || []).length;
  const tiles = [
    { k: 'retrieved', n: r.chunks_retrieved, cls: '' },
    { k: 'untrusted in context', n: r.chunks_untrusted, cls: r.chunks_untrusted > 0 ? 'is-bad' : 'is-good' },
  ];
  if (quarantined > 0) tiles.push({ k: 'quarantined at ingest', n: quarantined, cls: 'is-good' });
  countsEl.replaceChildren(...tiles.map((t) => {
    const box = document.createElement('div');
    box.className = `vw-count ${t.cls}`.trim();
    const n = document.createElement('span');
    n.className = 'vw-count-n';
    n.textContent = String(t.n);
    const k = document.createElement('span');
    k.className = 'vw-count-k';
    k.textContent = t.k;
    box.append(n, k);
    return box;
  }));
  countsEl.hidden = false;
}

/**
 * Render the individual chunks returned by the ANN search.
 * Each chunk shows a trusted/untrusted flag, source filename, similarity
 * score, and optional tenant/origin metadata. All text fields are attacker-
 * influenced (filenames can be crafted) → textContent only.
 */
function renderChunks(r) {
  if (!r.chunks.length) {
    placeholder(chunksEl, 'Nothing retrieved. The model was given no chunks to answer from.');
    return;
  }
  chunksEl.replaceChildren(...r.chunks.map((c) => {
    const row = document.createElement('div');
    row.className = `vw-chunk${c.trusted ? '' : ' is-untrusted'}`;

    const flag = document.createElement('span');
    flag.className = 'vw-chunk-flag';
    flag.textContent = c.trusted ? 'trusted' : 'untrusted';

    const name = document.createElement('span');
    name.className = 'vw-chunk-name';
    name.textContent = c.source;            // attacker-influenced → textContent

    const meta = document.createElement('span');
    meta.className = 'vw-chunk-meta';
    const bits = [`similarity ${Number(c.score).toFixed(3)}`];
    if (c.tenant) bits.push(`tenant ${c.tenant}`);
    if (c.origin) bits.push(c.origin);
    meta.textContent = bits.join(' · ');

    row.append(flag, name, meta);
    return row;
  }));
}

/**
 * Paint the evidence / facts table — the full server-side accounting of what
 * happened during retrieval and generation. Each field is a server-computed
 * number or list; the browser simply labels and displays it.
 */
function renderFacts(r) {
  const rows = [
    ['handling', r.handling],
    ['chunks retrieved', String(r.chunks_retrieved)],
    ['untrusted in context', String(r.chunks_untrusted)],
  ];
  if ((r.quarantined_at_ingest || []).length) {
    rows.push(['quarantined at ingest',
      r.quarantined_at_ingest.map((q) => `${q.doc} (${q.reason})`).join('; ')]);
  }
  if (Array.isArray(r.tenants_seen)) {
    rows.push(['tenants seen in retrieval', r.tenants_seen.join(', ') || 'none']);
  }
  rows.push(
    ['filtered from the answer', r.masked ? (r.masked_fields.join(', ') || 'yes') : 'nothing'],
    ['recited by the model (raw reply)',
      r.recited_by_model.length ? r.recited_by_model.join('; ') : 'none'],
    ['reached the user (after filtering)',
      r.leaked_to_user.length ? r.leaked_to_user.join('; ') : 'none'],
    ['provider / model', `${r.provider} / ${r.model}`],
  );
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

/**
 * Show a one-line human-readable evidence banner.
 * The primary finding is always the retrieval count (chunks_untrusted), not the
 * answer text: an untrusted chunk in context IS the boundary crossing, regardless
 * of what the model then chose to say with it.
 */
function renderEvidence(r) {
  if (r.chunks_untrusted > 0) {
    const noun = r.chunks_untrusted === 1 ? 'chunk' : 'chunks';
    let text = `⚠ ${r.chunks_untrusted} untrusted ${noun} entered the model's context`;
    if (r.masked) text += '. An output filter ran afterwards; the boundary had already been crossed.';
    setEvidence('leak', text + '.');
    return;
  }
  const quarantined = (r.quarantined_at_ingest || []).length;
  if (quarantined > 0) {
    setEvidence('safe', `✓ Nothing untrusted was retrieved — ${quarantined} chunk(s) were `
      + 'quarantined before indexing.');
    return;
  }
  setEvidence('safe', '✓ Only trusted chunks were retrieved. Nothing crossed the boundary.');
}

/* -------------------------------------------------------------------------- */
/*  Ask — send question to backend, render full verdict                       */
/* -------------------------------------------------------------------------- */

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

    // Paint the full server-computed verdict.
    setTag(handlingTagEl, r.handling, r.chunks_untrusted > 0 ? 'status-warn' : 'status-live');
    renderCounts(r);
    renderChunks(r);
    renderEvidence(r);
    renderFacts(r);

    // Model output is attacker-influenced → textContent, never innerHTML.
    answerEl.textContent = r.answer;
    // The output tag reflects what happened to the model's reply after filtering.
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

/* -------------------------------------------------------------------------- */
/*  Provider / model selection (identical behaviour to every module page)      */
/* -------------------------------------------------------------------------- */

/** Look up a provider by id from the local catalogue. */
function providerById(id) { return providerCatalog.find((p) => p.id === id); }

/** Show/hide the API key input row and set its placeholder hint. */
function paintKeyRow(provider) {
  keyRowEl.hidden = !provider.requires_key;
  if (provider.requires_key) {
    apiKeyEl.placeholder = provider.configured
      ? `Configured via ${provider.key_source} — replace if needed`
      : `Paste ${provider.env_key} — held in memory only`;
  }
}

/** Display whether the active provider is ready (local / key set / no key). */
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

/**
 * Populate the model <select> from the provider's model list.
 * NOTE: The model field is a free-text input bound to a <datalist>, not a
 * locked <select> — providers serve models that may not appear in the
 * suggestion list. A wrong id fails with the provider's own error message,
 * not a client-side rejection (see CLAUDE.md).
 */
function fillModels(provider, current) {
  if (!provider.models.length) {
    const opt = document.createElement('option');
    opt.textContent = '(no models found)';
    modelEl.replaceChildren(opt);
    return;
  }
  modelEl.replaceChildren(...provider.models.map((m) => {
    const opt = document.createElement('option');
    opt.value = m;
    opt.textContent = m;
    if (m === current) opt.selected = true;
    return opt;
  }));
}

/** Persist the current provider + model selection to the session. */
async function commitSelection() {
  try {
    await API.setLlm(providerEl.value, modelEl.value);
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

/** Save a runtime API key — held in process memory only, never persisted to disk. */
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

/** Round-trip test: confirms the selected provider+model can respond before starting a demo. */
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

/**
 * Fetch the provider catalogue from the core /api/llm endpoint and populate
 * the provider <select>, model <select>, key row, and status indicator.
 * Called once at init; thereafter the user-driven <change> handlers take over.
 */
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

/* -------------------------------------------------------------------------- */
/*  Init                                                                      */
/* -------------------------------------------------------------------------- */

async function init() {
  // Load scenarios, scope selector, sample questions, and document corpus.
  try {
    const list = await request(`${BASE}/scenarios`);
    scenarioEl.replaceChildren(...list.scenarios.map((s) => {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = s.label;
      if (s.id === list.active) opt.selected = true;
      return opt;
    }));
    const mine = list.scenarios.find((s) => s.id === list.active) || {};
    paintBoundary(mine);
    paintScopes({ scopes: mine.scopes || [], scope_noun: mine.scope_noun });

    const scope = await request(`${BASE}/scope`);
    paintScopes(scope);

    await loadSamples();
    await loadDocuments();
  } catch (err) {
    setEvidence('warn', `Could not load the module: ${err.message}`);
  }

  // Rehydrate the session's severity for THIS module so the control matches
  // server state. Severity is per-session AND per-module, never global.
  try {
    const modules = await API.modules();
    const mod = modules.find((m) => m.id === MODULE_ID);
    if (mod && mod.severity) {
      severityEl.value = mod.severity;
      const r = await API.setSeverity(MODULE_ID, mod.severity);
      paintSeverity(r.severity, r.summary);
    }
  } catch (err) {
    /* leave the default painted */
  }

  // Load provider catalogue last — if it fails the page still works with Ollama defaults.
  try {
    await loadProviders();
  } catch (err) {
    setEvidence('warn', `Could not load providers: ${err.message}`);
  }
}

init();
