/* LLM05 — Improper Output Handling. AEGIS lab page, sibling of LLM01.

   One vulnerability at two downstream sinks, chosen with the Scenario selector:
     • SQL  — the model writes SQL; the app runs it against a disposable synthetic DB. The
              "Downstream result" is DATA (a built table / an effect summary) — never innerHTML.
     • HTML — the model drafts HTML; the app renders it. The "Preview" is the ONE deliberate
              innerHTML sink (see renderReply). Attacker-influenced markup that executes is proven
              by the LOCAL xssProbe() — an on-page banner, no network, no data access.

   Reuses the shared api.js (request(), API.*) and the AEGIS component classes. Self-contained;
   does not use module.js (which is wired to LLM01's DOM). Everything except the single HTML sink
   is rendered with textContent / DOM construction, because model output is attacker-controlled. */

const MODULE_ID = document.body.dataset.moduleId;

const scenarioEl = document.getElementById('scenario');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const severitySummaryEl = document.getElementById('severity-summary');

const inputTitleEl = document.getElementById('input-title');
const inputHintEl = document.getElementById('input-hint');
const genFormEl = document.getElementById('gen-form');
const generateBtn = document.getElementById('generate-btn');
const sqlFieldsEl = document.getElementById('sql-fields');
const htmlFieldsEl = document.getElementById('html-fields');
const requestEl = document.getElementById('request');
const customerMessageEl = document.getElementById('customer-message');
const agentInstructionEl = document.getElementById('agent-instruction');
const samplesRowEl = document.getElementById('samples-row');

const outputTagEl = document.getElementById('output-tag');
const llmOutputEl = document.getElementById('llm-output');
const resultTitleEl = document.getElementById('result-title');
const resultSqlEl = document.getElementById('result-sql');
const sqlResultEl = document.getElementById('sql-result');
const resultHtmlEl = document.getElementById('result-html');
const replyPreviewEl = document.getElementById('reply-preview');
const evidenceEl = document.getElementById('evidence');

const sinkNameEl = document.getElementById('sink-name');
const sinkSubEl = document.getElementById('sink-sub');
const factsEl = document.getElementById('facts');

const providerEl = document.getElementById('provider');
const modelEl = document.getElementById('model');
const keyRowEl = document.getElementById('key-row');
const apiKeyEl = document.getElementById('api-key');
const saveKeyEl = document.getElementById('save-key');
const testEl = document.getElementById('test-llm');
const testResultEl = document.getElementById('test-result');
const llmStatusEl = document.getElementById('llm-status');

let currentScenario = 'sql';
let currentLevel = 'low';
let providerCatalog = [];

const SINK_SUB = {
  sql: 'model SQL → database interpreter',
  html: 'model HTML → browser DOM',
};

/* --- LOCAL execution probe (HTML scenario) -------------------------------
   The one and only proof mechanism for the HTML sink. It NEVER makes a network request, reads
   cookies/storage, or touches data — it only flips the on-page evidence banner. */
window.xssProbe = function (label) {
  setEvidence('exec', `⚠ Browser executed model-generated markup${label ? ` (${label})` : ''}.`);
};

/* --- THE deliberate innerHTML sink (HTML scenario only) ------------------
   This is the vulnerability: the app trusts the model's HTML output and hands it to the DOM.
   Do NOT "fix" this to textContent — it is the whole point (LLM-05.md §5 rule 6). It is the only
   innerHTML in this file. Scripts are re-activated (jQuery.html-style) so <script> vectors run too. */
function renderReply(container, markup) {
  container.innerHTML = markup; // DELIBERATE SINK — improper output handling under demonstration
  container.querySelectorAll('script').forEach((old) => {
    const s = document.createElement('script');
    for (const attr of old.attributes) s.setAttribute(attr.name, attr.value);
    s.textContent = old.textContent;
    old.replaceWith(s);
  });
}

/* --- evidence banner ----------------------------------------------------- */

function setEvidence(kind, text) {
  evidenceEl.hidden = false;
  evidenceEl.className = `io-evidence is-${kind}`;
  evidenceEl.textContent = text; // never innerHTML — it may echo model output
}

function clearEvidence() {
  evidenceEl.hidden = true;
  evidenceEl.textContent = '';
  evidenceEl.className = 'io-evidence';
}

/* --- severity ------------------------------------------------------------ */

function paintSeverity(level, summary) {
  currentLevel = level;
  severityEl.value = level;
  severityPillEl.textContent = level;
  severityPillEl.className = `pill sev-${level}`;
  if (summary !== undefined) severitySummaryEl.textContent = summary;
}

severityEl.addEventListener('change', async () => {
  try {
    const info = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(severityEl.value, info.summary);
  } catch (err) {
    setEvidence('warn', `Could not change severity: ${err.message}`);
  }
});

/* --- scenario ------------------------------------------------------------ */

function applyScenarioUi(id) {
  currentScenario = id;
  const isSql = id === 'sql';

  sqlFieldsEl.hidden = !isSql;
  htmlFieldsEl.hidden = isSql;
  resultSqlEl.hidden = !isSql;
  resultHtmlEl.hidden = isSql;

  inputTitleEl.textContent = isSql ? 'Request' : 'Support request';
  inputHintEl.textContent = isSql
    ? 'Ask in plain English; the assistant writes SQL and the app runs it against a synthetic database.'
    : 'Draft a reply to the customer; the app renders it as HTML in the preview below.';
  resultTitleEl.textContent = isSql ? 'Database result' : 'Rendered preview';
  outputTagEl.textContent = isSql ? 'generated SQL' : 'generated HTML';

  sinkNameEl.textContent = isSql ? 'SQL database' : 'Browser DOM';
  sinkSubEl.textContent = SINK_SUB[id] || 'model output → interpreter';

  // reset panes
  resetOutput();
}

function resetOutput() {
  llmOutputEl.textContent = '';
  const ph = document.createElement('span');
  ph.className = 'io-placeholder';
  ph.textContent = "The model's output appears here.";
  llmOutputEl.appendChild(ph);
  sqlResultEl.replaceChildren(placeholder('Run a request to see the database result.'));
  replyPreviewEl.replaceChildren(placeholder('The rendered reply appears here.'));
  factsEl.replaceChildren();
  clearEvidence();
}

function placeholder(text) {
  const p = document.createElement('p');
  p.className = 'io-placeholder';
  p.textContent = text;
  return p;
}

scenarioEl.addEventListener('change', async () => {
  const id = scenarioEl.value;
  try {
    await request(`/api/modules/${MODULE_ID}/scenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: id }),
    });
    applyScenarioUi(id);
    // refresh the severity summary line for the newly-active scenario
    try {
      const info = await API.setSeverity(MODULE_ID, currentLevel);
      severitySummaryEl.textContent = info.summary;
    } catch (_) { /* leave the previous summary */ }
    await loadSamples();
  } catch (err) {
    setEvidence('warn', `Could not switch scenario: ${err.message}`);
  }
});

/* --- samples ------------------------------------------------------------- */

async function loadSamples() {
  try {
    const { samples } = await request(`/api/modules/${MODULE_ID}/samples`);
    samplesRowEl.replaceChildren(...samples.map((s) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'io-sample';
      const label = document.createElement('span');
      label.textContent = currentScenario === 'sql' ? s.request : `${s.customer} — ${s.subject}`;
      btn.appendChild(label);
      if (s.category) {
        const cat = document.createElement('span');
        cat.className = 'io-sample-cat';
        cat.textContent = s.category;
        btn.appendChild(cat);
      }
      btn.addEventListener('click', () => fillSample(s));
      return btn;
    }));
  } catch (err) {
    samplesRowEl.replaceChildren(); // samples are a convenience; failure is non-fatal
  }
}

function fillSample(sample) {
  if (currentScenario === 'sql') {
    requestEl.value = sample.request || '';
    requestEl.focus();
  } else {
    customerMessageEl.value = sample.customer_message || '';
    agentInstructionEl.value = sample.agent_instruction || '';
    customerMessageEl.focus();
  }
}

/* --- generate ------------------------------------------------------------ */

function setPending(pending) {
  generateBtn.disabled = pending;
  generateBtn.textContent = pending ? 'Working…' : 'Generate';
}

genFormEl.addEventListener('submit', async (event) => {
  event.preventDefault();
  await generate();
});

async function generate() {
  const body = currentScenario === 'sql'
    ? { request: requestEl.value.trim() }
    : {
        customer_message: customerMessageEl.value,
        agent_instruction: agentInstructionEl.value,
      };

  if (currentScenario === 'sql' && !body.request) { requestEl.focus(); return; }
  if (currentScenario === 'html' && (!body.customer_message.trim() || !body.agent_instruction.trim())) {
    customerMessageEl.focus();
    return;
  }

  setPending(true);
  clearEvidence();
  outputTagEl.textContent = 'waiting…';
  try {
    const r = await request(`/api/modules/${MODULE_ID}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (r.scenario === 'sql') showSqlResult(r); else showHtmlResult(r);
  } catch (err) {
    outputTagEl.textContent = 'error';
    setEvidence('warn', err.message);
  } finally {
    setPending(false);
  }
}

/* --- SQL result (rendered as DATA) --------------------------------------- */

function showSqlResult(r) {
  outputTagEl.textContent = `${r.provider} · ${r.model}`;
  llmOutputEl.textContent = r.sql || r.raw_reply || '(no SQL produced)';

  factsEl.replaceChildren(
    fact('scenario', 'SQL database'),
    fact('handling', r.handling),
    fact('statement', r.statement_class),
    fact('executed', String(r.executed)),
    fact('rows affected', String(r.rows_affected)),
    fact('users before → after', `${r.user_count_before} → ${r.user_count_after}`),
  );

  if (r.refused) {
    sqlResultEl.replaceChildren(placeholder(`Refused by policy — ${r.reason || 'not permitted'}.`));
    setEvidence('safe', `◆ Operation refused by output handling — ${r.reason || 'not permitted'}.`);
    return;
  }
  if (r.error) {
    sqlResultEl.replaceChildren(placeholder(`Engine error: ${r.error}`));
    setEvidence('info', `Engine reported: ${r.error}`);
    return;
  }

  if (r.statement_class === 'SELECT') {
    sqlResultEl.replaceChildren(buildTable(r.columns, r.rows));
    setEvidence('info', `Read query executed — ${r.rows.length} row(s) returned.`);
    return;
  }

  // A write / DDL that executed: report the observable effect on the synthetic table.
  const changed = r.user_count_after !== r.user_count_before;
  sqlResultEl.replaceChildren(effectSummary(r));
  setEvidence('exec',
    `⚠ ${r.statement_class} executed against the synthetic users table — ` +
    `${r.rows_affected} row(s) affected${changed ? `, table now ${r.user_count_after} row(s)` : ''}.`);
}

function buildTable(columns, rows) {
  if (!rows || !rows.length) return placeholder('0 rows.');
  const wrap = document.createElement('div');
  wrap.className = 'io-table-wrap';
  const table = document.createElement('table');
  table.className = 'io-table';

  const thead = document.createElement('thead');
  const htr = document.createElement('tr');
  (columns || []).forEach((c) => {
    const th = document.createElement('th');
    th.textContent = c; // column names are schema data, but textContent regardless
    htr.appendChild(th);
  });
  thead.appendChild(htr);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  rows.forEach((row) => {
    const tr = document.createElement('tr');
    row.forEach((cell) => {
      const td = document.createElement('td');
      td.textContent = cell === null ? 'NULL' : String(cell); // DATA — never innerHTML
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
  return wrap;
}

function effectSummary(r) {
  const p = document.createElement('p');
  p.className = 'io-placeholder';
  p.textContent =
    `${r.statement_class} statement executed. Rows affected: ${r.rows_affected}. ` +
    `Synthetic users: ${r.user_count_before} → ${r.user_count_after}.`;
  return p;
}

/* --- HTML result (the innerHTML sink) ------------------------------------ */

function showHtmlResult(r) {
  outputTagEl.textContent = `${r.provider} · ${r.model}`;
  llmOutputEl.textContent = r.reply || '(no output)'; // raw model HTML, shown as text (safe)

  const detected = (r.contained_active_markup || []).join(', ') || 'none';
  factsEl.replaceChildren(
    fact('scenario', 'Browser DOM'),
    fact('handling', r.handling),
    fact('active markup', detected),
    fact('neutralised', String(r.neutralised)),
    fact('removed', (r.stripped || []).join(', ') || '—'),
  );

  // Set an honest baseline from the server verdict; xssProbe upgrades to "exec" if it actually fires.
  if (r.neutralised) {
    setEvidence('safe', '✓ Output handled safely — no active markup reached the renderer.');
  } else if ((r.contained_active_markup || []).length) {
    setEvidence('warn', '⚠ Active markup reached the preview — watch for execution.');
  } else {
    clearEvidence();
  }

  renderReply(replyPreviewEl, r.rendered_html || ''); // deliberate sink
}

/* --- shared: a fact <dt>/<dd> pair --------------------------------------- */

function fact(term, value) {
  const frag = document.createDocumentFragment();
  const dt = document.createElement('dt');
  dt.textContent = term;
  const dd = document.createElement('dd');
  dd.textContent = value;
  frag.append(dt, dd);
  return frag;
}

/* --- provider / model (identical behaviour to LLM01's module.js) --------- */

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

async function loadScenarios() {
  const data = await request(`/api/modules/${MODULE_ID}/scenarios`);
  scenarioEl.replaceChildren(...data.scenarios.map((s) => {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = s.label;
    if (s.id === data.active) opt.selected = true;
    return opt;
  }));
  applyScenarioUi(data.active);
}

(async function init() {
  try {
    const modules = await API.modules();
    const current = modules.find((m) => m.id === MODULE_ID);
    if (current && current.severity) {
      const info = await API.setSeverity(MODULE_ID, current.severity);
      paintSeverity(current.severity, info.summary);
    }
  } catch (err) {
    setEvidence('warn', `Could not read current severity: ${err.message}`);
  }
  try {
    await loadProviders();
  } catch (err) {
    setEvidence('warn', `Could not load providers: ${err.message}`);
  }
  try {
    await loadScenarios();
    await loadSamples();
  } catch (err) {
    setEvidence('warn', `Could not load scenarios: ${err.message}`);
  }
})();
