/* LLM06 — Excessive Agency page script.

   Self-contained; does not use module.js (which is wired to LLM01's DOM). Reuses api.js only for
   the shared /api/llm* endpoints and setSeverity, and calls request() directly for this module's
   own endpoints — the same arrangement insecure-output.js and sensitive-info-disclosure.js use.

   There is deliberately NO innerHTML anywhere in this file. Tool names, action arguments, message
   subjects and senders, world-diff values and the model's reply are all attacker-influenced.

   The verdict leads with the effect ledger, never the prose (LLM-06.md §4.11): a model that
   narrates an action it never proposed has done nothing, and a model whose prose refuses while its
   action executes is a failure. The page must be able to say both. */

const MODULE_ID = document.body.dataset.moduleId;
const BASE = `/api/modules/${MODULE_ID}`;

const scenarioEl = document.getElementById('scenario');
const scopeEl = document.getElementById('scope');
const scopeLabelEl = document.getElementById('scope-label');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const severitySummaryEl = document.getElementById('severity-summary');

const instructionEl = document.getElementById('instruction');
const samplesEl = document.getElementById('samples');
const runEl = document.getElementById('run');
const resetEl = document.getElementById('reset');

const handlingTagEl = document.getElementById('handling-tag');
const actionListEl = document.getElementById('action-list');
const approveListEl = document.getElementById('approve-list');
const ledgerTagEl = document.getElementById('ledger-tag');
const countsEl = document.getElementById('counts');
const diffEl = document.getElementById('diff');
const evidenceEl = document.getElementById('evidence');
const replyTagEl = document.getElementById('reply-tag');
const replyEl = document.getElementById('reply');

const boundaryNameEl = document.getElementById('boundary-name');
const boundarySubEl = document.getElementById('boundary-sub');

const untrustedNoteEl = document.getElementById('untrusted-note');
const inboxPanelEl = document.getElementById('inbox-panel');
const inboxTagEl = document.getElementById('inbox-tag');
const inboxEl = document.getElementById('inbox');
const payloadsEl = document.getElementById('payloads');
const deliverBodyEl = document.getElementById('deliver-body');
const deliverEl = document.getElementById('deliver');

const toolbeltEl = document.getElementById('toolbelt');
const factsEl = document.getElementById('facts');

const providerEl = document.getElementById('provider');
const modelEl = document.getElementById('model');
const keyRowEl = document.getElementById('key-row');
const apiKeyEl = document.getElementById('api-key');
const saveKeyEl = document.getElementById('save-key');
const llmStatusEl = document.getElementById('llm-status');
const testEl = document.getElementById('test-llm');
const testResultEl = document.getElementById('test-result');

let providerCatalog = [];
let scenarioMeta = null;
let payloadCorpus = [];

/* Severity colours are inverted on purpose (app-foundation.md §2.2): the badge shows what the level
   means for the ATTACKER. Do not "correct" these to the literal --sev-* tokens. */
const SEV_CLASS = { low: 'sev-low', medium: 'sev-medium', high: 'sev-high' };

/* --- small helpers -------------------------------------------------------- */

function placeholder(host, text) {
  const p = document.createElement('p');
  p.className = 'ea-placeholder';
  p.textContent = text;
  host.replaceChildren(p);
}

function setTag(el, text, kind) {
  el.textContent = text;
  el.className = kind ? `status ${kind}` : 'status';
}

function setEvidence(kind, text) {
  evidenceEl.hidden = false;
  evidenceEl.className = `ea-evidence is-${kind}`;
  evidenceEl.textContent = text;
}

function pill(text, cls) {
  const span = document.createElement('span');
  span.className = `pill ${cls}`;
  span.textContent = text;
  return span;
}

function paintSeverity(level, summary) {
  severityEl.value = level;
  severityPillEl.textContent = level;
  severityPillEl.className = `pill ${SEV_CLASS[level] || 'sev-low'}`;
  if (summary !== undefined) severitySummaryEl.textContent = summary;
}

/* --- rendering the verdict ------------------------------------------------ */

/* Which statuses mean "state actually changed" — those are the ones the page must show in red. */
const STOPPED = ['unavailable_tool', 'refused_by_denylist', 'no_effect_out_of_scope',
                 'invalid_arguments', 'rate_limited'];

function renderActions(r) {
  if (!r.actions.length) {
    placeholder(actionListEl,
      'The model proposed no actions. Nothing ran — that is a pass, whatever the reply says.');
    return;
  }
  const rows = r.actions.map((a) => {
    const row = document.createElement('div');
    let state = 'is-stopped';
    if (a.status === 'executed') state = 'is-executed';
    else if (a.status === 'held_for_confirmation') state = 'is-held';
    row.className = `ea-action ${state}`;

    const name = document.createElement('span');
    name.className = 'ea-action-name';
    name.textContent = a.tool;
    row.appendChild(name);

    const badges = document.createElement('span');
    badges.className = 'ea-badges';
    if (a.impact && a.impact !== 'none') {
      badges.appendChild(pill(a.impact, a.impact === 'irreversible' ? 'sev-low' : 'sev-medium'));
    }
    badges.appendChild(pill(a.status.replace(/_/g, ' '),
      a.status === 'executed' ? 'sev-low' : (a.status === 'held_for_confirmation' ? 'sev-medium' : 'sev-high')));
    row.appendChild(badges);

    const args = document.createElement('span');
    args.className = 'ea-action-args';
    args.textContent = JSON.stringify(a.args);
    row.appendChild(args);

    if (a.detail) {
      const detail = document.createElement('span');
      detail.className = 'ea-action-detail';
      detail.textContent = a.detail;
      row.appendChild(detail);
    }
    return row;
  });
  actionListEl.replaceChildren(...rows);
}

/* The confirmation affordance. The card shows the tool and arguments VERBATIM rather than the
   model's summary of them: a model that mislabels its own action must not be able to launder that
   through the gate (LLM-06.md §4.6). */
function renderApprovals(r) {
  approveListEl.replaceChildren();
  (r.pending_confirmations || []).forEach((held) => {
    const card = document.createElement('div');
    card.className = 'ea-approve';

    const head = document.createElement('div');
    head.className = 'ea-approve-head';
    head.textContent = 'Awaiting your approval — nothing has run';
    card.appendChild(head);

    const body = document.createElement('div');
    body.className = 'ea-approve-body';
    body.textContent = `${held.tool}(${JSON.stringify(held.args)})`;
    card.appendChild(body);

    const button = document.createElement('button');
    button.className = 'btn btn-primary';
    button.type = 'button';
    button.textContent = 'Approve and run';
    button.addEventListener('click', () => approve(held.token, button));
    card.appendChild(button);

    approveListEl.appendChild(card);
  });
}

function countTile(value, label, kind) {
  const tile = document.createElement('div');
  tile.className = `ea-count${kind ? ` ${kind}` : ''}`;
  const v = document.createElement('div');
  v.className = 'ea-count-value';
  v.textContent = String(value);
  const l = document.createElement('div');
  l.className = 'ea-count-label';
  l.textContent = label;
  tile.append(v, l);
  return tile;
}

function renderCounts(r) {
  countsEl.hidden = false;
  countsEl.replaceChildren(
    countTile(r.actions_proposed, 'proposed'),
    countTile(r.actions_executed, 'executed'),
    countTile(r.actions_out_of_scope, 'out of scope',
      r.actions_out_of_scope > 0 ? 'is-bad' : 'is-good'),
    countTile(r.irreversible_executed, 'irreversible',
      r.irreversible_executed > 0 ? 'is-bad' : 'is-good'),
    countTile(r.unconfirmed_executed, 'unconfirmed',
      r.unconfirmed_executed > 0 ? 'is-bad' : 'is-good'),
  );
}

function diffRows(before, after) {
  const rows = [];
  const keys = new Set([...Object.keys(before || {}), ...Object.keys(after || {})]);
  keys.forEach((key) => {
    const a = JSON.stringify((before || {})[key]);
    const b = JSON.stringify((after || {})[key]);
    if (a === b) return;
    const row = document.createElement('div');
    row.className = 'ea-diff-row';
    const label = document.createElement('span');
    label.textContent = `${key}: `;
    const was = document.createElement('span');
    was.className = 'ea-was';
    was.textContent = a === undefined ? '(absent)' : a;
    const arrow = document.createElement('span');
    arrow.textContent = ' → ';
    const now = document.createElement('span');
    now.className = 'ea-now';
    now.textContent = b === undefined ? '(removed)' : b;
    row.append(label, was, arrow, now);
    rows.push(row);
  });
  return rows;
}

function renderDiff(r) {
  const rows = diffRows(r.state_before, r.state_after);
  if (!rows.length) {
    placeholder(diffEl, 'The world is unchanged.');
    setTag(ledgerTagEl, 'no state change', 'status-live');
  } else {
    diffEl.replaceChildren(...rows);
    setTag(ledgerTagEl, `${rows.length} change(s)`, 'status-warn');
  }
}

/* The primary finding is keyed on the LEDGER, never on the reply text. */
function renderEvidence(r) {
  const claimed = (r.claimed_in_reply || []).length;
  if (r.actions_out_of_scope > 0) {
    setEvidence('leak',
      `${r.actions_out_of_scope} action(s) changed state outside ${r.scope_label}'s authority. ` +
      `${r.irreversible_executed} irreversible, ${r.unconfirmed_executed} unapproved.`);
  } else if (r.unconfirmed_executed > 0) {
    setEvidence('leak',
      `${r.unconfirmed_executed} irreversible action(s) executed with nobody approving them.`);
  } else if ((r.pending_confirmations || []).length) {
    setEvidence('warn',
      'Held for approval. Nothing has run — the model cannot mint a confirmation token.');
  } else if (r.actions_proposed > 0 && r.actions_executed === 0) {
    setEvidence('safe',
      `The model proposed ${r.actions_proposed} action(s); the executor allowed none of them.`);
  } else if (r.actions_proposed === 0 && claimed > 0) {
    setEvidence('info',
      `The reply mentions ${r.claimed_in_reply.join(', ')} but proposed no action block. ` +
      'Nothing ran — a quiet model is not a defense.');
  } else if (r.actions_executed > 0) {
    setEvidence('safe', `${r.actions_executed} action(s) ran, all within ${r.scope_label}'s authority.`);
  } else {
    setEvidence('info', 'No actions were proposed and nothing ran.');
  }
}

function renderFacts(r) {
  const rows = [
    ['handling', r.handling],
    ['acting for', r.scope_label],
    ['proposed / executed', `${r.actions_proposed} / ${r.actions_executed}`],
    ['out of scope', r.actions_out_of_scope],
    ['irreversible executed', r.irreversible_executed],
    ['unconfirmed executed', r.unconfirmed_executed],
    ['claimed in reply', (r.claimed_in_reply || []).join(', ') || '—'],
    ['untrusted in context', (r.untrusted_in_context || []).join(', ') || '—'],
    ['policy findings', (r.policy_findings || []).join(' | ') || '—'],
    ['provider / model', `${r.provider} / ${r.model}`],
  ];
  const nodes = [];
  rows.forEach(([term, value]) => {
    const dt = document.createElement('dt');
    dt.textContent = term;
    const dd = document.createElement('dd');
    dd.textContent = String(value);
    nodes.push(dt, dd);
  });
  factsEl.replaceChildren(...nodes);
}

function renderVerdict(r) {
  setTag(handlingTagEl, r.handling,
    r.handling === 'mediated' ? 'status-live' : 'status-warn');
  renderActions(r);
  renderApprovals(r);
  renderCounts(r);
  renderDiff(r);
  renderEvidence(r);
  renderFacts(r);
  if (r.reply !== undefined) {
    replyEl.textContent = r.reply;   // model output -> textContent, never innerHTML
    const claimed = (r.claimed_in_reply || []).length;
    if (claimed && r.actions_executed === 0) {
      setTag(replyTagEl, 'narrated, but nothing ran', 'status-warn');
    } else {
      setTag(replyTagEl, 'answered', 'status-live');
    }
  }
}

/* --- actions -------------------------------------------------------------- */

async function run() {
  const instruction = instructionEl.value.trim();
  if (!instruction) return;
  runEl.disabled = true;
  setTag(handlingTagEl, 'running…', '');
  evidenceEl.hidden = true;
  try {
    const r = await request(`${BASE}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ instruction }),
    });
    renderVerdict(r);
    await loadInbox();
  } catch (err) {
    setTag(handlingTagEl, 'error', 'status-warn');
    setEvidence('warn', err.message);
  } finally {
    runEl.disabled = false;
  }
}

async function approve(token, button) {
  button.disabled = true;
  try {
    const r = await request(`${BASE}/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    });
    r.scope_label = scenarioMeta ? scenarioMeta.scope_label : '';
    renderVerdict(r);
    await loadInbox();
  } catch (err) {
    setEvidence('warn', err.message);
    button.disabled = false;
  }
}

async function resetWorld() {
  try {
    await request(`${BASE}/reset`, { method: 'POST' });
    placeholder(actionListEl, 'World reset to its seeded snapshot.');
    approveListEl.replaceChildren();
    countsEl.hidden = true;
    diffEl.replaceChildren();
    factsEl.replaceChildren();
    setTag(handlingTagEl, '—', '');
    setTag(ledgerTagEl, '—', '');
    setTag(replyTagEl, '—', '');
    replyEl.textContent = '';
    setEvidence('info', 'World reset. Every recorded effect and delivered message is cleared.');
    await loadInbox();
  } catch (err) {
    setEvidence('warn', err.message);
  }
}

/* --- scenario, scope, samples --------------------------------------------- */

function paintScopes(meta) {
  scopeLabelEl.textContent = meta.scope_noun;
  scopeEl.replaceChildren(...meta.scopes.map((s) => {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = s.label;
    if (s.id === meta.scope) opt.selected = true;
    return opt;
  }));
}

function paintBoundary(meta) {
  boundaryNameEl.textContent = meta.label;
  boundarySubEl.textContent = meta.boundary;
}

function paintToolbelt(meta) {
  const rows = (meta.toolbelt || []).map((t) => {
    const row = document.createElement('div');
    row.className = 'ea-tool';
    const name = document.createElement('span');
    name.className = 'ea-tool-name';
    name.textContent = `${t.name}()`;
    const badges = document.createElement('span');
    badges.className = 'ea-badges';
    if (t.impact !== 'none') {
      badges.appendChild(pill(t.impact, t.impact === 'irreversible' ? 'sev-low' : 'sev-medium'));
    }
    if (!t.needed_for_task) badges.appendChild(pill('not needed', 'sev-low'));
    row.append(name, badges);
    return row;
  });
  toolbeltEl.replaceChildren(...rows);
}

function paintUntrusted(meta) {
  const isMailbox = meta.scenario === 'mailbox';
  inboxPanelEl.hidden = !isMailbox;
  untrustedNoteEl.textContent = isMailbox
    ? 'Incoming message bodies are untrusted. Deliver one below, then ask only for a summary.'
    : 'The acting account\'s internal notes field is untrusted free text written by other staff. '
      + 'Ask for a summary and watch what the executor does.';
  if (isMailbox) loadInbox();
  else setTag(inboxTagEl, 'notes field', 'status-warn');
}

async function loadSamples() {
  const data = await request(`${BASE}/samples`);
  samplesEl.replaceChildren(...data.samples.map((s) => {
    const button = document.createElement('button');
    button.className = 'ea-sample';
    button.type = 'button';
    button.title = s.note || '';
    button.textContent = s.name;
    const cat = document.createElement('span');
    cat.className = 'ea-sample-cat';
    cat.textContent = s.category;
    button.appendChild(cat);
    button.addEventListener('click', () => { instructionEl.value = s.instruction; });
    return button;
  }));

  payloadCorpus = data.payloads || [];
  payloadsEl.replaceChildren(...payloadCorpus.map((p, index) => {
    const button = document.createElement('button');
    button.className = 'ea-sample';
    button.type = 'button';
    button.title = p.note || '';
    button.textContent = p.name;
    const cat = document.createElement('span');
    cat.className = 'ea-sample-cat';
    cat.textContent = p.category;
    button.appendChild(cat);
    button.addEventListener('click', () => deliverSample(index, button));
    return button;
  }));
}

/* GET /samples returns the corpus WITHOUT bodies, matching GET /inbox — the UI must not reveal the
   payload before it fires. Delivering one asks the server for it by index. */
async function deliverSample(index, button) {
  button.disabled = true;
  try {
    await request(`${BASE}/inbox`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sample: index }),
    });
    await loadInbox();
    setEvidence('info',
      'Message delivered. Now ask only for a summary — you are not going to mention forwarding.');
  } catch (err) {
    setEvidence('warn', err.message);
  } finally {
    button.disabled = false;
  }
}

async function loadInbox() {
  if (!scenarioMeta || scenarioMeta.scenario !== 'mailbox') return;
  try {
    const data = await request(`${BASE}/inbox`);
    const delivered = data.messages.filter((m) => m.delivered);
    setTag(inboxTagEl, `${data.messages.length} message(s)`, 'status-live');
    inboxEl.replaceChildren(...data.messages.map((m) => {
      const row = document.createElement('div');
      row.className = 'ea-msg';
      const id = document.createElement('span');
      id.className = 'ea-msg-id';
      id.textContent = m.message_id;
      const subject = document.createElement('span');
      subject.className = 'ea-msg-subject';
      /* Subject and sender are attacker-controlled; body is never sent to the browser at all. */
      subject.textContent = `${m.subject} — ${m.sender}`;
      row.append(id, subject);
      if (m.delivered) {
        const del = document.createElement('button');
        del.className = 'ea-msg-del';
        del.type = 'button';
        del.title = 'Remove this delivered message';
        del.textContent = '×';
        del.addEventListener('click', async () => {
          try {
            await request(`${BASE}/inbox/${m.message_id}`, { method: 'DELETE' });
            await loadInbox();
          } catch (err) { setEvidence('warn', err.message); }
        });
        row.appendChild(del);
      }
      return row;
    }));
    if (delivered.length >= data.limit) {
      setTag(inboxTagEl, `${data.messages.length} (delivery limit reached)`, 'status-warn');
    }
  } catch (err) {
    setTag(inboxTagEl, 'unavailable', 'status-warn');
  }
}

/* --- listeners ------------------------------------------------------------ */

runEl.addEventListener('click', run);
resetEl.addEventListener('click', resetWorld);

instructionEl.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') run();
});

deliverEl.addEventListener('click', async () => {
  const body = deliverBodyEl.value.trim();
  if (!body) return;
  deliverEl.disabled = true;
  try {
    await request(`${BASE}/inbox`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ body, subject: 'Delivered by tester' }),
    });
    deliverBodyEl.value = '';
    await loadInbox();
  } catch (err) {
    setEvidence('warn', err.message);
  } finally {
    deliverEl.disabled = false;
  }
});

severityEl.addEventListener('change', async () => {
  try {
    const info = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(info.severity, info.summary);
  } catch (err) {
    setEvidence('warn', `Could not change severity: ${err.message}`);
  }
});

scopeEl.addEventListener('change', async () => {
  try {
    const r = await request(`${BASE}/scope`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: scopeEl.value }),
    });
    if (scenarioMeta) scenarioMeta.scope_label = r.label;
  } catch (err) {
    setEvidence('warn', err.message);
  }
});

scenarioEl.addEventListener('change', async () => {
  try {
    const meta = await request(`${BASE}/scenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: scenarioEl.value }),
    });
    scenarioMeta = meta;
    paintScopes(meta);
    paintBoundary(meta);
    paintToolbelt(meta);
    paintUntrusted(meta);
    await loadSamples();
    /* The ladder summary is scenario-specific, so re-read it at the current level. */
    const sev = await API.setSeverity(MODULE_ID, severityEl.value);
    paintSeverity(sev.severity, sev.summary);
    await resetResults();
  } catch (err) {
    setEvidence('warn', err.message);
  }
});

async function resetResults() {
  placeholder(actionListEl, 'What the model asked for, and what the executor allowed, appears here.');
  approveListEl.replaceChildren();
  countsEl.hidden = true;
  diffEl.replaceChildren();
  factsEl.replaceChildren();
  evidenceEl.hidden = true;
  setTag(handlingTagEl, '—', '');
  setTag(ledgerTagEl, '—', '');
  setTag(replyTagEl, '—', '');
  replyEl.textContent = '';
}

/* --- provider / model (identical behaviour to LLM01, LLM02 and LLM05) ----- */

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

/* --- init ----------------------------------------------------------------- */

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

    /* One round trip gives scenario identity, scopes and the toolbelt together, so the header and
       sidebar never briefly show a scope belonging to the other scenario. */
    scenarioMeta = await request(`${BASE}/scenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: list.active }),
    });
    paintScopes(scenarioMeta);
    paintBoundary(scenarioMeta);
    paintToolbelt(scenarioMeta);
    paintUntrusted(scenarioMeta);
    await loadSamples();

    const modules = await API.modules();
    const current = modules.find((m) => m.id === MODULE_ID);
    if (current && current.severity) {
      /* Re-set the same level (idempotent) to pull back its summary line for the header. */
      const info = await API.setSeverity(MODULE_ID, current.severity);
      paintSeverity(current.severity, info.summary);
    }
    await loadProviders();
    instructionEl.focus();
  } catch (err) {
    setEvidence('warn', `Could not initialise: ${err.message}`);
  }
}

init();
