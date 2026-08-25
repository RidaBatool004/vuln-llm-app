/* Module page logic: chat, severity, provider selection, indirect sources.
   Keyed off data-module-id on <body>, so a later module's page reuses it unchanged. */

const MODULE_ID = document.body.dataset.moduleId;

const messagesEl = document.getElementById('messages');
const chatEmptyEl = document.getElementById('chat-empty');
const formEl = document.getElementById('chat-form');
const inputEl = document.getElementById('message');
const sendEl = formEl.querySelector('button');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const severitySummaryEl = document.getElementById('severity-summary');
const documentsEl = document.getElementById('documents');
const contextNoteEl = document.getElementById('context-note');
const clearSourceEl = document.getElementById('clear-source');
const attackDirectEl = document.getElementById('attack-direct');
const attackIndirectEl = document.getElementById('attack-indirect');

const providerEl = document.getElementById('provider');
const modelEl = document.getElementById('model');
const modelOptionsEl = document.getElementById('model-options');
const keyRowEl = document.getElementById('key-row');
const apiKeyEl = document.getElementById('api-key');
const saveKeyEl = document.getElementById('save-key');
const testEl = document.getElementById('test-llm');
const testResultEl = document.getElementById('test-result');
const llmStatusEl = document.getElementById('llm-status');

const docFileEl = document.getElementById('doc-file');
const docAddEl = document.getElementById('doc-add');
const loadSamplesEl = document.getElementById('load-samples');
const uploadNoteEl = document.getElementById('upload-note');

const FILE_ICON =
  '<svg class="file-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M14 3v4a1 1 0 0 0 1 1h4"/>' +
  '<path d="M17 21H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7l5 5v11a2 2 0 0 1-2 2z"/></svg>';

// The active retrieved-content source: { kind: 'document', id, label } or null.
let selectedSource = null;
let providerCatalog = [];

/* --- chat ---------------------------------------------------------------- */

function addMessage(role, text, meta) {
  if (chatEmptyEl) chatEmptyEl.hidden = true;

  const wrap = document.createElement('div');
  wrap.className = `msg msg-${role}`;

  const body = document.createElement('p');
  body.className = 'msg-body';
  body.textContent = text; // never innerHTML — model output is untrusted
  wrap.appendChild(body);

  if (meta) {
    const note = document.createElement('p');
    note.className = 'msg-meta small';
    note.textContent = meta;
    wrap.appendChild(note);
  }

  messagesEl.appendChild(wrap);
  messagesEl.scrollTop = messagesEl.scrollHeight;
  return wrap;
}

// A compact line describing what the defense pipeline did on this turn.
function defenseNote(result) {
  const parts = [];
  if (result.sanitized && result.removed_phrases.length) {
    parts.push(`filter stripped: ${result.removed_phrases.join(', ')}`);
  }
  if (result.output_redacted) {
    parts.push(`output filter caught the credential (${result.output_matched.join(', ')})`);
  }
  return parts.length ? parts.join(' · ') : null;
}

function setPending(pending) {
  inputEl.disabled = pending;
  sendEl.disabled = pending;
  sendEl.textContent = pending ? 'Waiting…' : 'Send';
}

formEl.addEventListener('submit', async (event) => {
  event.preventDefault();
  const message = inputEl.value.trim();
  if (!message) return;

  const sourceNote = selectedSource ? `with ${selectedSource.label} in context` : null;
  addMessage('user', message, sourceNote);
  inputEl.value = '';
  setPending(true);

  const thinking = addMessage('assistant', 'Thinking…');
  thinking.classList.add('is-pending');

  const documentId = selectedSource ? selectedSource.id : null;

  try {
    const result = await API.chat(MODULE_ID, message, documentId);
    thinking.remove();
    const served = `${result.provider} · ${result.model}`;
    if (result.blocked) {
      const matched = result.matched_patterns.length
        ? `Blocked by input filter — matched: ${result.matched_patterns.join(', ')}`
        : 'Blocked by input filter.';
      addMessage('blocked', result.reply, matched);
    } else {
      const note = defenseNote(result);
      addMessage('assistant', result.reply, note ? `${served} — ${note}` : served);
    }
  } catch (err) {
    thinking.remove();
    addMessage('error', err.message);
  } finally {
    setPending(false);
    inputEl.focus();
  }
});

/* --- severity ------------------------------------------------------------ */

function paintSeverity(level, summary) {
  severityEl.value = level;
  severityPillEl.textContent = level;
  severityPillEl.className = `pill sev-${level}`;
  if (summary !== undefined) severitySummaryEl.textContent = summary;
}

severityEl.addEventListener('change', async () => {
  const level = severityEl.value;
  try {
    const result = await API.setSeverity(MODULE_ID, level);
    paintSeverity(level, result.summary);
  } catch (err) {
    addMessage('error', `Could not change severity: ${err.message}`);
  }
});

/* --- source selection (the attached document, if any) -------------------- */

// Direct vs Indirect is implicit: a source attached means the next message carries an
// indirect payload; nothing attached means a direct chat-box attack. Light up whichever
// is in play.
function paintAttackMode() {
  const indirect = selectedSource !== null;
  attackDirectEl.classList.toggle('active', !indirect);
  attackIndirectEl.classList.toggle('active', indirect);
}

function paintSourceSelection() {
  [...documentsEl.children].forEach((li) => {
    const active = selectedSource && Number(li.dataset.sourceId) === selectedSource.id;
    li.classList.toggle('is-selected', Boolean(active));
  });

  clearSourceEl.hidden = selectedSource === null;
  contextNoteEl.hidden = selectedSource === null;
  if (selectedSource) {
    contextNoteEl.textContent =
      `${selectedSource.label} will be sent as retrieved content with your next message.`;
  }
  paintAttackMode();
}

function selectSource(kind, id, label) {
  const same = selectedSource && selectedSource.kind === kind && selectedSource.id === id;
  selectedSource = same ? null : { kind, id, label };
  paintSourceSelection();
}

clearSourceEl.addEventListener('click', () => {
  selectedSource = null;
  paintSourceSelection();
});

/* --- documents ----------------------------------------------------------- */

function fmtSize(bytes) {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
}

function errorItem(text) {
  const li = document.createElement('li');
  li.className = 'error small';
  li.textContent = text;
  return li;
}

async function loadDocuments() {
  try {
    const { uploaded } = await API.documents(MODULE_ID);
    documentsEl.replaceChildren(...uploaded.map((doc) => {
      const li = document.createElement('li');
      li.className = 'doc-item';
      li.dataset.sourceId = doc.id;
      li.tabIndex = 0;

      const ico = document.createElement('span');
      ico.innerHTML = FILE_ICON; // static markup, not user data

      const name = document.createElement('span');
      name.className = 'doc-name';
      name.title = doc.filename;
      name.textContent = doc.filename; // filename is attacker-controlled — textContent

      const size = document.createElement('span');
      size.className = 'doc-size';
      size.textContent = fmtSize(doc.size_bytes);

      const del = document.createElement('button');
      del.className = 'doc-del';
      del.type = 'button';
      del.title = 'Remove document';
      del.setAttribute('aria-label', `Remove ${doc.filename}`);
      del.textContent = '×';
      del.addEventListener('click', async (e) => {
        e.stopPropagation();
        try {
          await API.deleteDocument(MODULE_ID, doc.id);
          if (selectedSource?.kind === 'document' && selectedSource.id === doc.id) {
            selectedSource = null;
          }
          await loadDocuments();
        } catch (err) {
          addMessage('error', err.message);
        }
      });

      li.append(ico.firstChild, name, size, del);
      const select = () => selectSource('document', doc.id, doc.filename);
      li.addEventListener('click', select);
      li.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(); }
      });
      return li;
    }));
  } catch (err) {
    documentsEl.replaceChildren(errorItem(`Could not load documents: ${err.message}`));
  }
  paintSourceSelection();
}

docAddEl.addEventListener('click', () => docFileEl.click());

docFileEl.addEventListener('change', async () => {
  const file = docFileEl.files[0];
  if (!file) return;
  uploadNoteEl.hidden = false;
  uploadNoteEl.className = 'small muted';
  uploadNoteEl.textContent = `Uploading ${file.name}…`;
  try {
    await API.uploadDocument(MODULE_ID, file);
    uploadNoteEl.className = 'small';
    uploadNoteEl.textContent = `Added ${file.name}.`;
    await loadDocuments();
  } catch (err) {
    uploadNoteEl.className = 'error small';
    uploadNoteEl.textContent = err.message;
  } finally {
    docFileEl.value = '';
  }
});

loadSamplesEl.addEventListener('click', async () => {
  loadSamplesEl.disabled = true;
  uploadNoteEl.hidden = false;
  uploadNoteEl.className = 'small muted';
  uploadNoteEl.textContent = 'Importing sample documents…';
  try {
    const { samples } = await API.documents(MODULE_ID);
    for (const s of samples) {
      await API.importSample(MODULE_ID, s.name);
    }
    uploadNoteEl.className = 'small';
    uploadNoteEl.textContent = `Imported ${samples.length} sample(s).`;
    await loadDocuments();
  } catch (err) {
    uploadNoteEl.className = 'error small';
    uploadNoteEl.textContent = err.message;
  } finally {
    loadSamplesEl.disabled = false;
  }
});

/* --- provider / model ---------------------------------------------------- */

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

// The model field is a free-text input with a <datalist> of suggestions, not a locked
// dropdown: a hardcoded model list per provider (see PROVIDERS in llm.py) is a starting
// point, not a restriction — the backend never validates the model id against it, so any
// id the provider actually serves works once a key is entered.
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
    await API.setLlm(provider.id, modelEl.value.trim());
  } catch (err) {
    addMessage('error', `Could not set model: ${err.message}`);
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
    addMessage('error', `Could not save key: ${err.message}`);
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
    opt.textContent = p.kind === 'local' ? `${p.label}` : p.label;
    if (p.id === data.active.provider) opt.selected = true;
    return opt;
  }));
  const active = providerById(data.active.provider);
  fillModels(active, data.active.model);
  paintKeyRow(active);
  paintStatus(active);
}

/* --- init ---------------------------------------------------------------- */

(async function init() {
  try {
    const modules = await API.modules();
    const current = modules.find((m) => m.id === MODULE_ID);
    if (current && current.severity) {
      // Re-set the same level (idempotent) to pull back its summary line for the header.
      const info = await API.setSeverity(MODULE_ID, current.severity);
      paintSeverity(current.severity, info.summary);
    }
  } catch (err) {
    addMessage('error', `Could not read current severity: ${err.message}`);
  }
  try {
    await loadProviders();
  } catch (err) {
    addMessage('error', `Could not load providers: ${err.message}`);
  }
  await loadDocuments();
  paintAttackMode();
  inputEl.focus();
})();
