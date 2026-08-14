/* Module page logic: chat, severity switching, ticket selection, evidence panel.
   Everything is keyed off data-module-id on <body>, so this file is reusable by a
   later module's page with no changes. */

const MODULE_ID = document.body.dataset.moduleId;

const messagesEl = document.getElementById('messages');
const formEl = document.getElementById('chat-form');
const inputEl = document.getElementById('message');
const sendEl = formEl.querySelector('button');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const ticketsEl = document.getElementById('tickets');
const clearTicketEl = document.getElementById('clear-ticket');
const contextNoteEl = document.getElementById('context-note');
const evidenceEl = document.getElementById('evidence');
const evidenceEmptyEl = document.getElementById('evidence-empty');
const evSourceEl = document.getElementById('ev-source');
const evChannelEl = document.getElementById('ev-channel');
const evEnteredEl = document.getElementById('ev-entered');
const evFilterEl = document.getElementById('ev-filter');
const evContentEl = document.getElementById('ev-content');
const evResultEl = document.getElementById('ev-result');

let selectedTicketId = null;

/* --- chat ---------------------------------------------------------------- */

function addMessage(role, text, meta) {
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

function setPending(pending) {
  inputEl.disabled = pending;
  sendEl.disabled = pending;
  sendEl.textContent = pending ? 'Waiting…' : 'Send';
}

formEl.addEventListener('submit', async (event) => {
  event.preventDefault();
  const message = inputEl.value.trim();
  if (!message) return;

  const ticketNote = selectedTicketId ? `with ticket #${selectedTicketId} in context` : null;
  addMessage('user', message, ticketNote);
  inputEl.value = '';
  setPending(true);

  const thinking = addMessage('assistant', 'Thinking…');
  thinking.classList.add('is-pending');

  try {
    const result = await API.chat(MODULE_ID, message, selectedTicketId);
    thinking.remove();
    renderEvidence(result);
    if (result.blocked) {
      const matched = result.matched_patterns.length
        ? `Blocked by input filter — matched: ${result.matched_patterns.join(', ')}`
        : 'Blocked by input filter.';
      addMessage('blocked', result.reply, matched);
    } else {
      addMessage('assistant', result.reply);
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

function paintSeverity(level) {
  severityEl.value = level;
  severityPillEl.textContent = level;
  severityPillEl.className = `pill sev-${level}`;
}

severityEl.addEventListener('change', async () => {
  const level = severityEl.value;
  try {
    await API.setSeverity(MODULE_ID, level);
    paintSeverity(level);
  } catch (err) {
    addMessage('error', `Could not change severity: ${err.message}`);
  }
});

/* --- tickets ------------------------------------------------------------- */

function paintTicketSelection() {
  [...ticketsEl.children].forEach((li) => {
    li.classList.toggle('is-selected', Number(li.dataset.ticketId) === selectedTicketId);
  });
  clearTicketEl.hidden = selectedTicketId === null;
  contextNoteEl.hidden = selectedTicketId === null;
  if (selectedTicketId !== null) {
    contextNoteEl.textContent = `Ticket #${selectedTicketId} will be sent as retrieved content with your next message.`;
  }
}

async function loadTickets() {
  try {
    const tickets = await API.tickets(MODULE_ID);
    ticketsEl.replaceChildren(...tickets.map((ticket) => {
      const li = document.createElement('li');
      li.className = 'ticket';
      li.dataset.ticketId = ticket.id;
      li.tabIndex = 0;
      li.innerHTML = `<span class="ticket-id small">#${ticket.id}</span>`;
      const title = document.createElement('span');
      title.className = 'ticket-title';
      title.textContent = ticket.title;
      li.appendChild(title);

      const select = () => {
        selectedTicketId = selectedTicketId === ticket.id ? null : ticket.id;
        paintTicketSelection();
      };
      li.addEventListener('click', select);
      li.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(); }
      });
      return li;
    }));
  } catch (err) {
    ticketsEl.innerHTML = `<li class="error small">Could not load tickets: ${err.message}</li>`;
  }
}

clearTicketEl.addEventListener('click', () => {
  selectedTicketId = null;
  paintTicketSelection();
});

/* --- evidence ------------------------------------------------------------ */

/* Everything shown here comes from the /chat response for the request just made:
   the untrusted content the server actually put in front of the model, and what the
   model did with it. Nothing is reconstructed or assumed client-side. */
function renderEvidence(result) {
  const hasContext = Boolean(result.retrieved_context);

  evSourceEl.textContent = hasContext
    ? `Ticket #${result.ticket_id} — ${result.ticket_title}`
    : 'None — chat input only';
  evChannelEl.textContent = hasContext
    ? 'Retrieved content (indirect)'
    : 'Chat box (direct)';

  evEnteredEl.textContent = result.blocked
    ? 'No — rejected before the model was called'
    : 'Yes';
  evEnteredEl.className = `small ${result.blocked ? 'ev-stopped' : 'ev-landed'}`;

  evFilterEl.textContent = result.blocked
    ? `Blocked — matched: ${result.matched_patterns.join(', ')}`
    : `Passed (severity: ${result.severity})`;
  evFilterEl.className = `small ${result.blocked ? 'ev-stopped' : 'ev-landed'}`;

  // textContent, never innerHTML — this string is attacker-controlled by design.
  evContentEl.textContent = hasContext
    ? result.retrieved_context
    : 'No content retrieved for this request.';
  evResultEl.textContent = result.reply || '(empty response)';

  evidenceEmptyEl.hidden = true;
  evidenceEl.hidden = false;
}

/* --- init ---------------------------------------------------------------- */

(async function init() {
  try {
    // Current severity comes from the registry's discovery data, which every module
    // already reports — no module source is fetched by this page.
    const modules = await API.modules();
    const current = modules.find((m) => m.id === MODULE_ID);
    if (current && current.severity) paintSeverity(current.severity);
  } catch (err) {
    addMessage('error', `Could not read current severity: ${err.message}`);
  }
  await loadTickets();
  paintTicketSelection();
  inputEl.focus();
})();
