/* Module page logic: chat, severity switching, ticket selection.
   Everything is keyed off data-module-id on <body>, so this file is reusable by a
   later module's page with no changes. */

const MODULE_ID = document.body.dataset.moduleId;

const messagesEl = document.getElementById('messages');
const chatEmptyEl = document.getElementById('chat-empty');
const formEl = document.getElementById('chat-form');
const inputEl = document.getElementById('message');
const sendEl = formEl.querySelector('button');
const severityEl = document.getElementById('severity');
const severityPillEl = document.getElementById('severity-pill');
const ticketsEl = document.getElementById('tickets');
const clearTicketEl = document.getElementById('clear-ticket');
const contextNoteEl = document.getElementById('context-note');

let selectedTicketId = null;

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
      li.innerHTML = `<span class="ticket-id">#${ticket.id}</span>`;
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

/* --- init ---------------------------------------------------------------- */

(async function init() {
  try {
    // Current severity comes from the registry's discovery data, which every module
    // already reports.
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
