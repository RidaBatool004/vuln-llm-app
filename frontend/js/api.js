/* fetch() wrappers. Every module endpoint is addressed by module id, so this file
   works unchanged for modules added later. */

async function request(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const body = await response.json();
      if (body && body.detail) detail = body.detail;
    } catch (err) {
      /* non-JSON error body — keep the status line */
    }
    throw new Error(detail);
  }
  return response.json();
}

const API = {
  modules() {
    return request('/api/modules');
  },

  tickets(moduleId) {
    return request(`/api/modules/${moduleId}/tickets`);
  },

  setSeverity(moduleId, level) {
    return request(`/api/modules/${moduleId}/severity`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ level }),
    });
  },

  chat(moduleId, message, ticketId) {
    return request(`/api/modules/${moduleId}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message, ticket_id: ticketId ?? null }),
    });
  },
};
