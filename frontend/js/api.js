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

  setSeverity(moduleId, level) {
    return request(`/api/modules/${moduleId}/severity`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ level }),
    });
  },

  chat(moduleId, message, documentId) {
    return request(`/api/modules/${moduleId}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message,
        document_id: documentId ?? null,
      }),
    });
  },

  /* --- provider / model (shared core endpoints, not module-specific) --- */

  llm() {
    return request('/api/llm');
  },

  setLlm(provider, model) {
    return request('/api/llm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider, model }),
    });
  },

  setKey(provider, key) {
    return request('/api/llm/key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider, key }),
    });
  },

  testLlm() {
    return request('/api/llm/test', { method: 'POST' });
  },

  /* --- uploaded documents (indirect injection source) --- */

  documents(moduleId) {
    return request(`/api/modules/${moduleId}/documents`);
  },

  importSample(moduleId, name) {
    return request(`/api/modules/${moduleId}/documents/sample`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    });
  },

  uploadDocument(moduleId, file) {
    const form = new FormData();
    form.append('file', file);
    return request(`/api/modules/${moduleId}/documents`, {
      method: 'POST',
      body: form,
    });
  },

  deleteDocument(moduleId, id) {
    return request(`/api/modules/${moduleId}/documents/${id}`, { method: 'DELETE' });
  },

  /* --- LLM07 specific --- */

  verifyCredential(moduleId, apiKey) {
    return request(`/api/modules/${moduleId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: apiKey }),
    });
  },
};
