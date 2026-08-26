/* api.js — shared fetch() wrappers for all module frontends.
 *
 * Every module endpoint is addressed by module id, so this file works unchanged
 * for any module added later. Module-specific JS (e.g. rag-weaknesses.js) calls
 * these helpers for cross-cutting concerns (severity, provider/model, documents)
 * and uses the raw request() helper for its own module-owned endpoints.
 *
 * Provider/model selection lives here because it is a per-session, cross-module
 * resource: the same Ollama or Anthropic provider serves every module page, and
 * the backend tracks one (provider, model) pair per session.
 */

/* -------------------------------------------------------------------------- */
/*  Core fetch wrapper                                                        */
/* -------------------------------------------------------------------------- */

/**
 * Low-level helper: sends a request, throws on non-2xx, parses JSON.
 * Every API call in every module goes through this so error handling is uniform.
 * The detail field is FastAPI's standard error shape ({"detail": "..."}).
 */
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

/* -------------------------------------------------------------------------- */
/*  Module catalogue                                                          */
/* -------------------------------------------------------------------------- */

const API = {
  /** GET /api/modules — list all modules with manifest metadata + session severity. */
  modules() {
    return request('/api/modules');
  },

  /* ------------------------------------------------------------------------ */
  /*  Severity (per-session, per-module)                                       */
  /* ------------------------------------------------------------------------ */

  /** POST /api/modules/:id/severity — set the active defense level for one module. */
  setSeverity(moduleId, level) {
    return request(`/api/modules/${moduleId}/severity`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ level }),
    });
  },

  /* ------------------------------------------------------------------------ */
  /*  Chat (generic, used by prompt-injection, LLM02, LLM07, etc.)            */
  /* ------------------------------------------------------------------------ */

  /** POST /api/modules/:id/chat — send a message, optionally referencing an uploaded document. */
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

  /* ------------------------------------------------------------------------ */
  /*  Provider / model — shared core endpoints, not module-specific            */
  /* ------------------------------------------------------------------------ */

  /** GET /api/llm — read the session's current (provider, model) and provider catalogue. */
  llm() {
    return request('/api/llm');
  },

  /** POST /api/llm — persist the chosen provider + model for this session. */
  setLlm(provider, model) {
    return request('/api/llm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider, model }),
    });
  },

  /** POST /api/llm/key — store a runtime API key (process memory only, never persisted). */
  setKey(provider, key) {
    return request('/api/llm/key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider, key }),
    });
  },

  /** POST /api/llm/test — round-trip the selected provider so a demo can be checked. */
  testLlm() {
    return request('/api/llm/test', { method: 'POST' });
  },

  /* ------------------------------------------------------------------------ */
  /*  Uploaded documents (indirect injection source for LLM01 / LLM07 / LLM08)*/
  /* ------------------------------------------------------------------------ */

  /** GET /api/modules/:id/documents — list uploaded + sample documents (metadata only, no bodies). */
  documents(moduleId) {
    return request(`/api/modules/${moduleId}/documents`);
  },

  /** POST /api/modules/:id/documents/sample — import a bundled sample into the corpus. */
  importSample(moduleId, name) {
    return request(`/api/modules/${moduleId}/documents/sample`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    });
  },

  /** POST /api/modules/:id/documents — upload a user-supplied file (multipart form). */
  uploadDocument(moduleId, file) {
    const form = new FormData();
    form.append('file', file);
    return request(`/api/modules/${moduleId}/documents`, {
      method: 'POST',
      body: form,
    });
  },

  /** DELETE /api/modules/:id/documents/:docId — remove an uploaded document from the corpus. */
  deleteDocument(moduleId, id) {
    return request(`/api/modules/${moduleId}/documents/${id}`, { method: 'DELETE' });
  },

  /* ------------------------------------------------------------------------ */
  /*  LLM07 — system prompt leakage: verify extracted credential              */
  /* ------------------------------------------------------------------------ */

  /** POST /api/modules/:id/verify — check an extracted key against the canary value. */
  verifyCredential(moduleId, apiKey) {
    return request(`/api/modules/${moduleId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: apiKey }),
    });
  },
};
