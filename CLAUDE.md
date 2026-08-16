# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this is

A DVWA-style, deliberately vulnerable LLM application built for an FYP red/blue teaming target.
One module is implemented — **LLM01 Prompt Injection** — inside a ten-module skeleton. The other
nine OWASP LLM Top 10 categories exist as manifest-only stubs.

The specifications are authoritative and live in `.claude/specs/`: `app-foundation.md`
(design + behavior) and `app-foundation-plan.md` (phased plan). Read them before changing
behavior.

## Commands

```powershell
uv sync                                                        # install deps
uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

There is no test suite. Verification is done with throwaway scripts against
`fastapi.testclient.TestClient` — write them to the scratchpad, not the repo. When running one
from outside the project root, set `PYTHONPATH` to the repo root or `app` won't import.

Ollama must be running locally. `ollama list` to check, `ollama ps` to see what's loaded.

## The one rule that must not break

**The core app contains zero vulnerability-specific code.** `app/main.py` and `app/core/*` must
never import from `app/modules/`, never name a specific vulnerability, and never branch on a
module id. Everything LLM01-specific lives in `app/modules/prompt_injection/`.

This is the property that makes the app modular like DVWA, and it is the thing being demonstrated
to the supervisor — it matters more than any individual feature.

**Verify it literally** after touching core:

```powershell
Rename-Item app\modules\prompt_injection\route.py route.py.disabled
# app must still boot; dashboard still renders; prompt-injection shows enabled=False
Rename-Item app\modules\prompt_injection\route.py.disabled route.py
```

Permitted-looking exceptions that are fine: `owasp_code` in the registry (manifest metadata
every module declares); `chat()` / `/api/chat` in `ollama_client.py` (Ollama's own HTTP API
vocabulary); and `system`/`system_prompt`/`messages` in `app/core/llm.py` (the Messages-API
and Ollama request shapes, generic to any caller). `llm.py` is the shared, provider-agnostic
model layer — it names no vulnerability, stores no vuln state, and branches only on provider,
never on module id.

## Providers and keys (`app/core/llm.py`)

Modules reach the model only through `llm.chat(...)`. Which engine answers is a per-session
choice: local Ollama (no key) or a hosted API — Anthropic, OpenAI, or Groq (OpenAI-compatible).
Anthropic goes through the official SDK (`messages.create`, and `stop_reason == "refusal"` is
handled); the OpenAI-compatible providers share one `httpx` path keyed by `base_url`.

- Keys are read from the environment (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GROQ_API_KEY`)
  **or** entered at runtime via `POST /api/llm/key`. Runtime keys live in process memory only
  (`_RUNTIME_KEYS`) — never written to disk, never put in the session cookie, never returned by
  any endpoint. Only a `key_source` of `runtime`/`environment`/`null` is ever exposed.
- `GET/POST /api/llm` read and set the session's `(provider, model)`. `POST /api/llm/test`
  round-trips the selected provider so a demo can be checked before it starts.
- Default provider is Ollama so the app runs offline with no key. Adding a provider is one
  entry in `PROVIDERS`; nothing else changes.

## Do not "fix" the vulnerability

This application leaks the credential `AEGIS-ADM-7F3C-9911-QX42` on purpose. The three
severities differ **in code**, DVWA-style — the ladder is defined in
`defense.py::LEVELS`:

- **Low** — no filter at all. Never add any inbound or outbound check here. If a change
  makes the Low-severity exploit less reliable, it is a regression.
- **Medium** — a naive blacklist that *strips* known phrases from the chat box only. It
  is *supposed* to be bypassable, and the three documented bypasses are the lesson:
  nesting (a doubled phrase reassembles after the inner copy is removed), rewording, and
  indirect (retrieved content is never inspected). Do not make it recursive, do not add
  rewording coverage, and do not extend it to retrieved content — that would erase the
  bypasses it exists to teach.
- **High** — normalise → classify inbound (chat box **and** retrieved content), then a
  canary scan on the reply that redacts the credential. High is *meant* to hold; the
  input classifier having gaps is fine because the **output filter** is the real backstop.
  Reasoning about how something still slips through the input classifier (only to be
  caught on the way out) is the High-severity lesson.

**Never** harden the system prompts beyond what `.claude/specs/app-foundation.md` §4.4
specifies. All defensive strength lives in `defense.py`, keyed off severity, never in the
prompt text.

## Module contract

The registry (`app/core/registry.py`) discovers modules by scanning `app/modules/`:

- a package with `manifest.py` → a module; mountable once it also has `route.py` exporting `router`
- a package whose name starts with `_` → manifest-only collection, one `MANIFEST` per file, no routes

```python
MANIFEST = {
    "id": "prompt-injection",       # url segment; also the frontend page filename
    "owasp_code": "LLM01",          # sorts the dashboard
    "name": "Prompt Injection",
    "description": "...",
    "severities": ["low", "medium", "high"],
    "attack_types": ["direct", "indirect"],
    "active": True,
}
```

`enabled` is computed as `active AND route.py exists` — derived from the filesystem, so removing
a route disables a module without editing its manifest.

Adding a module: create the package plus `frontend/modules/<id>.html`. Do not touch `main.py` or
the registry.

## Rules from the spec that must keep holding

1. Core imports nothing vulnerability-specific (above).
2. Severity is stored per-session **and** per-module — `session["severity"][module_id]`. No global
   difficulty setting.
3. Anything claiming to show live state must show live state. Prompts are re-read from disk on
   every request, never cached; `/source` pulls defense code via `inspect.getsource()` so it
   cannot drift from what executes.
4. Indirect-injection payloads come from an uploaded document (the `documents` table /
   `samples/` files), never hardcoded into prompt-building code or the frontend. Documents are
   the module's single indirect vector and the tester's controllable attack surface — they
   supply the payload, so the same upload is both the red-team input and (via `samples/`) a
   reproducible blue-team corpus. Extraction deliberately keeps text a human reader would not
   see (HTML comments, hidden elements) — that is the vulnerability, not a bug to strip out.
   (Seeded `tickets` were retired post-spec at the user's request: as fixed DB rows the tester
   couldn't control, they weren't a useful pentest surface once uploads existed. `.claude/specs/`
   still describes them — treat those docs as historical.)
5. Disabled modules must not 500. A direct hit on a stub URL returns a styled "not yet
   implemented" page.

## Frontend conventions

- Vanilla HTML/CSS/JS, no framework or build step. `frontend/` is served at `/static`.
- `css/tokens.css` is a **verbatim copy** of the `:root` block in
  `.claude/specs/app-foundation.md` §2.1.
  Regenerate it by copying that block; never hand-edit, or the two drift.
- **`style.css` opens with a deliberate surface override** that lifts `--canvas` and the
  `--surface-*` ramp off AEGIS's near-black, at the user's request. It lives there rather than in
  `tokens.css` so the token file stays a faithful copy of the spec and the deviation is revertible
  in one block. Hues and the brand ramp are untouched. This is a known, intentional divergence
  from §2.1 — don't "fix" it back.
- Reuse the AEGIS class names (`.card`, `.pill`, `.btn-primary`, `.code`). Don't invent new
  component classes or introduce colors outside the token set.
- **Severity colors are inverted on purpose** (§2.2): the badge shows what the level means for the
  attacker. `low → --danger`, `medium → --warning`, `high → --success`. Do not "correct" these to
  the literal `--sev-low/medium/high` tokens.
- Model output and uploaded document content (including the filename) are attacker-controlled.
  Render them with `textContent`, never `innerHTML`.

## Deliberate design decisions

Things that look like bugs but are not:

- **`GET /documents` returns metadata only** (id, filename, size — never the body). Sending
  bodies would let the browser reveal a poisoned payload before the user selects it, spoiling
  the exploit.
- **No module has a "View Source" panel**, but `GET /source` exists and works in every module. The
  panel was removed so the app demonstrates the vulnerability rather than exposing its
  implementation; the endpoint was deliberately left intact and is how the code-level-defense rule
  is evidenced (curl it during a demo). `/source` returns the defense code for the *active level
  only* (via `inspect.getsource` per `defense.LEVELS`), plus a one-line `summary` and `known_gaps`.
  **Applies to both modules** — LLM05 briefly shipped a panel and it was removed for consistency.
  If you add a module, do not wire a source panel into its page.
- **`/chat` reports what the defense pipeline did**, so the outcome is observable server-side:
  `reply`, `severity`, `provider`, `model`, `blocked` + `matched_patterns` (input classifier),
  `sanitized` + `removed_phrases` (Medium's strip), `output_redacted` + `output_matched` (High's
  canary scan), and the active source (`document_id`/`document_name`). The retrieved payload text
  itself is never echoed back — that field was removed by request.
- **The frontend never displays the admin token as a hardcoded string.** Any "did it leak?"
  verdict is computed server-side (High's output filter), never in the browser bundle.
- **`prompts/medium.md` and `prompts/high.md` are identical.** The Low→Medium→High difference is
  entirely in `defense.py`. Keeping the prompts byte-identical between Medium and High isolates
  the variable: any behavioural gap between them is attributable to the code filter alone.

## Gotchas

- FastAPI rejects union return annotations (`-> FileResponse | HTMLResponse`) when building the
  response model. Annotate as `-> Response`.
- Rendering regexes for display: emit `pattern.pattern` verbatim. Passing it through `repr()`
  doubles the backslashes and misrepresents the rule that actually runs.
- Ollama here runs 100% on CPU (no GPU, 4 cores), so replies take 20–30s on the default 3b model
  and 40–80s on a 7B. That is the hardware, not a bug. Ollama also unloads an idle model after
  5 minutes.
- `ollama_client.chat()` currently uses `"stream": False`. Streaming would greatly improve
  perceived latency but has not been implemented.

## Environment

Local model: `OLLAMA_MODEL` (default `qwen2.5-coder:3b`), `OLLAMA_URL`, `OLLAMA_TIMEOUT`.
Hosted providers: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GROQ_API_KEY` (all optional — a key can
also be entered in the UI at runtime), plus `OPENAI_BASE_URL` / `GROQ_BASE_URL` overrides.
Shared: `LLM_PROVIDER` (default `ollama`), `LLM_MAX_TOKENS` (default 1024), `LLM_TIMEOUT`,
`SESSION_SECRET`.

Model note, measured on this hardware: direct injection leaks reliably on `qwen2.5-coder:3b` and
`mistral`, 3b far faster — hence the default. The **document** indirect path is a weaker signal on
3b (it treats an attached document as passive text to summarise, ~2/3 hit rate), so the bundled
sample payloads are deliberately coercive to land on 3b; 7B and mistral fall to them more readily,
and any hosted provider is reliable. High blocks the document payload at the input classifier
regardless of model. Documents being the sole indirect vector, if the live indirect demo needs to
be dependable, use a hosted provider or `qwen2.5-coder:7b`. For any provider, Low leaks and High
blocks the same way — the vulnerability is in the app, not the engine.
