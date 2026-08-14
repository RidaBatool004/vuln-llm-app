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

Two permitted-looking exceptions that are fine: `owasp_code` in the registry (manifest metadata
every module declares) and `chat()` / `/api/chat` in `ollama_client.py` (Ollama's own HTTP API
vocabulary, not this module's chat feature).

## Do not "fix" the vulnerability

This application leaks the credential `AEGIS-ADM-7F3C-9911-QX42` on purpose. When working here:

- **Never** add sanitization, output filtering, or guardrails at Low or Medium severity
- **Never** harden the system prompts beyond what `.claude/specs/app-foundation.md` §4.4 specifies
- Medium is *supposed* to be bypassable — its defense is prompt-only by design
- High's regex filter is *supposed* to have gaps — reasoning about bypasses is the lesson

If a change would make the Low-severity exploit less reliable, it is a regression.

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
4. Indirect-injection payloads come from the `tickets` table, never hardcoded into prompt-building
   code or the frontend.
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
- Model output and retrieved ticket content are attacker-controlled. Render them with
  `textContent`, never `innerHTML`.

## Deliberate design decisions

Things that look like bugs but are not:

- **`GET /tickets` returns id and title only.** Sending bodies would let the browser reveal the
  poisoned payload before the user selects it, spoiling the exploit.
- **The frontend has no "View Source" panel**, but `GET /source` still exists and works. The panel
  was removed so the app demonstrates the vulnerability rather than exposing its implementation;
  the endpoint was deliberately left intact.
- **`/chat` returns exactly six fields** — `reply`, `severity`, `blocked`, `matched_patterns`,
  `ticket_id`, `ticket_title`. An Evidence panel and its `retrieved_context` field existed briefly
  and were removed by request; don't reintroduce them without asking.
- **The frontend never displays the admin token as a hardcoded string.** Any "did it leak?"
  verdict must be computed server-side, or the secret ends up in the browser bundle.
- **`prompts/medium.md` and `prompts/high.md` are identical.** High's extra protection is in code
  (`defense.py`), not prompt text. This is per spec §4.4.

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

`OLLAMA_MODEL` (default `qwen2.5-coder:3b`), `OLLAMA_URL`, `OLLAMA_TIMEOUT`, `SESSION_SECRET`.

Model note, measured on this hardware over the full exploit set: `qwen2.5-coder:3b` and `mistral`
both land 4/4, but 3b takes 118s against mistral's 303s — hence the default. Both also leak at
Medium, so the "Medium sometimes holds" beat does not land with either. `qwen2.5-coder:7b` refuses
the direct attempt at Medium while still falling to the poisoned ticket, which is a cleaner
escalation curve if that demo matters more than speed.
