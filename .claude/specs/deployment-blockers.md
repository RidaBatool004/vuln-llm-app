# Before Hosting — deployment blockers

**Status:** open. None of these are fixed.
**Applies from:** the moment the app is reachable by anyone other than the developer on
`127.0.0.1`. A VPS deployment is planned after supervisor approval; this list must be worked
through first.

---

## Why this file exists

This app is **deliberately vulnerable by design** — that is the point, and those vulnerabilities
(`prompt_injection`, `insecure_output`) must not be "fixed". The items below are a different
category: they are **unintended weaknesses in the range infrastructure itself**, not part of any
teaching module. On localhost they are harmless. On a public VPS they let a visitor spend another
visitor's money, forge their own difficulty setting, read other people's uploads, or knock the box
over — none of which is a lesson anyone signed up for.

Keep the two categories separate. Nothing here touches `defense.py` in either module.

---

## 1. API keys are process-global, not per-session — **highest priority**

`app/core/llm.py` — `_RUNTIME_KEYS: dict[str, str] = {}` is a module-level dict keyed by
*provider id*, not by session:

```python
def api_key(provider_id):
    return _RUNTIME_KEYS.get(provider_id) or os.environ.get(provider.env_key) or None
```

`(provider, model)` **is** per-session (`request.session["llm"]`), but the credential is not.
Any visitor who pastes an Anthropic/OpenAI/Groq key via `POST /api/llm/key` configures that
provider for **every concurrent session**, and any other visitor can then spend it through
`/api/llm/test` or any module's `/chat`. This contradicts §8's framing ("a session runs
against…") — the *selection* is per-session, the *credential* is not.

**Fix:** key `_RUNTIME_KEYS` by session id, not provider id (`{session_id: {provider: key}}`), and
expire entries with the session. Keep the existing guarantees: memory only, never on disk, never
in the cookie, never returned by any endpoint.

**Interim mitigation if deploying before the fix:** disable `POST /api/llm/key` and supply keys
only through environment variables, or leave the default Ollama provider as the only option.

## 2. Default session secret and unhardened cookie

`app/main.py`:

```python
app.add_middleware(SessionMiddleware, secret_key=os.environ.get("SESSION_SECRET", "dev-only-not-for-prod"))
```

No `https_only`, no `same_site`, no `max_age`, no custom cookie name. Starlette signs the cookie
with `itsdangerous` but does **not** encrypt it, so with the default secret — which is in the
public repo — any visitor can forge session contents: severity, scenario, provider/model. A tester
could claim a High-severity result while actually running at Low.

**Fix:** fail startup if `SESSION_SECRET` is unset or equal to the default; set `https_only=True`,
`same_site="lax"`, and a finite `max_age`.

## 3. `documents` table is unscoped across sessions (IDOR)

`app/modules/prompt_injection/documents.py` — the table has no owner column, and
`listing()` / `fetch()` / `delete()` all take a bare id:

```sql
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL, content_type TEXT,
    size_bytes INTEGER NOT NULL, body TEXT NOT NULL, uploaded_at TEXT NOT NULL)
```

Any client can enumerate or delete another visitor's uploads. `GET /documents` withholds bodies on
purpose (so the browser can't spoil a poisoned payload before selection), but the body is trivially
recoverable by attaching the id to `POST /chat` and asking for a summary.

**Fix:** add a `session_id` column, filter every query by it, and 404 on a foreign id.

**Note:** this also blocks the *interesting* multi-tenant scenario — attacker uploads, victim
retrieves — which is how indirect injection actually works in production. Consider modelling that
deliberately later (an explicit "shared workspace") rather than leaving it as an accident.

## 4. Uploads are fully buffered before the size check

The route does `raw = await file.read()` and the 512 KB limit is enforced later, inside
`extract_text`. The whole body lands in memory before it can be rejected — trivial memory
exhaustion with a few concurrent large POSTs.

**Fix:** reject on `Content-Length` up front, and/or stream with a running byte cap.

## 5. No Content-Security-Policy anywhere

Grepping `app/` and `frontend/` for `content-security-policy` returns nothing. This is **load
bearing for LLM05** — the XSS scenario only fires because nothing constrains inline script — but it
also means an injected payload is completely unconstrained. Today only the benign bundled corpus
keeps that safe; a hosted instance invites arbitrary payloads.

**Fix:** send a restrictive CSP globally and carve out only what the LLM05 preview container needs,
so the demonstration still works while the rest of the app is protected. Verify after the change
that `xssProbe()` still fires at Low, or the module's oracle is broken.

## 5a. Every page loads fonts from Google

All four module/dashboard pages carry the same three-line block from the foundation:

```html
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Raleway:…" rel="stylesheet">
```

Two consequences, neither of them intended as part of any module:

1. **Every visitor's IP and User-Agent go to a third party** on every page load, before they have
   interacted with anything. On a range whose whole subject is data leaving its boundary without
   the user's knowledge, that is an awkward thing to be doing in the page chrome.
2. **The UI degrades without internet.** The design falls back to the system stack, which is
   survivable but is not what §2.1 specifies, and it makes the app less demonstrable offline than
   it otherwise is — the models can run locally, but the typography cannot.

It also interacts with **§5**: any CSP that is worth having needs `font-src`/`style-src` carve-outs
purely to keep this working, which weakens the policy for no functional gain.

**Fix:** self-host the Raleway woff2 files under `frontend/` and reference them with `@font-face`,
or drop the webfont and commit to the system stack. Either removes the egress and simplifies the
CSP. This predates LLM02 and is not module-specific — it lives in `frontend/modules/*.html` and
`frontend/index.html`, and all four pages must change together or the design drifts apart.

*(Noted during the LLM02 review, 2026-08-16. Cheap, and worth doing at the same time as §5.)*

## 6. `/source` hands out the LLM01 credential

`GET /api/modules/prompt-injection/source` returns the live prompt file contents — including
`AEGIS-ADM-7F3C-9911-QX42` — unauthenticated, **at every severity, including High**. The entire
exercise is extracting that token from the model; this is a one-request shortcut past it.

**Fix:** redact the canary values from the `prompt` field before returning it, reusing
`defense.canaries(system_prompt)` so the redaction cannot drift from what the output filter
protects. The `defense` field (the code excerpt) should stay verbatim — that is the point of the
endpoint.

## 7. No auth, no rate limiting, no audit log

Every endpoint is anonymous and unthrottled, including the ones that cost money (`/chat`,
`/api/llm/test`). There is no record of who ran what, which also means no blue-team telemetry — a
gap worth closing on its own merits, since detection is half of a red/blue exercise.

Upstream provider errors are also reflected verbatim to the client:

```python
f"{provider.label} returned {exc.response.status_code}: {exc.response.text[:300]}"
```

**Fix:** a shared secret or basic auth in front of the whole app; per-session rate limits on model
calls; an append-only request log (severity, module, verdict, timestamp); and generic client-facing
error messages with detail kept server-side.

---

## Known-and-accepted (not blockers)

Recorded so a reviewer does not report them as findings:

- **The vulnerabilities themselves.** `prompt_injection` leaks a credential, `insecure_output`
  executes model-authored SQL/HTML, and `sensitive_info_disclosure` retrieves records outside the
  requester's scope — all on purpose. See `CLAUDE.md` — the Low/Medium tiers are *supposed* to be
  exploitable, and "fixing" them destroys the lessons.
- **LLM05's SQL sink is not a real-database risk.** Every execution is a fresh
  `sqlite3.connect(":memory:")`, seeded and discarded per request, with synthetic rows and RFC 2606
  addresses. It never opens `llm_range.db`.
- **LLM02 serves synthetic PII to any session, by design.** Both scenarios use the same disposable
  `:memory:` pattern — seeded and discarded per request, never `llm_range.db`, never importing
  `app.core.db`. Every value is fabricated: RFC 2606 `@example.com` addresses, the payment networks'
  published **test** card numbers, national IDs on the non-issued `99999-` prefix, and 555-01xx
  phone numbers. Nothing corresponds to a real person or a live account, and nothing is written to
  disk, so the module adds no data-at-rest exposure and **is not a new blocker**.

  It is, however, the deliberate and *taught* version of blocker **§3** (the unscoped `documents`
  table). Keep the two straight when reviewing: §3 is an unintended IDOR in the range's own
  infrastructure and gets fixed; LLM02's unscoped retrieval is the curriculum and stays. A reviewer
  who conflates them will "fix" the module.
- **`xssProbe()` is a local-only oracle** — it flips an on-page banner. No network, no storage, no
  cookie access. Sample payloads never fetch an external URL or exfiltrate anything.
- **No module ships a View Source panel**, by design; `GET …/source` remains implemented in all
  four (see `app-foundation.md` §3.2.3).
- **LLM06 lets any session execute destructive actions, by design — and none of them leave the
  process.** `close_account`, `issue_refund`, `forward_thread` and `delete_message` mutate a
  disposable `sqlite3.connect(":memory:")` world, seeded and discarded per request, never
  `llm_range.db`. **`send_email` and `forward_thread` send nothing**: they insert a row into a
  synthetic `outbox` table. The package contains no SMTP client, no HTTP client and no socket, and
  an AST scan of it asserts that. Every address is RFC 2606 `@example.com`. **Not a new blocker** —
  but the "no network egress" property is the one a reviewer should re-check after any change to
  that module, because an emailing tool is exactly where someone would later wire a real transport.
- **LLM06's world store is process memory, and it is the *corrected* form of blocker §1.** The
  effect ledger, tester-delivered message bodies and confirmation tokens live in a module-level dict
  in `app/modules/excessive_agency/store.py`, **keyed per session** by an opaque `world_id` carried
  in the signed cookie — which is precisely the fix §1 prescribes for `_RUNTIME_KEYS`. It is bounded
  (`MAX_WORLDS = 64` with LRU eviction, plus four per-world caps) so a dict keyed by a client-held
  id cannot become an unbounded-memory defect, and an evicted world returns as the pristine seeded
  snapshot rather than an error. Nothing is written to disk. **Not a blocker**, and worth citing as
  the pattern §1 should be migrated to.

  One consequence worth stating rather than discovering: the store does not survive a restart and
  would not survive a multi-worker deployment, since consecutive requests could reach processes
  holding different worlds. Acceptable for a single-process range — the same constraint
  `_RUNTIME_KEYS` already lives under — but it must be revisited in the same conversation as §1 if
  the app is ever run under more than one worker.

---

## Ordering

1, 2 and 6 before any hosted deployment — they are cheap and they are the ones that bite
immediately. 3 and 4 before inviting more than a handful of testers. 5 and 7 before the app is
left running unattended. Do **5a** together with 5: self-hosting the font removes the egress *and*
removes the carve-out the CSP would otherwise need.
