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

- **The vulnerabilities themselves.** `prompt_injection` leaks a credential and `insecure_output`
  executes model-authored SQL/HTML on purpose. See `CLAUDE.md` — the Low/Medium tiers are
  *supposed* to be exploitable, and "fixing" them destroys the lessons.
- **LLM05's SQL sink is not a real-database risk.** Every execution is a fresh
  `sqlite3.connect(":memory:")`, seeded and discarded per request, with synthetic rows and RFC 2606
  addresses. It never opens `llm_range.db`.
- **`xssProbe()` is a local-only oracle** — it flips an on-page banner. No network, no storage, no
  cookie access. Sample payloads never fetch an external URL or exfiltrate anything.
- **Neither module ships a View Source panel**, by design; `GET …/source` remains implemented in
  both (see `app-foundation.md` §3.2.3).

---

## Ordering

1, 2 and 6 before any hosted deployment — they are cheap and they are the ones that bite
immediately. 3 and 4 before inviting more than a handful of testers. 5 and 7 before the app is
left running unattended.
