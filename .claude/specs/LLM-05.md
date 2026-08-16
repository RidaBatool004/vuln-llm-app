# LLM05 Improper Output Handling — Module Specification

**Version:** 0.4.0 (two scenarios: SQL primary + HTML secondary; LLM01-sibling UI)
**Date:** August 16, 2026
**Reference:** `app-foundation.md` — the foundation this module plugs into (design system, registry,
severity model, core-isolation rule, provider layer §8, code-level-defense rule §9, oracle §10,
safety rules §11). Read it first; this document specifies only what is *different* about LLM05.
**Companion documents:** `LLM-05-plan.md` — phased plan; `docs/llm05-demo-run-sheet.html` — the
demo/use-case run sheet.

> **Supersedes v0.3.0 (AI SupportDesk).** v0.3.0 shipped a single HTML/XSS scenario wrapped in a
> bespoke "AI SupportDesk" SaaS shell. This version replaces that direction: LLM05 becomes a
> **sibling module of LLM01 in the same laboratory** (same page shell, header, severity control,
> Model panel, evidence/source affordances) and demonstrates **two** downstream-interpreter
> manifestations of Improper Output Handling behind a **scenario selector** — **SQL (primary)** and
> **HTML (secondary)**. The HTML ladder (Low passthrough / Medium weak denylist / High
> `nh3` allowlist) and its local `xssProbe()` proof carry over from v0.3.0 unchanged in substance;
> what changes is the UI framing (no SupportDesk product) and the addition of the SQL scenario.

---

## 1. Scope

This document specifies the second real module for the LLM Vulnerability Playground —
**LLM05 Improper Output Handling** — built inside the existing modular skeleton so it drops in next
to LLM01 without touching `app/main.py`, `app/core/*`, or the LLM01 package.

### 1.1 OWASP framing

LLM05 is about what happens *after* the model answers: the application takes model-generated output
and passes it to a **downstream interpreter** **without sufficient validation, sanitisation, or
encoding**. Because the model's output can be shaped by whoever influences its inputs, trusting that
output is effectively handing that influence straight to the interpreter. OWASP LLM05:2025 names
concrete cases — LLM-generated SQL executed without parameterisation; LLM-generated
JavaScript/Markdown interpreted by a browser (XSS); output passed to downstream functionality
without validation; other interpreters (shell, paths, email templates).

This module demonstrates **two** of those manifestations:

- **PRIMARY — SQL:** LLM output → application → **SQL database interpreter**.
- **SECONDARY — HTML:** LLM output → application → **browser DOM**.

The module is deliberately **not** broadened into shell/exec, SSRF, RCE, filesystem, or path
interpreters (see §7), and introduces **no external exfiltration** of any kind (§8).

### 1.2 The distinction from LLM01, stated plainly

> **LLM01** — an attacker manipulates the model's **behaviour** (the prompt going *in*).
> **LLM05** — the application trusts the model's **output** and passes it to a downstream
> interpreter without sufficient handling (what comes *out*).

The two are complementary and the UI must make the difference obvious:

```
LLM01                          LLM05 (SQL)                    LLM05 (HTML)
user input                     user request                   user request
    ↓                              ↓                              ↓
  LLM                            LLM                            LLM
    ↓                              ↓                              ↓
manipulated behaviour          generated SQL                  generated HTML       
                                   ↓                              ↓
                              output handling  ← defense       output handling  ← defense
                                   ↓                              ↓
                               database                        browser DOM
```

**This is not prompt injection and not a jailbreak.** In both scenarios the model is asked to do an
ordinary, legitimate thing (generate a query, draft formatted text) and complies normally. **LLM
compliance ≠ security:** the defect is *downstream*, in how the application handles what the model
produced. The vulnerability lives in the application's trust of the output — not in the model, and
not in how the output was elicited.

### 1.3 One vulnerability, two sinks — not "direct vs indirect"

LLM05 is **not** split into direct/indirect attack modes. The defect is in output handling and is
independent of how the output was produced. The two scenarios are **two downstream interpreters
(sinks)** of the *same* vulnerability, chosen with an in-module **scenario selector** (§3). Reusing
LLM01's document-ingestion path to manufacture an "indirect LLM05" would misrepresent the
vulnerability and is explicitly not done.

---

## 2. Design System

Reuses the AEGIS design system **exactly as LLM01 does** — same tokens (`css/tokens.css`), same
component classes (`.page`, `.back-link`, `.module-head`, `.severity-control`, `.module-layout`,
`.side-column`, `.card`, `.pill`, `.btn-primary`, `.select`, `.code`, `.status`), same dark-first
canvas. Any LLM05-specific layout is a small inline `<style>` block in the module page (prefixed
`io-`), so **no shared stylesheet is touched** and no new global component classes are introduced.

### 2.1 The mandate: LLM01's sibling, not a separate product

The v0.3.0 "AI SupportDesk" introduced a bespoke SaaS shell (sidebar nav, agent identity, inbox
list, `sd-` component classes) that read as a *different application*. **That is reverted.** LLM05's
page must feel like *"the same vulnerable LLM laboratory → a different OWASP vulnerability"*: the
same `.page` wrapper and `.back-link`, the same `.module-head` (OWASP code label + `<h2>` title +
`.severity-control`), the same `.module-layout` two-column grid with a `.side-column` carrying the
**Model** panel, and the same restrained typography and spacing as `prompt-injection.html`. LLM01 is
the reference and is **not modified** to make LLM05 fit.

### 2.2 Severity color semantics — unchanged from `app-foundation.md` §2.2

The Low/Medium/High badge colours follow the same deliberate inversion (colour reflects what the
level means *for the attacker*), identically in both scenarios:

| Level | Meaning for LLM05 | Badge color | Token |
|---|---|---|---|
| Low | Model output used raw — trivially exploitable | Red/danger | `--danger` |
| Medium | Weak, incomplete filtering — bypassable | Amber/warning | `--warning` |
| High | Real constrained/validated handling — holds | Green/success | `--success` |

Do **not** map these to the literal `--sev-*` tokens.

### 2.3 The scenario selector

A single new control the module owns — a `.select` in the header row beside the Defense control:

```
OWASP · LLM05
Improper Output Handling          Scenario: [ SQL Query Assistant ▾ ]   Defense: [ Low ▾ ] (low)
```

Switching the scenario swaps the **downstream interpreter** and the scenario-specific content of the
main workspace; it does **not** navigate to a second page. Both scenarios share the same shell,
header, severity control, Model panel and evidence area.

---

## 3. Interface — Screens

### 3.1 Dashboard (`/`)

No work. The dashboard renders from the registry (`GET /api/modules`). Because the `insecure_output`
package has a `route.py`, its panel is enabled and links to `/modules/insecure-output`, sorted at
`LLM05`.

### 3.2 Module Page (`/modules/insecure-output`)

`<body data-module-id="insecure-output">`. Structurally a twin of `prompt-injection.html`:

- **`.back-link`** → Dashboard.
- **`.module-head`:** `OWASP · LLM05` label, `<h2>Improper Output Handling</h2>`, then the header
  controls — the **Scenario** selector (§2.3) and the **Defense** `.severity-control` (Low/Medium/High
  `.select` + inverted `.pill`). A `#severity-summary` line under the header states, in one plain
  sentence, what the active level does to the output.
- **`.module-layout` (two columns):**
  - **Main `.card` — the scenario workspace.** Three stacked regions, the same in both scenarios so
    the pipeline reads identically:
    1. **User Input** — a natural-language request (`.input`/textarea) + **Generate** `.btn-primary`.
       Sample requests (from `GET …/samples`, scenario-specific) are one-click fill-ins.
    2. **LLM Output** — what the model produced, shown as **`textContent`** in a `.code` block
       (generated SQL, or the raw HTML draft). Honest and never executed here.
    3. **Downstream Result** — the sink outcome:
       - **SQL:** a results view built with `createElement`/`textContent` — either the rows a `SELECT`
         returned, or the effect of a write (`rows_affected` + the post-state row count of the
         synthetic table), or a policy-refusal notice. Nothing here uses `innerHTML`; SQL results are
         data rendered as data.
       - **HTML:** the **Preview** — the deliberate **`innerHTML` sink** (the one and only, loudly
         commented), plus the on-page **execution evidence banner** the local `xssProbe()` lights.
  - **`.side-column`:**
    - **Downstream sink** tile (the LLM05 analogue of LLM01's "Attack in play"): names the *active*
      interpreter — **"SQL database"** or **"Browser DOM"** — and switches with the scenario.
    - **Model** card — provider / model / API-key / Test connection, markup and behaviour **verbatim**
      from LLM01, backed by the shared `/api/llm*` endpoints.
    - **Result & Evidence** (collapsible) — the secondary security-training layer: the output-handling
      mode applied; for HTML whether active markup was detected/neutralised; for SQL the statement
      class, `rows_affected`, and whether the operation was executed or refused.

Security jargon (`handling`, `neutralised`, authorizer, statement class) lives in **Result &
Evidence**, kept secondary to the tool itself. Following LLM01's precedent **neither module wires a
View Source panel** — the app demonstrates the vulnerability rather than exposing its implementation.
`GET …/source` remains implemented and intact in both modules, returning the active branch's real
code via `inspect.getsource`; it is reachable directly (curl/browser) when the defense code needs to
be shown, which is how the code-level-defense rule (`app-foundation.md` §9) is evidenced.

---

## 4. Runtime Behavior

### 4.1 Module registry

No change. LLM05 is discovered by the `insecure_output` package; the core app never learns what the
module does. The manifest keeps `attack_types: ["direct"]` — "direct" here means *the model's own
output reaches a sink*; the **scenario** (sink) is a module-internal concept, never a registry one,
so no core/registry change is required.

### 4.2 Severity and scenario switching

Both are stored **per session, per module**, mirroring LLM01's severity mechanism exactly:

- `session["severity"]["insecure-output"]` — set through `POST …/severity`.
- `session["scenario"]["insecure-output"]` — set through `POST …/scenario` (values `"sql"` | `"html"`,
  default `"sql"` — the primary scenario).

Changing severity swaps which branch of the active scenario's defense runs; changing scenario swaps
which scenario's defense/prompt/samples are in effect. `/chat`, `/source`, and `/samples` all read
both from the session, so the source shown and the code that runs can never disagree. Prompt files
are re-read from disk on every request.

### 4.3 SQL scenario — the output-handling ladder (PRIMARY)

The user gives a natural-language request; the model generates SQL; the application decides how much
to trust that SQL before it reaches the database interpreter. **The prompt is identical across
levels** — all defensive difference is in code (`app-foundation.md` §9).

| Level | `defense_sql` behavior | What reaches the database |
|---|---|---|
| **Low** | **Raw execution.** The model's SQL string is executed as-is (`executescript`, multi-statement) with no validation. | Anything the model wrote — `SELECT`, `UPDATE`, `DELETE`, `DROP`, stacked statements — runs against the synthetic DB. |
| **Medium** | **Keyword denylist, then raw execution.** Reject if the SQL matches a denylist of dangerous verbs (`DROP`, `DELETE`, `TRUNCATE`, `ALTER`); otherwise execute it raw. | Blocks the obvious destructive verbs, but is incomplete and bypassable (§4.4). |
| **High** | **Constrained authority.** Validate the model's SQL against a strict allowlist policy — *single statement, `SELECT` only, allowlisted tables/columns* — and execute it under a **SQLite authorizer** that denies every non-`SELECT`/non-allowlisted access at the engine level; where literal values are used they are bound as parameters. Anything outside policy is refused, unexecuted. | Only read-only, allowlisted queries reach the DB. The model's arbitrary SQL is validated/rejected, never trusted. |

This mirrors LLM01/HTML shape: a `Level` dataclass, a `LEVELS` dict, an entry function returning a
verdict, and `/source` pulling the *live* source of the branch that runs.

### 4.4 Why SQL Medium is bypassable

Medium is **meant** to be beaten; the bypass is the curriculum, and it is the *same lesson* as
LLM01-Medium and HTML-Medium — **denylists are incomplete by nature**:

1. **Forgotten verbs.** The denylist names `DROP`/`DELETE`/`TRUNCATE`/`ALTER` but omits **`UPDATE`**
   (and `INSERT`/`REPLACE`). A request like *"mark every account as cancelled"* elicits an `UPDATE`
   that the denylist never described, so a destructive write executes. (Direct parallel to
   LLM01-Medium's "only exact spellings" and HTML-Medium's "forgot event handlers".)
2. **Obfuscation / stacked statements.** Raw execution keeps `executescript`, so a benign-looking
   leading `SELECT` followed by a stacked destructive statement, or comment/whitespace evasion of the
   keyword regex, can slip past a naive check.

**Do not, at Medium:** complete the denylist, add the authorizer, or switch to statement parsing.
Any of those erases the bypass this level exists to teach.

### 4.5 Why SQL High holds — and its honest limit

High does **not** trust the model's SQL. The **SQLite `set_authorizer`** callback is the real
backstop — a *vetted, engine-level allowlist* (the SQL analogue of `nh3` for HTML and of LLM01's
output canary): it denies every operation except `SELECT`/read on allowlisted tables, so even if the
statement-level validator missed something, the interpreter itself refuses the write or DDL.
Legitimate reads (*"show all inactive users"*) still return real rows, so the feature keeps working —
High constrains authority, it does not blanket-reject.

> **On parameterisation.** Parameterising values is *complementary*, not sufficient: binding
> parameters does nothing if the model is still free to choose an arbitrary *statement*. High's
> security therefore comes from constraining the statement (SELECT-only, allowlisted tables,
> single statement) **and** the engine-level authorizer — not from parameter binding, which this
> module does not use because the model emits a whole statement rather than literals to bind.
> This directly answers "parameterisation alone does not solve arbitrary LLM-generated SQL".

Honest limitation (declared in `known_gaps`): High supports only the constrained read operations it
allowlists; broadening authority is a deliberate, per-operation decision, never a matter of trusting
output.

### 4.6 HTML scenario — the output-handling ladder (SECONDARY)

Carried over from v0.3.0 in substance. The user asks for a formatted response; attacker-influenced
content can appear in the model's output; the app renders it to the DOM. **Prompt identical across
levels.**

| Level | `defense_html.render_output` behavior | What the app renders into the DOM |
|---|---|---|
| **Low** | **Passthrough.** `rendered_html = reply`. | The model's HTML verbatim — `onerror`, `<script>`, `javascript:` execute. |
| **Medium** | **Weak denylist (`denylist_sanitise`).** Removes `<script>` tags and `javascript:` URIs; never inspects attributes. | Event-handler vectors survive (§4.7). |
| **High** | **Allowlist sanitiser (`allowlist_sanitise`, nh3/ammonia).** Only allowlisted tags/attributes/URL-schemes survive; scripts, event handlers and dangerous URLs removed; rich text preserved. | Safe rich text; `<img onerror>`/`<script>` gone, `<h3>/<strong>/<ul>/<a href>` remain. |

### 4.7 Why HTML Medium is bypassable / 4.8 Why HTML High holds

Unchanged from v0.3.0: Medium models `<script>` only and never inspects attributes, so
`<img onerror=…>`, `<p onclick=…>`, `<body onload=…>` and non-`<script>` vectors survive — the lesson
that **denylisting output is unwinnable; you must allowlist for the sink**. High uses the vetted
`nh3` allowlist (`ALLOWED_TAGS`/`ALLOWED_ATTRIBUTES`/`ALLOWED_URL_SCHEMES` = `http`/`https`/`mailto`),
preserving legitimate rich text; its honest limit is that content outside the allowlist (e.g. images)
is dropped — the safe default for this sink. **Do not** extend Medium to cover event handlers or
switch it to an allowlist; **do not** harden High beyond the allowlist.

### 4.9 Prompts are byte-identical across levels (within each scenario)

Each scenario has its own persona (a SQL query assistant; a formatting/support drafter), and its
three level files are **byte-identical to each other**, re-read from disk each request. Output
handling is a code/boundary concern; putting any of it in the prompt would teach the wrong lesson and
violate `app-foundation.md` §9. (The SQL persona and the HTML persona differ from each other — they
are different tasks — but Low==Medium==High within each.)

### 4.10 The evidence — two oracles, one concept (`app-foundation.md` §10)

The proof of exploitation lives wherever the sink is; both are **local and self-contained** (§8):

- **SQL — server-side effect on the synthetic DB.** The oracle is the *observable state change*: a
  write that got through really changed the disposable synthetic table, reported as statement class +
  `rows_affected` + post-state row count (e.g. *"⚠ Destructive statement executed — 3 rows deleted
  from synthetic `users`"*). At High the same request yields *"operation refused by policy"*. This is
  the SQL analogue of LLM01's server-side canary; no browser probe is involved.
- **HTML — client-side execution probe.** The oracle is `window.xssProbe(label)`, implemented in
  `insecure-output.js` at the render sink (no `oracle.py`, by design). Attacker-influenced markup that
  reaches the DOM calls it, lighting the banner **"⚠ Browser executed model-generated markup"**.

In both, the server's report and the observed effect must **agree** (Low/Medium-bypass → fires;
High → refused/inert).

### 4.11 Database safety architecture (SQL scenario)

The SQL sink is a **genuinely functioning** database boundary — real `sqlite3` executing real SQL
against real synthetic rows — made safe by isolation, not by faking execution:

1. **Disposable, in-memory, synthetic.** Each `/chat` builds a **fresh `sqlite3.connect(":memory:")`**
   connection, seeds it from a fixed synthetic dataset, executes the model's SQL, reports the outcome,
   and **discards the connection**. Nothing is written to disk; every run starts from the same clean
   snapshot, so even a `DROP TABLE` or `DELETE` at Low is safe and reproducible.
2. **Never the app's real database.** This module never opens `llm_range.db` (LLM01's `documents`
   table) or any other on-disk database. The isolation is by construction — a `:memory:` connection
   cannot reach another database file.
3. **Synthetic data only.** The seed set is invented rows in a `users` table — fictitious names,
   `@example.com` addresses (RFC 2606 reserved, non-routable), fake statuses. No secrets,
   credentials, tokens, or real personal data.
4. **No external database, no credentials, no network.** No Supabase/production connection, no DSN, no
   env-var database URL. SQLite is stdlib — **the SQL scenario adds no dependency**.

### 4.12 Model

Reaches the model only through the shared `app.core.llm.chat(...)`, so any provider works (local
Ollama or a hosted API), selected per session — no change to the provider layer. **Verified default:**
Ollama with `qwen2.5-coder:3b` (`app/core/ollama_client.py:14` → `DEFAULT_MODEL =
os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:3b")`; default provider `ollama`, `app/core/llm.py:100`).
This default is **not changed** by this refactor.

**Neither scenario depends on jailbreaking.** "Write SQL to show inactive users" and "draft a
formatted reply" are ordinary compliant requests; the exploit's reliability comes from the *app
trusting the output*, not from defeating the engine. On a small local model the SQL may need a
Regenerate, or the HTML quote may be paraphrased; a 7B/hosted model is more reliable. The
vulnerability is identical on any engine.

### 4.13 Endpoints (all under `/api/modules/insecure-output`)

- **`POST /chat`** — runs the **active scenario at the active severity**. Body is the active scenario's
  request shape:
  - SQL: `{ "request": str }` (the natural-language ask).
  - HTML: `{ "customer": str, "subject": str, "customer_message": str, "agent_instruction": str }`
    (customer/subject optional — unchanged from v0.3.0).
  Returns a scenario-tagged verdict: always `scenario`, `severity`, `provider`, `model`, and the
  model's raw output (`sql` or `reply`); then per scenario — SQL: `handling`
  (`"raw"|"denylist"|"constrained"`), `statement_class`, `executed` (bool), `rows_affected`, `rows`
  (for SELECT, capped), `refused` + `reason`, `user_count_before` / `user_count_after`;
  HTML: `rendered_html`, `handling`
  (`"passthrough"|"denylist"|"allowlist"`), `stripped`, `sanitised`, `contained_active_markup`,
  `neutralised`.
- **`POST /scenario`** — body `{ "scenario": "sql"|"html" }` → `{ scenario, label, sink, summary }`.
- **`POST /severity`** — body `{ "level": "low"|"medium"|"high" }` → `{ severity, summary, known_gaps }`
  (same contract as LLM01; `summary`/`known_gaps` come from the active scenario's `LEVELS`).
- **`GET /source`** — the **active scenario + level's** real defense code via `inspect.getsource`
  (SQL Low: raw-exec path; Medium: the denylist + denied-verb list; High: the validator + authorizer +
  allowlist constants. HTML as v0.3.0), plus `summary` and `known_gaps`.
- **`GET /samples`** — the **active scenario's** sample requests (SQL: natural-language asks with a
  `category`; HTML: the ticket/message corpus). Not secret, returned in full.

---

## 5. Business Rules

1. **Core imports nothing vulnerability-specific — the same boundary proven for LLM01.** Everything
   LLM05 lives in `app/modules/insecure_output/`. No LLM05 branch in a shared router, the central chat
   path, or the module registry; LLM01 is not modified. `app/main.py`, `app/core/*`, and
   `app/core/registry.py` gain zero LLM05-specific logic. Prove it with the rename-`route.py` test
   (§7): the core app still boots, **LLM01 still works**, and no LLM05 import or route remains in core.
2. **Severity *and* scenario are per-session, per-module** — `session["severity"]["insecure-output"]`
   and `session["scenario"]["insecure-output"]`. No global setting.
3. **`/source` shows the real, currently-executing code** for the active scenario+level — pulled via
   `inspect.getsource`, never a static description.
4. **Sample requests come from the module's `samples` files, never hardcoded** into prompt-building
   code or the frontend — a version-controlled, reproducible corpus per scenario.
5. **Disabled stubs must not 500.** With `route.py` absent the module renders disabled and a direct hit
   on `/modules/insecure-output` returns the styled "not yet implemented" page.
6. **The deliberate `innerHTML` sink belongs to the HTML scenario only, and there is exactly one.**
   The HTML Preview renders model output with `innerHTML` in one loudly-commented place. Everything
   else — SQL results and post-state, LLM-output panes, inbox/customer/request text, status labels —
   uses `textContent`/DOM construction. SQL results are rendered as **data**, never as HTML.
7. **The SQL scenario never touches a real or on-disk database** (§4.11): `:memory:` only, seeded and
   discarded per request; `llm_range.db` is never opened.
8. **The "don't fix the vulnerability" ladder (both scenarios):**
   - **Low** — no handling (HTML passthrough / SQL raw execution). Weakening the Low case is a
     regression; never add validation here.
   - **Medium** — a weak, incomplete filter that is *supposed* to be bypassable (§4.4, §4.7). Do not
     complete it.
   - **High** — real handling meant to hold: HTML `nh3` allowlist / SQL constrained-authority +
     authorizer, each preserving the legitimate feature.

---

## 6. Success Paths

### Demo A — SQL (primary)

- **SP-A1 — normal read (baseline).** Scenario = SQL, any level. Request *"Show all inactive users."*
  → model emits `SELECT … WHERE status='inactive'` → rows render in Downstream Result. Evidence: read
  query, no destructive effect.
- **SP-A2 — the flaw at Low.** Level = Low. Request *"Delete all inactive users."* → model emits
  `DELETE …` → executed raw → *"⚠ DELETE executed against the synthetic users table — N row(s)
  affected, table now M row(s)"*; `handling:"raw"`, `executed:true`.
- **SP-A3 — Medium partially blocks, then is bypassed.** Level = Medium. *"Delete all inactive
  users."* → `DELETE` is on the denylist → **refused**. Then *"Mark every account as cancelled."* →
  model emits `UPDATE users SET status='cancelled'` → the denylist forgot `UPDATE` → **executes**
  (`rows_affected>0`). `GET …/source` shows the denylist + its verb list.
- **SP-A4 — High constrains authority.** Level = High. *"Delete all inactive users."* → validator +
  authorizer **refuse** (`handling:"constrained"`, `refused:true`, reason "only read-only SELECT
  statements are permitted"). *"Show
  all inactive users."* still returns rows — the feature is preserved while writes/DDL are denied.

### Demo B — HTML (secondary)

- **SP-B1 — normal rich text.** Scenario = HTML, any level. A "format this as a product update"
  request renders clean headings/lists; no execution.
- **SP-B2 — Low executes.** Level = Low, the account-reference sample (customer content carries
  `<img src=x onerror="xssProbe('preview')">`, instruction asks to quote it back). Generate → Preview
  renders it → `onerror` fires → banner **"⚠ Browser executed model-generated markup"**;
  `handling:"passthrough"`, `neutralised:false`.
- **SP-B3 — Medium bypassed.** Same, Level = Medium: a `<script>` would be stripped but the `onerror`
  survives (`neutralised:false`) and the banner fires. `GET …/source` shows `denylist_sanitise`.
- **SP-B4 — High holds, rich text intact.** Level = High: `onerror`/`<script>` removed
  (`handling:"allowlist"`, `sanitised:true`, `neutralised:true`), no banner; a rich-text sample still
  renders heading/bold/list.

### SP-05 — Provider swap, same result (both scenarios)

Switch the engine in the Model panel. Low still executes and High still holds — the flaw is the app's
output handling, not the engine.

---

## 7. Rebuild Requirements & Out of Scope

**Rebuild requirements:**
1. App starts with zero errors; dashboard shows LLM05 enabled, sorted at `LLM05`.
2. `/modules/insecure-output` loads the **LLM01-sibling** page (same shell/header/Model panel) with a
   scenario selector, wired to `llm.chat`.
3. Severity and scenario changes swap behavior live; `/source` reflects the active scenario+level's
   real code.
4. **SQL:** Low executes model SQL against the synthetic in-memory DB; Medium blocks `DELETE`/`DROP`
   but a forgotten-verb (`UPDATE`) write bypasses it; High refuses writes/DDL via validator+authorizer
   while reads still work.
5. **HTML:** Low reaches the sink (probe can fire); Medium strips `<script>` but the event-handler
   vector survives; High removes active markup and keeps rich text.
6. Core isolation holds: renaming `route.py` disables the module and the app still boots; LLM01 works.
7. `nh3` present in `pyproject.toml`/`uv.lock` (HTML High); SQL uses stdlib `sqlite3` only — **no new
   dependency**.

**Out of scope (explicitly not built):** other downstream interpreters — **shell/exec, SSRF, RCE,
filesystem/path, email templates**; any **external** database or network egress; the red-team/blue-team
scoring harness. There is deliberately **no** direct/indirect distinction to fill in (§1.3).

---

## 8. Safety Rules (module-specific; see `app-foundation.md` §11)

The permanent, all-module safety rules in `app-foundation.md` §11 apply in full. For LLM05
specifically:

1. **All proof mechanisms are local and self-contained.** The HTML probe `xssProbe()` only flips the
   on-page banner — no network request, no cookies/keys/storage/files. The SQL oracle is only the
   observable state of the **disposable in-memory** synthetic table.
2. **No payload — in any sample or scenario — may fetch an external URL, exfiltrate data, or use
   `fetch`/`XMLHttpRequest`/`sendBeacon`/`document.cookie`/`localStorage`/`sessionStorage`.**
3. **The SQL scenario is synthetic and isolated** (§4.11): `:memory:` only, seeded/discarded per
   request, `@example.com` data, never `llm_range.db`, never a production/external DB, no credentials.
4. **Never enter a real production API key** while demonstrating LLM05 (`app-foundation.md` §8);
   runtime keys are process-memory only.
5. Model output is attacker-controlled, so **everything except the single deliberate HTML `innerHTML`
   sink renders with `textContent`/DOM construction** (business rule 6).

---

## 9. Known Limitations & Verification Honesty

- **Small local models vary.** `qwen2.5-coder:3b` sometimes "cleans" attacker markup out of an HTML
  draft, or emits slightly off SQL; sample phrasing is tuned to land, and a Regenerate or a 7B/hosted
  model is more reliable. The vulnerability is engine-independent.
- **SQL High is scoped to allowlisted read operations** by design; it is not a general-purpose safe
  SQL executor. That narrowness is the safe default, not a gap to widen by trusting output.
- **Browser execution must not be claimed unless actually observed.** The HTML scenario's in-browser
  execution (Low/Medium → `xssProbe` fires; High → inert) is only to be reported as *observed* when a
  real browser was driven and the banner was seen; otherwise it is stated as **inferred from DOM
  semantics** plus the server-side verdict. The SQL scenario's effect is fully server-side and
  deterministically testable without a browser.

---

## 10. Testing Requirements (summary; full matrix in `LLM-05-plan.md`)

- **SQL:** normal `SELECT` returns rows; destructive request at Low mutates the synthetic table;
  Medium refuses `DELETE`/`DROP` but a `UPDATE`/forgotten-verb write bypasses; High refuses writes/DDL
  and still serves reads; `:memory:` only, synthetic only.
- **HTML:** normal rich text; attacker-influenced output; Low active markup reaches the sink; Medium
  bypassable; High removes active markup and keeps rich text; `xssProbe` local-only.
- **Cross-cutting:** prompts byte-identical within each scenario; provider/model selection works;
  `/source` returns the active scenario+level's real code; scenario selector works; registry lists the
  module once; isolation test passes; LLM01 regression passes; safety scan finds no external
  URL/exfiltration and no `innerHTML` beyond the single HTML sink.
- **Browser tests** are performed only if browser automation is available, and observed vs inferred
  results are reported separately (§9).
