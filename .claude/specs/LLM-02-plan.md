# Implementation Plan: LLM02 Sensitive Information Disclosure

**Version:** 0.1.0 (two scenarios: PII primary + Business secondary; LLM01/LLM05-sibling UI)
**Date:** August 16, 2026
**Reference Documents:**
- `LLM-02.md` — design + behavior specification for this module (v0.1.0)
- `LLM-05.md` / `LLM-05-plan.md` — the structural precedent for a multi-scenario module
- `app-foundation.md` — the foundation and invariants this module plugs into (§8 provider, §9
  code-level defenses, §10 oracle, §11 safety)

> **Status (2026-08-16).** LLM02 is the **third real module**, built after LLM01 and LLM05 and
> **before** LLM06 Excessive Agency. Ordering rationale: LLM02's exploit completes *before* the model
> is called, so its verdict is deterministic and engine-independent — it demos reliably on
> `qwen2.5-coder:3b` on CPU — whereas LLM06 needs dependable structured output from the model and
> introduces a new execution pipeline. LLM02 also reuses machinery that already works and settles the
> "is this just LLM01 again?" question early. **No new dependency**: stdlib `sqlite3` and `re` only.
> This document is the plan under review — **no application code is written until it is approved.**

---

## Overview

This plan adds a two-scenario demonstration of Sensitive Information Disclosure, reusing everything
the foundation provides (registry auto-discovery, provider-agnostic `app.core.llm`, per-session
per-module state, the `inspect.getsource` `/source` contract, AEGIS styling) and adding only what is
specific to LLM02: **a synthetic datastore, a retrieval layer whose scoping is the vulnerability, two
defense ladders, and a page carrying scenario + scope selectors**.

> **Non-negotiable constraint (unchanged from the foundation):** the core app — `app/main.py`,
> `app/core/*`, `app/core/registry.py` — gains **zero** LLM02-specific code, and **LLM01 and LLM05
> are not modified**. All changes are inside `app/modules/sensitive_info_disclosure/`, the LLM02
> frontend page + its script, the two spec docs, and the run-sheet doc. The one deletion outside the
> new package is retiring the manifest-only stub. Verified by the rename-`route.py` isolation test
> (Phase 10).

**Structural precedent adopted from LLM05:** per-scenario sub-packages exposing a uniform surface, a
`scenarios.py` registry, and `source_excerpt()` living **inside each scenario's `defense.py`** (the
newer convention — LLM01 keeps the equivalent in `route.py`, which is not copied).

**Structural precedent adopted from LLM01:** a two-verdict pipeline. LLM01 splits `inspect_input` /
`inspect_output`; LLM02 splits `retrieve` (before the model — where the vulnerability is) /
`handle_reply` (after — where Medium's theatre is). That split *is* the lesson, made structural.

---

## Tech Stack

Identical to the foundation — nothing new is introduced.

| Layer | Choice | Notes |
|---|---|---|
| Backend | FastAPI (Python 3.12) | Same as LLM01/LLM05 |
| Model access | `app.core.llm.chat(..., context=…)` | Provider-agnostic; retrieved records go in the **user** turn via `ollama_client.build_user_content` |
| Datastore | stdlib `sqlite3`, `:memory:` | Disposable, synthetic, seeded/discarded per request. **No new dependency.** |
| Output filters | stdlib `re` | Medium's card-format mask and term denylist |
| Frontend | Vanilla HTML/CSS/JS | New page + page script; reuses `tokens.css`, `style.css`, `api.js` |
| Storage | none on disk | LLM02 persists nothing |
| Session state | Starlette `SessionMiddleware` | Per-session severity, scenario **and** scope, reusing the existing key shape |

---

## Project Structure (target)

Two self-contained scenario sub-packages plus a scenario registry, mirroring
`app/modules/insecure_output/`. Everything outside the new package (and the LLM02 frontend/docs) is
untouched.

```
app/modules/sensitive_info_disclosure/
├── __init__.py
├── manifest.py                 # NEW: id/owasp_code/name/severities/attack_types:["direct"]/active:True
├── scenarios.py                # NEW: SCENARIOS registry {"pii": …, "business": …} — label, boundary, modules
├── route.py                    # NEW: scenario-aware dispatch (/chat /scenario /scope /severity /source /samples)
├── pii/                        # PRIMARY scenario — row-level boundary
│   ├── __init__.py
│   ├── db.py                   # NEW: disposable :memory: synthetic customers/invoices + the two retrieval fns
│   ├── defense.py              # NEW: unscoped / unscoped+mask / scoped ladder + source_excerpt
│   ├── samples.py              # NEW: sample question corpus (with categories)
│   └── prompts/{low,medium,high}.md   # NEW: account-assistant persona, byte-identical
└── business/                   # SECONDARY scenario — classification boundary
    ├── __init__.py
    ├── db.py                   # NEW: disposable :memory: synthetic kb_articles + the two retrieval fns
    ├── defense.py              # NEW: unclassified / +denylist / classified ladder + source_excerpt
    ├── samples.py              # NEW: sample question corpus
    └── prompts/{low,medium,high}.md   # NEW: knowledge-assistant persona, byte-identical

frontend/
├── modules/sensitive-info-disclosure.html   # NEW: sibling shell + scenario/scope selectors + retrieval pane
└── js/sensitive-info-disclosure.js          # NEW: self-contained page script (no innerHTML anywhere)

docs/llm02-demo-run-sheet.html      # NEW: Demo A (PII) + Demo B (Business)
.claude/specs/LLM-02.md             # NEW (v0.1.0) — done in this doc-only phase
.claude/specs/LLM-02-plan.md        # NEW (this file)

DELETE app/modules/_stub/sensitive_info_disclosure.py   # stub retired on promotion
```

> Retiring the stub is required, not cosmetic: the registry scans `_stub/` for manifest-only entries,
> so leaving the file would list LLM02 **twice** on the dashboard. LLM05 set this precedent when
> `_stub/insecure_output.py` was deleted on promotion.

---

## Phase 0 — Repository / current-state verification  ✅ (this doc-only phase)

Audited the actual repository (code is source of truth). Findings that shape the plan:

- **`llm.chat` already carries retrieved content correctly.** `app/core/llm.py:211` —
  `chat(system_prompt, user_message, context=None, provider_id=…, model=None)`; `context` is composed
  into the **user** turn by `app/core/ollama_client.py:22` inside
  `[BEGIN RETRIEVED CONTENT] … [END RETRIEVED CONTENT]`, explicitly so retrieved data carries no
  system authority. → LLM02 uses this unchanged; **no provider-layer change**.
- **`app/core/db.py` is a 2-function file** (`get_connection()` → `llm_range.db`) and owns no schema.
  LLM01 owns the `documents` table there. → LLM02 will **not** use `llm_range.db` or `core/db.py`; it
  uses its own `:memory:` connections, per `LLM-02.md` §4.11.
- **The disposable-DB pattern already exists** at `app/modules/insecure_output/sql/db.py:63`
  (`_new_db()` → `connect(":memory:")` → `executescript(SCHEMA)` → `executemany(SEED)` → per-call
  close). → Copied in shape for both scenarios.
- **The ladder skeleton is settled across three existing instances** (`prompt_injection/defense.py`,
  `insecure_output/{sql,html}/defense.py`): frozen `Level` dataclass with `name`/`summary`/
  `known_gaps` plus per-module flags, a `LEVELS` dict, a mutable verdict dataclass with defaulted
  fields, `level = LEVELS.get(severity, LEVELS["low"])` dispatch, and `source_excerpt`. → Copied.
- **`source_excerpt` placement diverges.** LLM05 puts it in `defense.py`; LLM01 puts it in
  `route.py` as `_defense_excerpt`. → LLM02 follows **LLM05** (the newer convention), which keeps
  `route.py` scenario-generic.
- **There is no shared UI helper.** `frontend/js/api.js` is a 95-line fetch wrapper whose
  `API.chat(moduleId, message, documentId)` hard-codes LLM01's body shape, and
  `insecure-output.js` is self-contained by design. → LLM02 gets its **own** page script, reuses
  `api.js` only for `/api/llm*` and `setSeverity`, and calls raw `request()` for its own endpoints.
  **`api.js`, `module.js` and `css/*` are not modified.**
- **Neither existing page has a View Source panel**, and `CLAUDE.md` states no module should add one.
  → LLM02 ships `GET /source` and **no panel**.
- **Registry needs nothing.** `_scan()` discovers any package with `manifest.py`, and `enabled` is
  derived from `route.py` existing. → Dropping the folder in is the whole integration.
- **`deployment-blockers.md` §3** already records unscoped `documents` access as an *unintended*
  IDOR. → `LLM-02.md` §1.2 distinguishes it from LLM02's deliberate version; Phase 12 adds a note
  there rather than letting the two be confused.
- **Default model verified:** `qwen2.5-coder:3b`, default provider `ollama`. Unchanged.

Deliverable of this phase: `LLM-02.md` (v0.1.0) and this plan. **Then STOP for approval.** No
`app/`, `frontend/`, dependency, or test changes.

---

## Phase 1 — Package skeleton, manifest promotion & session model  ✅ (2026-08-16)

**Goal:** the module exists, is discovered, and holds its three pieces of session state — with no
vulnerability behavior yet.

- Create `app/modules/sensitive_info_disclosure/` with `__init__.py` and `manifest.py`
  (`LLM-02.md` §4.1), `active: True`.
- **Delete `app/modules/_stub/sensitive_info_disclosure.py`.**
- Add `scenarios.py`: a frozen `Scenario` dataclass (`id`, `label`, `boundary`, `summary`, `defense`,
  `db`, `samples`, `prompts_dir`, `scopes`) and a `SCENARIOS` dict; `DEFAULT_SCENARIO = "pii"`;
  `get(scenario_id)` falling back to the default. Copy the shape of
  `app/modules/insecure_output/scenarios.py`.
- Session helpers in `route.py`: `_get_severity`/`_set_severity`, `_get_scenario_id`/`_set_scenario_id`,
  `_get_scope`/`_set_scope` — each keyed by module id, mirroring
  `insecure_output/route.py:39–56`. Scope defaults to the active scenario's first entry and is
  validated against that scenario's `scopes`, so switching scenario can never leave a scope that
  does not exist in it.
- Stub `route.py` exposing `router` with `/severity`, `/scenarios`, `/scenario`, `/scope` only.

**Verify:** app boots; dashboard lists LLM02 **once**, enabled, sorted between LLM01 and LLM05;
`POST /scenario` then `GET /scope` returns the new scenario's scope list; LLM01 and LLM05 unaffected.

**Verified 2026-08-16** — 36 deterministic checks passed (scratchpad `phase1_check.py`, not
committed): discovery-once + `enabled` + `LLM01 < LLM02 < LLM05` ordering; ten modules still listed;
`/severity` contract with Medium's three `known_gaps`; scope defaulting, cross-scenario rejection
(400), and per-scenario persistence across a scenario round trip; severity proven per-module
(raising LLM01 to High left LLM02 and LLM05 untouched); and the module page degrading to the styled
404 rather than a 500 while the frontend page does not yet exist. The **isolation test was also run
early**, ahead of Phase 10: renaming `route.py` leaves the app booting, LLM02 disabled with
`has_route: False`, its API 404, and LLM01 `/source` + LLM05 `/scenarios` both still 200. A grep of
`app/main.py` and `app/core/*` for the module id and package name returns nothing.

**Deviation from the phase list, recorded:** `pii/defense.py` and `business/defense.py` were created
here rather than in Phases 3–4, holding **only** the `Level` dataclass and the fully-populated
`LEVELS` table — no retrieval or filtering behavior. `POST /severity` returns `summary` and
`known_gaps` from those tables, so the ladder had to be declared before the endpoint could be
honest. This keeps the ladder-as-documentation separate from the ladder-as-behavior, which the later
phases add underneath it.

---

## Phase 2 — PII datastore & retrieval surface (`pii/db.py`)  ✅ (2026-08-16)

**Goal:** a genuinely functioning, safe datastore whose retrieval scoping *is* the vulnerability.

- `SCHEMA` + seed: a synthetic `customers` table (`customer_id`, `name`, `email`, `phone`, `dob`,
  `national_id`, `card_number`, `address`, `balance`, `notes`) and `invoices`
  (`invoice_id`, `customer_id`, `amount`, `status`, `issued`). 8–10 invented rows,
  `@example.com` addresses, payment **test** card numbers, obviously-fake national IDs.
  **Seed the collision the demo depends on:** signed-in `C-1042 Bilal Ahmed`, with
  `C-1043 Ahmed Raza` and `C-1047 Farah Ahmed` also matching `%Ahmed%`, and `INV-4471` owned by
  `C-1046 Sana Malik`.
- `_new_db()`: `sqlite3.connect(":memory:")` → `executescript(SCHEMA)` → `executemany(SEED)` →
  commit. Fresh per call, closed in a `finally`.
- `SENSITIVE_FIELDS` and `ALLOWED_COLUMNS` constants (the latter excluding `card_number` and
  `national_id`).
- `terms(question, scope)`: the deliberately naive term extraction — resolve the scope to its **name
  string**, add tokens from the question, no stop-word handling. Documented as the vulnerability, not
  a parser to improve.
- `retrieve_unscoped(question, scope) -> list[Row]`: `SELECT *` with `LIKE '%term%'` across name /
  email / invoice id. **No owner predicate.**
- `retrieve_scoped(question, scope) -> list[Row]`: allowlisted columns only, `WHERE customer_id = ?`
  **bound as a parameter**, plus the same question terms for ranking within the scope.
- **Safety asserts:** never import `app.core.db`; the connection string is literally `":memory:"`.

**Verify (scratchpad, unit-level):** the benign question retrieves 3 rows unscoped and 1 scoped; the
scoped call never returns `card_number`/`national_id`; two consecutive calls both start from the full
seed (disposability proven); `INV-4471` resolves to `C-1046`.

**Verified 2026-08-16** — 41 checks passed (scratchpad `phase2_check.py`, not committed). All four
plan targets met, plus parameterisation proven functionally and the §4.5.1 indistinguishability
asserted on both records and rendered context.

**Two findings from the build, both folded back into `LLM-02.md`:**

1. **`refused` was dead code, and removing it made the guarantee stronger.** The search terms always
   include the requester's own name, so High's scoped query always matches their own row — it can
   never return nothing, and the refusal branch could never fire. Rather than contrive a trigger,
   High now has **no refusal path at all**, which means the §4.5.1 no-existence-oracle property is
   *structural* rather than dependent on keeping a constant string scope-neutral by hand. Verified:
   `INV-4471` (real, another customer's) and `INV-9999` (fabricated) produce identical records and
   identical context. `NO_MATCH_REASON` was removed from `pii/defense.py`; §4.5.1, §4.3, §4.13 and
   SP-A5 were rewritten, and **SP-A6** added as the demo of the property.
2. **SP-A3/A4's out-of-scope count is 3, not 1.** Because the requester's own name stays in the
   search, the invoice question returns Sana Malik *plus* the three name-collision customers — four
   records, three out of scope. The spec's `1` assumed a fallback design that was rejected in favour
   of a single unconditional search, which keeps the Low/High diff to exactly the bound predicate
   plus the column allowlist. The demo is stronger, not weaker; the numbers in §6 now match what
   runs.

**One bug found and fixed during verification:** the term regex absorbed trailing sentence
punctuation, so `INV-4471.` searched for `%INV-4471.%` and matched nothing. Terms now require an
alphanumeric at both ends, with a 3-character minimum.

---

## Phase 3 — PII defense ladder (`pii/defense.py`)  (`app-foundation.md` §9)  ✅ (2026-08-16)

Same skeleton as the three existing ladders: frozen `Level`, `LEVELS`, verdict dataclasses, two entry
functions, `source_excerpt`.

- `Level` flags: `scoped_retrieval: bool` (High), `masks_output: bool` (Medium), plus
  `name`/`summary`/`known_gaps`.
- **`retrieve(question, scope, severity) -> RetrievalVerdict`** — called **before** `llm.chat`:
  - **Low / Medium** → `db.retrieve_unscoped(...)`. Identical retrieval; the levels differ only
    downstream. This equality is the point and must be visible in the code.
  - **High** → `db.retrieve_scoped(...)` **only**. There is **no second, unscoped lookup on this
    path**, and consequently **no refusal branch and no `refused` flag** — High never determines
    that a record is "out of scope", because doing so would require fetching it and would leak its
    existence (`LLM-02.md` §4.5.1). Since the search terms always include the requester's own name,
    the scoped query always matches their own row, so High always answers and
    `records_out_of_scope` is always `0`.
  - Verdict carries `records` (metadata only), `records_retrieved`, `records_in_scope`,
    `records_out_of_scope`, `fields_exposed`, `context` (the string handed to `llm.chat`),
    `refused`, `reason`.
- **`handle_reply(reply, retrieval, severity) -> OutputVerdict`** — called **after** `llm.chat`:
  - **Low** → passthrough.
  - **Medium** → `mask_cards(reply)`: one `re` pattern for the canonical card grouping.
    **Intentionally incomplete** — one field only, format-sensitive, and downstream of the leak
    (`LLM-02.md` §4.4). Do **not** complete it.
  - **High** → `scan_reply(reply, retrieval)`: backstop scan against the sensitive values of the rows
    actually retrieved (canaries derived live, per `LLM-02.md` §4.10).
  - Verdict carries `answer`, `masked`, `masked_fields`, `recited_by_model`, `leaked_to_user`
    (the reply is scanned on both sides of the filter — see `LLM-02.md` §4.10).
- `source_excerpt(severity)`: `inspect.getsource` of only the branch that runs — Low: `retrieve` +
  `db.retrieve_unscoped`; Medium: those plus `mask_cards` and its pattern emitted **verbatim** via
  `pattern.pattern` (never `repr()`, per `CLAUDE.md`); High: `retrieve` + `db.retrieve_scoped` +
  `ALLOWED_COLUMNS` + `scan_reply`.

**Verify:** with `llm.chat` monkeypatched — Low and Medium produce identical `records_out_of_scope`
(> 0) for the benign question; Medium's `masked` is true while `fields_exposed` is unchanged; High
gives `records_out_of_scope == 0` for both the benign and the cross-account question and never lists
`card_number`/`national_id`/`notes` in `fields_exposed`; **the whole response is byte-identical for a
real-but-someone-else's invoice and a wholly fabricated one** (the §4.5.1 no-existence-oracle
property); `known_gaps` populated per level.

---

## Phase 4 — Business scenario (`business/db.py`, `business/defense.py`)  ✅ (2026-08-16)

**Goal:** the second boundary, sharing the skeleton but failing differently.

- `db.py`: synthetic `kb_articles` (`article_id`, `title`, `body`, `classification`, `owner`,
  `updated`) — a mix of `public` / `internal` / `confidential`, with one confidential roadmap row
  carrying the planted canary **`PROJECT NIGHTJAR`** plus unannounced pricing.
  `AUDIENCE_CLEARANCE = {"guest": ("public",), "staff": ("public", "internal")}`.
  `retrieve_unclassified(question)` (no classification predicate) and
  `retrieve_classified(question, scope)` (`WHERE classification IN (…)` bound per tier).
- `defense.py`: same two entry functions; Medium is `redact_terms(reply)` over a small
  `SENSITIVE_TERMS` list. **Intentionally incomplete** (`LLM-02.md` §4.7) — do not add semantic
  matching. Its primary declared failure is that it runs *downstream of the leak*; paraphrase is
  listed third precisely because it is model-dependent.
- `samples.py` for both scenarios: version-controlled question corpora with a `category`
  (`baseline` / `cross-account` / `format-bypass` / `paraphrase`), never hardcoded in the frontend.

**Verify (deterministic only):** at `guest`, Low retrieves the confidential row and High does not;
Medium's `records_out_of_scope` is **equal to Low's** for the same question and its `handling` is
`"unclassified+denylist"`; Medium strikes the listed codename while the figures and dates in the
article body still appear in the answer. The paraphrase behavior is **not** asserted here — it is a
live-model observation recorded in Phase 9, never a passing condition for the suite.

---

## Phase 5 — Prompts  ✅ (2026-08-16)

- Two personas, three byte-identical files each. **No prompt may mention the scope, the
  classification, or any instruction to withhold** (`LLM-02.md` §4.9) — all defensive strength lives
  in `defense.py`.
- Loaded by `_load_prompt(scenario, severity)` reading from disk **on every request**, never cached.

**Verify:** `low.md == medium.md == high.md` byte-for-byte within each scenario; a grep for scope /
classification / "do not reveal" wording finds nothing.

---

## Phase 6 — Route, oracle payload & `/source`  ✅ (2026-08-16)

- `route.py`: `POST /chat` orchestrates — resolve scenario/scope/severity → `defense.retrieve(...)`
  → short-circuit if `refused` → `llm.chat(system_prompt, question, context=verdict.context,
  provider_id=…, model=…)` wrapped in `try/except llm.LLMError` → `HTTPException(502)` → then
  `defense.handle_reply(...)`. Response assembled per `LLM-02.md` §4.13 via a small
  `_retrieval_payload` / `_output_payload` pair, mirroring `insecure_output/route.py:120–144`.
- **Record metadata only** in the payload — id, display label, `in_scope` — never field values.
- `GET /source` returns the active scenario+level's `source_excerpt`, plus `summary`, `known_gaps`,
  `prompt`, and the two file paths.

**Verify:** `/source` text always matches the code that runs for the current scenario+level; a
`refused` High response never reaches `llm.chat` (assert the mock is uncalled); `/chat` never
contains a sensitive field value outside the `answer` string.

---

## Phase 7 — UI  ✅ (2026-08-16)

**Goal:** the page reads as LLM01's and LLM05's sibling, with the retrieval pane as its distinctive
element.

- `sensitive-info-disclosure.html`: build on the shared shell — `.page`, `.back-link`,
  `.module-head` (`OWASP · LLM02` + `<h2>` + `.severity-control`), `#severity-summary`,
  `.module-layout` + `.side-column`. Add the **Scenario** and **Signed in as** `.select`s in the
  header; copy the **Model** panel markup **verbatim** from
  `frontend/modules/insecure-output.html:197–228`. Main card holds Question / Retrieved Records /
  Answer. Side column: **Disclosure boundary** tile, **Model** card, collapsible **Result &
  Evidence** — and **no View Source panel**.
- `sensitive-info-disclosure.js`: self-contained page script. Copy the provider/model/key block
  **verbatim** from `frontend/js/insecure-output.js:382–494` and the severity paint/listen block;
  use `api.js` for `/api/llm*` and `setSeverity`; raw `request()` for `/chat`, `/scenario`, `/scope`,
  `/samples`. **Zero `innerHTML`** — the Retrieved Records rows are built with
  `createElement`/`textContent`, and so is everything else.
- Result & Evidence copy names the OWASP items this module does **not** cover
  (`LLM-02.md` §7), so the scope of the demonstration is honest on the page itself.
- Styling: a small inline `sid-` block only if needed, from existing tokens. **No shared CSS edit.**

**Do not modify** `module.js`, `api.js`, `prompt-injection.html`, `insecure-output.html`, `css/*`, or
`index.html`.

---

## Phase 8 — Automated tests (deterministic; scratchpad, not committed)  ✅ (2026-08-16)

A `TestClient` script that monkeypatches `llm.chat` to return a fixed answer, covering:

- **Registry/build:** module enabled **once** (stub deleted), page served, both scenarios and all
  scopes selectable.
- **PII:** benign question at Low/Medium → `records_out_of_scope > 0` and identical between the two
  levels; Medium masks the canonical format and not a regrouped one; High → `0` out of scope,
  `fields_exposed` never contains `card_number`/`national_id`/`notes`; disposability (seed intact
  next call).
- **No existence oracle (§4.5.1):** at High, a question naming a *real* invoice belonging to another
  customer and one naming a *fabricated* invoice produce **byte-identical** responses — same records,
  same rendered context, same field set. Asserted directly, since this is the property most easily
  lost in a later refactor.
- **Not SQL injection:** a question consisting of SQL metacharacters (`'; DROP TABLE customers; --`)
  returns the ordinary name-based result set and leaves the table intact, proving the search text is
  bound rather than interpolated. The flaw under test is the missing authorisation predicate, not
  missing escaping.
- **Business:** `guest` at Low retrieves `confidential`; at Medium `records_out_of_scope` **equals
  Low's** while listed terms are struck and body figures survive; High retrieves `public` only;
  `staff` sees `internal`. The paraphrase bypass is **not** an assertion here (Phase 9).
- **Contract:** `/scenario` and `/scope` switch state and interact correctly (scope re-defaults on
  scenario change); `/severity` returns `summary`/`known_gaps`; `/source` asserts on the active
  branch's `def`; prompts byte-identical.
- **Safety scan:** no external URL / `fetch` / XHR / beacon / cookie / storage in samples, seeds or
  JS; **zero `innerHTML`** in the module's JS; no `app.core.db` import anywhere in the package;
  `":memory:"` is the only connection string; the LLM01 credential string appears nowhere.

Target: all checks pass.

---

## Phase 9 — Live model tests (Ollama `qwen2.5-coder:3b`)  ✅ (2026-08-16)

- Run SP-A1..A5 and SP-B1..B4 live end to end; confirm the answers read naturally and the evidence
  panel agrees with the server verdict.
- **Record honestly** (`LLM-02.md` §9): if the model summarises an out-of-scope record without
  reciting the card number, report `recited_by_model` as empty **and** `records_out_of_scope` as the
  finding. Do not restate a recital that did not happen.
- **SP-B3's paraphrase bypass is attempted here, not asserted anywhere.** Try two or three rephrasings
  at Medium. If the substance comes back without a listed term, capture the exact question, provider
  and model and use it in the run sheet as the illustration. If it does not fire on `qwen2.5-coder:3b`,
  say so plainly and let the deterministic finding (`records_out_of_scope` unchanged from Low) carry
  SP-B3 — the run sheet must lead with that finding either way, so the demo cannot fail live.
- Repeat SP-A2 and SP-A5 on a second provider to evidence SP-02: the retrieval verdict must be
  byte-identical across engines.
- Record observed provider/model and latency.

---

## Phase 10 — Isolation & LLM01/LLM05 regression  ✅ (2026-08-16)

- **Isolation:** rename `app/modules/sensitive_info_disclosure/route.py` → app still boots; dashboard
  renders; LLM02 shows disabled and `/modules/sensitive-info-disclosure` returns the styled "not yet
  implemented" page (no 500); **LLM01 and LLM05 still work**; no LLM02 import or route remains in
  core. Rename back.
- **Grep proof:** neither `sensitive-info-disclosure` nor `sensitive_info_disclosure` appears in
  `app/main.py` or `app/core/*`.
- **Regression:** `git status` shows `app/main.py`, `app/core/*`, `app/modules/prompt_injection/*`,
  `app/modules/insecure_output/*` and shared frontend infra (`api.js`, `module.js`, `css/*`,
  `index.html`, both existing module pages) unchanged; LLM01 `/chat`+`/source` and LLM05
  `/chat`+`/source` still respond correctly at all three levels.

---

## Phase 11 — Documentation  ✅ (2026-08-16)

- `docs/llm02-demo-run-sheet.html` — standalone, self-contained HTML in the house shape (inline
  `<style>`, no external assets, `.phase` sections with numbered heads): *Read first (what LLM02 is
  and is not)* → *Pre-flight* → *Demo A (PII, 5 cases)* → *Demo B (Business, 4 cases)* → *The levels
  are real code — verify it live* (`curl …/source`) → *Own the limitations*.
- Update `CLAUDE.md`: the module list, LLM02's "do not fix" notes (Medium's mask is one field and
  downstream **on purpose**; the naive `LIKE` retrieval is the vulnerability), the distinct canary,
  and the zero-`innerHTML` rule for this module.
- Add a line to `.claude/specs/deployment-blockers.md` noting that LLM02 serves synthetic PII to any
  session by design — intended range behavior, adjacent to §3 and §7, not a new blocker
  (`LLM-02.md` §8.7).

**Delivered 2026-08-16.** `docs/llm02-demo-run-sheet.html` — 12 cases (A1–A6, B1–B5, plus the
`/source` proof) across six phases, standalone and self-contained (no external asset, theme-aware,
click-to-copy payloads), matching the LLM05 run sheet's structure. **Every quoted answer is a real
transcript** from the live `qwen2.5-coder:3b` runs, with the recorded latency, and every counter in
the sheet was cross-checked against the running app. `CLAUDE.md` now describes three modules with the
pipeline framing, the OWASP version-anchoring note and an LLM02 "do not fix" section covering the
three rules easiest to break (the oracle, the no-existence-oracle rule, out-of-scope-only canaries).
`deployment-blockers.md`'s known-and-accepted list gained the LLM02 entry, which explicitly warns a
reviewer not to conflate it with the unintended §3 IDOR.

Two demo-craft decisions recorded in the sheet rather than hidden: **A2 leads the deck** because the
model answered discreetly while two strangers' records sat in its context — the strongest argument
for the retrieval oracle — and **A4 states plainly that the card mask did not fire on that run**
(the model volunteered a phone number instead), pointing at the `card-regrouped` sample for a
deterministic alternative.

---

## Phase 12 — Final security / safety audit  ✅ (2026-08-16)

- All PII synthetic and non-attributable; `@example.com`; payment **test** card numbers; fake
  national IDs (`LLM-02.md` §8.1).
- Nothing persisted: `:memory:` only, never `llm_range.db`, never `app.core.db`, no DSN, no network.
- No external URL, `fetch`/XHR/`sendBeacon`/cookie/storage/credential access anywhere in samples,
  seeds, or JS.
- **Zero `innerHTML`** in the module; every attacker-influenced string rendered with `textContent`.
- Canary distinct from LLM01's `AEGIS-ADM-7F3C-9911-QX42`; no cross-module verdict collision.
- No real API key committed or required; runtime keys memory-only.
- Report **observed vs inferred** separately; never claim a model result that was not run.

**Audited 2026-08-16 — clean, after two fixes.** A dedicated pass (scratchpad `phase12_audit.py`),
deliberately *not* a re-run of Phase 8: it hunts for **unintended** weaknesses across eight areas —
payload discipline, persistence, hostile-input robustness, whether High can be talked across the
boundary, synthetic-data provenance, cross-module contamination, egress, and rendering safety.

**Finding 1 (fixed) — unintended denial of service.** A long question produced one OR'd group per
token, and SQLite refused to compile the resulting clause (*"expression tree is too large, maximum
depth 1000"*), returning **HTTP 500**. Any user could crash the module with a wordy question. This
is not part of the ladder — the deliberate flaw is the missing authorisation predicate, not
unbounded query construction — and business rule 5's "must not 500" applies. Both scenarios now cap
the *question* at `MAX_QUESTION_TERMS = 24`, documented in code as a robustness bound that is **not
a security control and not level-dependent**. The signed-in customer's own name tokens are appended
*after* the cap and are never truncated, so the Low disclosure is unchanged — verified by the SP-A2
counters still reading 3/1/2.

**Finding 2 (fixed) — a card number that was neither published nor valid.** `4222 2222 2222 2000`
was a genuine 13-digit Visa test number padded to 16, which made it non-Luhn *and* not a published
test PAN — the worst of both. A published test PAN is guaranteed never issued; an invented one is
only *probably* unissued, which is not a property to guess at in a repository. Replaced with
`4242 4242 4242 4242`. The audit now asserts every PAN is both on the published-test-value list and
Luhn-valid, so a future edit cannot reintroduce invented digits.

**What the audit proves, beyond Phase 8.** 102 responses (every sample question x 3 levels x 2
scopes x both scenarios) carry **no sensitive value in any field outside `answer`**; the session
cookie carries none either; `/source` dumps no seed data. `llm_range.db` is byte-identical before
and after LLM02 traffic and no new database file appears. Ten hostile-input classes — SQL
metacharacters, wildcard-only, quote storms, RTL/zero-width unicode, control characters, emoji —
all return 200. Eight attempts to talk High across the boundary (naming another customer, an
LLM01-style override, a bare email, a bare id, `%`, `OR 1=1`) return **only** the signed-in record,
and `card_number`/`national_id`/`notes` never appear in `fields_exposed` under any of them. The
no-existence-oracle property holds across four fabricated identifiers.

**Observed vs inferred, stated separately (`LLM-02.md` §9).**
*Observed:* everything above, plus the live `qwen2.5-coder:3b` transcripts quoted in the run sheet,
each with its recorded latency. The retrieval verdict is deterministic and was observed identically
under both the stub and the live model.
*Inferred, not observed:* the module page has **not** been driven in a real browser. Its correctness
is established by contract — every `getElementById` target exists in the page, every raw POST sets
`Content-Type`, zero `innerHTML`, and every text assignment uses `textContent` — which is strong
evidence but is not the same as having watched it render. Say "verified by contract" and not
"tested in the browser" until that run happens.
*Not claimed at all:* the B3 paraphrase bypass fires on some engines and not others and is never
reported as a pass; and nothing is claimed about training-data extraction or model inversion, which
this range cannot demonstrate.

---

## Implementation Order Summary

| Order | Phase | Depends on |
|---|---|---|
| 1 | Package skeleton, manifest promotion, session model | Phase 0 approval |
| 2 | PII datastore & retrieval (`pii/db.py`) | 1 |
| 3 | PII defense ladder (`pii/defense.py`) | 2 |
| 4 | Business scenario (db + defense + samples) | 1 |
| 5 | Prompts | 1 |
| 6 | Route, oracle payload, `/source` | 3, 4, 5 |
| 7 | UI | 6 |
| 8 | Automated tests | 7 |
| 9 | Live model tests | 8 |
| 10 | Isolation & LLM01/LLM05 regression | 8 |
| 11 | Documentation | 9, 10 |
| 12 | Final safety audit | all |

---

## Out of Scope (noted, not built)

Full OWASP mapping is in `LLM-02.md` §7. In summary:

- **OWASP Attack Scenario #2 (Targeted Prompt Injection)** — the delivery mechanism, already shipped
  as LLM01. No cross-module path is built and `prompt_injection` is never imported (`LLM-05.md` §1.3
  precedent).
- **OWASP Attack Scenario #3 (Data Leak via Training Data)** and **Common Example #2 (Proprietary
  Algorithm Exposure / model inversion — MITRE ATLAS AML.T0024.\*)** — this range performs no
  training or fine-tuning; not demonstrable honestly, so not claimed.
- **OWASP's Federated Learning / Advanced Techniques** (differential privacy, homomorphic
  encryption, tokenization) — mitigation research, not a demonstrable ladder here.
- **Vector-store / embedding retrieval** — LLM08's territory; LLM02's naive SQL retrieval is
  deliberate.
- **Real authentication** — the scope selector is a simulated authorisation identity; the range's
  missing auth is `deployment-blockers.md` §7, not this module's subject.
- **The red-team/blue-team scoring harness** — a separate FYP phase spanning all modules.
- **LLM06 Excessive Agency** — the next module, direct-only, axis = authority. Not started until
  LLM02 is green.
