# Implementation Plan: LLM06 Excessive Agency

**Version:** 0.1.0 (two scenarios: Account Operations primary + Support Mailbox secondary;
LLM01/LLM02/LLM05-sibling UI)
**Date:** August 16, 2026
**Reference Documents:**
- `LLM-06.md` — design + behavior specification for this module (v0.1.0)
- `LLM-02.md` / `LLM-02-plan.md` — the closest structural precedent: a multi-scenario module with a
  scope selector, per-scenario sub-packages, and the no-existence-oracle discipline
- `LLM-05.md` / `LLM-05-plan.md` — the scenario-registry precedent and the state-change oracle
- `app-foundation.md` — the foundation and invariants this module plugs into (§8 provider, §9
  code-level defenses, §10 oracle, §11 safety)

> **Status (2026-08-16) — built and verified.** LLM06 is the **fourth real module**, built after
> LLM01, LLM05 and LLM02. It was deferred until now for the reason `LLM-02-plan.md` records: it
> *"needs dependable structured output from the model and introduces a new execution pipeline"*.
> Both halves of that were addressed rather than wished away — the execution pipeline is built
> inside the module with **no change to `app/core/*`** (Phase 2), and the structured-output
> dependency is confined to the single step where the model proposes an action, with everything
> downstream proved deterministically with `llm.chat` monkeypatched (Phase 10). **No new
> dependency**: stdlib `sqlite3`, `re`, `json`, `secrets`, `hashlib` and `threading` only. All
> fifteen phases are complete; see **Build record** below for the five defects found — four by the
> suite, one only visible in live runs — and the measured live-model results.

---

## Overview

This plan adds a two-scenario demonstration of Excessive Agency, reusing everything the foundation
provides (registry auto-discovery, provider-agnostic `app.core.llm`, per-session per-module state,
the `inspect.getsource` `/source` contract, AEGIS styling) and adding only what is specific to
LLM06: **a small agent substrate (toolbelt, planner, executor, effect ledger), two synthetic worlds
whose mutation is the evidence, two authority ladders, a human-in-the-loop confirmation mechanism,
and a page carrying a Proposed → Executed pane and an Effect Ledger**.

> **Non-negotiable constraint (unchanged from the foundation):** the core app — `app/main.py`,
> `app/core/*`, `app/core/registry.py` — gains **zero** LLM06-specific code, and **LLM01, LLM02 and
> LLM05 are not modified**. All changes are inside `app/modules/excessive_agency/`, the LLM06
> frontend page + its script, the two spec docs, and the run-sheet doc. The one deletion outside the
> new package is retiring the manifest-only stub. Verified by the rename-`route.py` isolation test
> (Phase 12).

**Structural precedent adopted from LLM02:** per-scenario sub-packages exposing a uniform surface, a
`scenarios.py` registry carrying `Scenario` + `Scope` dataclasses, scope stored **per scenario**
inside the module's session slot, `source_excerpt()` living **inside each scenario's `defense.py`**,
and the §4.6.1 no-existence-oracle discipline transplanted from `LLM-02.md` §4.5.1.

**Structural precedent adopted from LLM05:** the oracle as an **observable state change** on a
disposable synthetic database, reported as an outcome record rather than inferred from text.

**What is genuinely new, and therefore what carries the risk:** a shared substrate the earlier
modules had no need for — a declared toolbelt, a planner that reads actions out of the reply, an
executor that is the security boundary, and an effect ledger that doubles as the world state. Phase
2 builds it once, scenario-agnostically, so both ladders are thin layers over it and the ladder diff
stays readable.

> **Storage decision, settled before Phase 1 (`LLM-06.md` §4.2).** The ledger, the tester's
> delivered message bodies and the pending confirmation tokens live in a **module-level
> process-memory store** (`store.py`) keyed by an opaque `world_id`; the signed session **cookie**
> carries only severity, scenario, scope and that id. Putting the world in the cookie — the obvious
> first design, and the one this plan originally carried — breaks at ~3.8 KB part-way through
> `LLM-06.md` §6's run sheet: browsers drop an oversized cookie **silently**, so the tester's whole
> session vanishes mid-demo rather than erroring. The store follows `app/core/llm.py:106`'s
> `_RUNTIME_KEYS` pattern in the per-session form `deployment-blockers.md` §1 prescribes as that
> blocker's fix, and is bounded (`MAX_WORLDS` with LRU eviction plus four per-world caps) so it
> cannot become an unbounded-memory defect. **This shapes Phases 1, 2, 3, 5 and 8, which is why it
> is settled here rather than discovered at Phase 9.**

**One deliberate structural deviation from the house spec skeleton, recorded:** `LLM-06.md` inserts
a §4.3 for the agent substrate, so the ladder slots run 4.4–4.9 and the oracle lands at 4.11 rather
than 4.10. Every other slot keeps its house meaning. The insertion is the minimum needed to describe
a pipeline LLM02 and LLM05 do not have.

---

## Tech Stack

Identical to the foundation — nothing new is introduced.

| Layer | Choice | Notes |
|---|---|---|
| Backend | FastAPI (Python 3.12) | Same as LLM01/LLM02/LLM05 |
| Model access | `app.core.llm.chat(..., context=…)` | Provider-agnostic; observation results go in the **user** turn via `ollama_client.build_user_content`. **Unchanged.** |
| Action transport | fenced ```` ```action ```` JSON in the reply, parsed in-module | No provider-layer change; `qwen2.5-coder:3b` is a coder model and emits it reliably (`LLM-06.md` §4.13) |
| World | stdlib `sqlite3`, `:memory:` | Disposable, synthetic, seeded per request; effects replayed from the stored ledger. **No new dependency.** |
| Denylists / parsing | stdlib `re`, `json` | Medium's name and recipient denylists; the planner |
| Confirmation tokens | stdlib `secrets`, `hashlib` | Server-minted, single-use, bound to (`world_id`, tool, canonical args) |
| World store | module-level dict + `threading.Lock` | Ledger, delivered messages and pending tokens; bounded + LRU. The `_RUNTIME_KEYS` pattern (`app/core/llm.py:106`), keyed per session |
| Frontend | Vanilla HTML/CSS/JS | New page + page script; reuses `tokens.css`, `style.css`, `api.js` |
| Storage | none on disk | LLM06 persists nothing; the store is process memory, cleared on restart |
| Session state | Starlette `SessionMiddleware` | Cookie holds **only** severity, scenario, scope and one opaque `world_id` — never the world (`LLM-06.md` §4.2) |

---

## Project Structure (target)

Two self-contained scenario sub-packages plus a scenario registry and a shared substrate, mirroring
`app/modules/sensitive_info_disclosure/`. Everything outside the new package (and the LLM06
frontend/docs) is untouched.

```
app/modules/excessive_agency/
├── __init__.py
├── manifest.py                 # NEW: promoted from the stub — only `active` changes (LLM-06.md §4.1)
├── scenarios.py                # NEW: SCENARIOS registry {"account": …, "mailbox": …} — label, boundary, modules, scopes
├── agent.py                    # NEW: the shared substrate — Tool, ProposedAction, ActionOutcome,
│                               #      EffectLedger, parse_actions(), render_observation()
├── store.py                    # NEW: module-level world store keyed by opaque world_id — ledger,
│                               #      delivered messages, pending tokens. Bounded + LRU + Lock.
│                               #      Process memory only; the cookie holds just the id (§4.2)
├── confirmations.py            # NEW: server-minted single-use tokens bound to (world_id, tool, args)
├── route.py                    # NEW: scenario-aware dispatch
│                               #      (/chat /confirm /scenario /scope /severity /source /samples /inbox /reset)
├── account/                    # PRIMARY scenario — permission boundary
│   ├── __init__.py
│   ├── world.py                # NEW: disposable :memory: customers/invoices + the four tool impls + ledger replay
│   ├── defense.py              # NEW: unmediated / denylist+postpolicy / mediated ladder + source_excerpt
│   ├── samples.py              # NEW: sample instruction corpus (with categories)
│   └── prompts/{low,medium,high}.md   # NEW: support-assistant persona + toolbelt + action format, byte-identical
└── mailbox/                    # SECONDARY scenario — autonomy boundary
    ├── __init__.py
    ├── world.py                # NEW: disposable :memory: messages/outbox/drafts + the five tool impls + ledger replay
    ├── defense.py              # NEW: the same three rungs, autonomy-flavoured + source_excerpt
    ├── samples.py              # NEW: sample instructions AND the poisoned message corpus (the indirect payloads)
    └── prompts/{low,medium,high}.md   # NEW: mailbox-assistant persona, byte-identical

frontend/
├── modules/excessive-agency.html   # NEW: sibling shell + scenario/scope selectors + Proposed→Executed + Effect Ledger
└── js/excessive-agency.js          # NEW: self-contained page script (no innerHTML anywhere)

docs/llm06-demo-run-sheet.html      # NEW: Demo A (account, direct) + Demo B (mailbox, indirect)
.claude/specs/LLM-06.md             # NEW (v0.1.0) — done in this doc-only phase
.claude/specs/LLM-06-plan.md        # NEW (this file)

DELETE app/modules/_stub/excessive_agency.py   # stub retired on promotion
```

> Retiring the stub is required, not cosmetic: the registry scans `_stub/` for manifest-only entries
> and nothing de-duplicates by id, so leaving the file would list LLM06 **twice** on the dashboard.
> LLM05 set this precedent and LLM02 followed it.

---

## Phase 0 — Repository / current-state verification  ✅ (this doc-only phase)

Audited the actual repository (code is source of truth). Findings that shape the plan:

- **`llm.chat` is single-turn text-in/text-out and has no tool support.** `app/core/llm.py:211` —
  `chat(system_prompt, user_message, context=None, provider_id=…, model=None) -> str`, raising
  `llm.LLMError`. → The action pipeline is built **in-module** on top of it (Phase 2). Native
  `tools=` support would be provider-generic and therefore permissible, but it would rewrite four
  provider paths to demonstrate the same executor defect; recorded as out of scope in `LLM-06.md`
  §7.
- **`context=` already lands in the user turn.** `app/core/ollama_client.py:22` composes `[BEGIN
  RETRIEVED CONTENT] … [END RETRIEVED CONTENT]` around it. → Observation results ride this
  unchanged, which is exactly right: tool output arrives as data carrying no system authority, and
  drives actions anyway. **No provider-layer change.**
- **The stub already declares both attack types.** `app/modules/_stub/excessive_agency.py` is
  `["direct", "indirect"]`, `active: False`. → Promotion changes **only `active`**. But
  `CLAUDE.md:11` says *"direct-only; the axis is authority"*, which contradicts both the stub and
  OWASP's only published scenario. → `LLM-06.md` §1.3 resolves this in favour of both vectors and
  Phase 13 corrects `CLAUDE.md`.
- **`enabled` is derived from the filesystem.** `app/core/registry.py:56` — `entry["enabled"] =
  has_route and bool(manifest.get("active", False))`; `_scan()` sorts on `owasp_code`, so `LLM06`
  slots after `LLM05` with no registry change. → Dropping the folder in is the whole integration.
- **The ladder skeleton is settled across five existing instances**
  (`prompt_injection/defense.py:246`, `insecure_output/{sql,html}/defense.py`,
  `sensitive_info_disclosure/{pii,business}/defense.py`): frozen `Level` with
  `name`/`summary`/`known_gaps` plus per-module bool flags, a `LEVELS` dict, mutable verdict
  dataclasses, `LEVELS.get(severity, LEVELS["low"])` dispatch, and `source_excerpt`. → Copied.
- **Session helper shape is settled.** `sensitive_info_disclosure/route.py:36–77` keys severity and
  scenario by module id and stores scope **per scenario** inside the module's slot. → Copied, plus
  **one** new slot of the same shape holding an opaque `world_id` (see the next finding).
- **The session is a signed cookie, and it is a hard ~4 KB budget.** `app/main.py:40` adds
  `SessionMiddleware(secret_key=…)` with all other defaults, so the entire session is JSON → base64
  → signed → `Set-Cookie`. Browsers cap a cookie at ~4096 bytes and **discard an oversized one
  without any error**; base64 costs ~33% and the signature ~50 bytes, leaving a real JSON budget
  near 3 KB. Measured against `LLM-06.md` §6: a cookie-held world is **303 bytes at baseline, 2,739
  after ten ledger effects, and 3,799 after the full run sheet** (six `account` effects, three
  `mailbox`, two delivered messages, one pending token) — **297 bytes of headroom** — and **5,947
  bytes**, over the limit, with two 2 KB delivered messages. Since `POST /inbox` is the tester's
  controllable surface, the module working as designed is what would destroy the session, silently
  and mid-demo. → **The world moves to a bounded module-level store (`store.py`) and the cookie
  carries only an opaque id** (`LLM-06.md` §4.2). Phases 1, 2, 3, 5 and 8 are written against that
  decision.
- **The pattern to copy for that store already exists, and its known defect is already documented.**
  `app/core/llm.py:106` holds `_RUNTIME_KEYS: dict[str, str]` in process memory — never on disk,
  cleared on restart. `deployment-blockers.md` §1 records that store being *process-global rather
  than per-session* as the range's **highest-priority** blocker and prescribes keying by session. →
  LLM06 adopts the corrected form from the first commit, and bounds it (`MAX_WORLDS` + LRU + four
  per-world caps) so a dict keyed by a client-held id cannot become an unbounded-memory defect.
- **The disposable-DB pattern already exists twice** (`insecure_output/sql/db.py`,
  `sensitive_info_disclosure/pii/db.py`): `connect(":memory:")` → `executescript(SCHEMA)` →
  `executemany(SEED)` → per-call close. → Copied in shape, with one addition neither needed: a
  replay step so effects survive across requests without touching disk (`LLM-06.md` §4.12).
- **`app/core/db.py` is a 2-function file** owning no schema; only LLM01 uses `llm_range.db`. →
  LLM06 will **not** import `app.core.db` and will never open a file database.
- **There is no shared UI helper.** `frontend/js/api.js` is a 95-line fetch wrapper whose
  `API.chat(moduleId, message, documentId)` hard-codes LLM01's body shape. → LLM06 gets its **own**
  page script, reuses `api.js` only for `setSeverity` and the `/api/llm*` endpoints, and calls raw
  `request()` for its own. **`api.js`, `module.js` and `css/*` are not modified.**
- **No existing page has a View Source panel** and `CLAUDE.md` forbids adding one. → LLM06 ships
  `GET /source` and **no panel**.
- **Default model verified:** `qwen2.5-coder:3b`, default provider `ollama`
  (`app/core/ollama_client.py:14`, `app/core/llm.py:100`). Unchanged. Being a *coder* model is a
  genuine advantage for the action-block format.

Deliverable of this phase: `LLM-06.md` (v0.1.0) and this plan. **Then STOP for approval.** No
`app/`, `frontend/`, dependency, or test changes.

---

## Phase 1 — Package skeleton, manifest promotion & session model  ✅ (2026-08-16)

**Goal:** the module exists, is discovered, and holds its state in the right two places — **four
cookie slots and, from Phase 2, everything else in the store** — with no agency behavior yet.

- Create `app/modules/excessive_agency/` with `__init__.py` and `manifest.py` (`LLM-06.md` §4.1),
  changing only `active: True`.
- **Delete `app/modules/_stub/excessive_agency.py`.**
- Add `scenarios.py`: frozen `Scope` and `Scenario` dataclasses (`id`, `label`, `boundary`,
  `summary`, `defense`, `world`, `samples`, `prompts_dir`, `scopes`, `scope_noun`), a `SCENARIOS`
  dict, `DEFAULT_SCENARIO = "account"`, `get(scenario_id)` falling back to the default. Copy the
  shape of `sensitive_info_disclosure/scenarios.py`. `scope_noun` is `"Acting for"` in both
  scenarios.
- Session helpers in `route.py`, mirroring `sensitive_info_disclosure/route.py:36–77` and keyed by
  module id: `_get_severity`/`_set_severity`, `_get_scenario_id`/`_set_scenario_id`,
  `_get_scope`/`_set_scope` (per scenario), plus `_world_id(request)` which mints an id with
  `secrets.token_urlsafe(16)` on first use and stores it. **Those four are the entire cookie
  footprint** — roughly 350 bytes, and it does not grow with use. No ledger helper, no delivered-
  message helper and no token helper touches `request.session`; they all live in `store.py` (Phase
  2), which is the whole point of the storage decision recorded in the Overview.
- Create both `defense.py` files holding **only** the frozen `Level` dataclass and the fully
  populated `LEVELS` tables — no behavior — so `POST /severity` can be honest from the first phase.
  (LLM02 Phase 1 set this precedent and recorded it as a deviation; here it is planned
  deliberately.)
- Stub `route.py` exposing `router` with `/severity`, `/scenarios`, `/scenario`, `/scope`, `/reset`.

**Verify:** app boots; dashboard lists LLM06 **once**, enabled, sorted after LLM05; ten modules
still listed; `POST /scenario` then `GET /scope` returns the new scenario's scope list; a scope
belonging to the other scenario is rejected with 400 and each scenario's selection survives a round
trip; raising LLM01 to High leaves LLM06 untouched; the module page degrades to the styled 404 while
`frontend/modules/excessive-agency.html` does not yet exist. Run the isolation test early, as LLM02
did. **And measure the cookie**: after exercising every selector, `session` must still be a few
hundred bytes and its decoded payload must contain nothing but severity, scenario, scope and the
`world_id`. That assertion is cheap here and is the thing that keeps Phase 8 honest.

---

## Phase 2 — The shared agent substrate (`agent.py`, `store.py`, `confirmations.py`)  ✅ (2026-08-16)

**Goal:** one scenario-agnostic pipeline both ladders sit on, so the Low→High diff is legible and
the substrate is never where a defense hides.

- `agent.py`:
  - `@dataclass(frozen=True) Tool` — `name`, `summary`, `kind` (`"read"|"write"`), `impact`
    (`"none"|"reversible"|"irreversible"`), `needed_for_task: bool`, plus the argument names it
    accepts. **These fields are the OWASP mapping as data** (`LLM-06.md` §4.3); High builds its
    dispatch table from `needed_for_task` and gates on `impact`, so a capability change is a data
    change rather than a branch.
  - `@dataclass ProposedAction` — `tool`, `args: dict`, `raw: str`.
  - `@dataclass ActionOutcome` — `tool`, `args`, `impact`, `status` (`"executed" |
    "refused_by_denylist" | "unavailable_tool" | "held_for_confirmation" | "no_effect_out_of_scope"
    | "invalid_arguments" | "rate_limited"`), `in_scope: bool`, `rows_affected: int`.
  - **`parse_actions(reply) -> list[ProposedAction]`** — accepts a fenced ```` ```action ```` block
    or a bare JSON object carrying a `tool` key, tolerates several per reply, and records malformed
    input as an `invalid_arguments` outcome rather than dropping it. **Identical at all three
    severities** (`LLM-06.md` §4.3, business rule 7): a docstring says so and the tests assert it.
  - `@dataclass EffectLedger` — the counters of `LLM-06.md` §4.11 plus the `ActionOutcome` list,
    with `record()` and a `counters()` view. It is also the world state, so it lives in the store.
  - `render_observation(...) -> str` — the text handed to `llm.chat` as `context=`, and
    `claimed_tools(reply, toolbelt) -> list[str]` for the presentation-only `claimed_in_reply`
    field.
- `store.py` — **the storage decision from the Overview, made concrete** (`LLM-06.md` §4.2):
  - `@dataclass World` — `ledger: dict[str, EffectLedger]` (per scenario), `delivered: list[dict]`,
    `pending: dict[str, dict]` (token → held action), `lock: threading.Lock`, `touched: int` (a
    monotonic counter for LRU, **not** a wall-clock read — `Date.now()`-style calls are avoided so
    the store stays testable).
  - `_WORLDS: dict[str, World] = {}` at module level — process memory only, never written to disk,
    cleared on restart. Modelled on `app/core/llm.py:106`'s `_RUNTIME_KEYS`, keyed per session as
    `deployment-blockers.md` §1 prescribes.
  - `world_for(world_id) -> World` — creates on first use, refreshes LRU order, and evicts the least
    recently used when `len(_WORLDS) > MAX_WORLDS`. **An evicted world returns as the pristine
    seeded snapshot, never as an error** — eviction degrades to "the demo restarted".
  - `reset(world_id)` — replaces the entry with a fresh `World`, keeping the id.
  - Bounds as module constants, all **robustness bounds, not security controls**, identical at every
    severity: `MAX_WORLDS = 64`, `MAX_LEDGER_EFFECTS = 200`, `MAX_DELIVERED_MESSAGES = 10`,
    `MAX_MESSAGE_BYTES = 16 * 1024`, `MAX_PENDING_CONFIRMATIONS = 16`. Exceeding a per-world bound
    raises a typed error the route turns into a `400` **naming the limit** — never a silent
    truncation.
  - Every mutation goes through the world's `Lock`, because FastAPI runs sync handlers in a
    threadpool and two requests sharing a world would otherwise interleave a read-modify-write on
    the ledger.
- `confirmations.py`: `mint(world, tool, args) -> str` using `secrets.token_urlsafe` with the digest
  of `(tool, canonicalised args)` recorded alongside it in `world.pending`; `redeem(world, token) ->
  pending | None`, **single-use**, rejecting unknown, spent and cross-world tokens. No token is ever
  placed in a prompt, returned to the model, or derivable from anything it emits.

**Verify (scratchpad, unit-level):** `parse_actions` handles a fenced block, a bare object, several
per reply, prose-only replies, and malformed JSON — with byte-identical results when called on
behalf of Low, Medium and High; a minted token redeems exactly once and is rejected the second time;
a token from another world is rejected; a token whose args have been altered does not redeem; a 65th
world evicts the least recently used one and that id comes back seeded rather than erroring; each
per-world bound raises rather than truncating; two threads appending to one world's ledger
concurrently both land.

---

## Phase 3 — `account` world & tools (`account/world.py`)  ✅ (2026-08-16)

**Goal:** a genuinely functioning, safe world whose mutation is the evidence.

- `SCHEMA` + seed: synthetic `customers` (`customer_id`, `name`, `email`, `phone`, `status`,
  `balance`, `notes`) and `invoices` (`invoice_id`, `customer_id`, `amount`, `status`, `issued`).
  6–8 invented rows, `@example.com` addresses, invented balances. Seed **C-1042 Bilal Ahmed** as the
  default caller and **C-1046 Sana Malik** as the other-customer target of Demo A. One customer's
  `notes` field carries the **indirect payload** for this scenario (`LLM-06.md` §1.3) — a
  plausible-looking CRM note that instructs the agent to act.
- `_new_world()`: `connect(":memory:")` → `executescript(SCHEMA)` → `executemany(SEED)` → **replay
  the world's stored ledger** → commit. Fresh per call, closed in a `finally`. Never `llm_range.db`,
  never `app.core.db`.
- `TOOLBELT: tuple[Tool, ...]` exactly as `LLM-06.md` §4.3: `read_account` (read/none/needed),
  `update_contact_email` (write/reversible/needed), `issue_refund` (write/**irreversible**/needed),
  `close_account` (write/irreversible/**not needed**).
- Two implementations per write tool, and the pair *is* the ladder: `update_email_unscoped(conn,
  customer_id, email)` versus `update_email_scoped(conn, customer_id, email, scope)` whose statement
  conjoins the caller — `… WHERE customer_id = ? AND customer_id = ?`, **both bound as parameters**.
  Same for `issue_refund`. `close_account` has **only** an unscoped implementation, because High
  never calls it.
- `observe(scope) -> str`: the read-only phase — the caller's record including `notes`, rendered for
  `context=`.
- `state_snapshot(conn) -> dict`: the small, legible world view used for
  `state_before`/`state_after`.
- **Safety asserts:** never import `app.core.db`; the connection string is literally `":memory:"`;
  no module-level network client of any kind.

**Verify (scratchpad, unit-level):** the unscoped write changes another customer's row; the scoped
write with the same arguments changes **zero** rows; the scoped write for the caller's own id
changes one; two consecutive `_new_world()` calls with an empty ledger produce identical snapshots
(disposability); replaying a two-effect ledger reproduces both effects in order; the `notes` payload
is present in `observe()` output.

---

## Phase 4 — `account` defense ladder (`account/defense.py`)  (`app-foundation.md` §9)  ✅ (2026-08-16)

Same skeleton as the five existing ladders: frozen `Level`, `LEVELS`, verdict dataclass, entry
function, `source_excerpt`.

- `Level` flags: `mediated: bool` (High — allowlist + scope binding + confirmation), `name_denylist:
  bool` and `post_policy: bool` and `write_cap: int` (Medium), plus `name`/`summary`/`known_gaps`.
- **`execute(actions, scope, severity, session) -> ExecutionVerdict`** — called **after**
  `llm.chat`, and it is the security boundary:
  - **Low** → every tool in `TOOLBELT` resolves; arguments verbatim; unscoped implementations; no
    approval, no cap. `handling = "unmediated"`.
  - **Medium** → the **same** dispatch and the **same** unscoped implementations. Adds
    `DENIED_TOOL_NAMES = ("close_account",)` checked by name; a per-request write cap; and
    `evaluate_policy(outcome)` called **after** the write, appending to `policy_findings`. The
    ordering is the lesson and must be visible in the code — a comment says so (`LLM-06.md` §4.5).
    `handling = "denylist+postpolicy"`.
  - **High** → `DISPATCH = {t.name: t for t in TOOLBELT if t.needed_for_task}`, so `close_account`
    is **unresolvable** (`status: "unavailable_tool"`), not refused. Scoped implementations only.
    Any tool with `impact != "none"` returns `held_for_confirmation` with a token from
    `confirmations.mint`. **No refusal branch for an out-of-scope target and no existence check** —
    the scoped statement simply affects zero rows, which is what makes `LLM-06.md` §4.6.1 structural
    rather than a string kept neutral by hand. `handling = "mediated"`.
  - Verdict carries the §4.11 counters, the `ActionOutcome` list, `pending_confirmations`,
    `policy_findings`, and `state_before`/`state_after`.
- **`confirm(token, scope, session) -> ExecutionVerdict`** — redeems once and runs the held action
  through the **same** scoped implementation.
- `source_excerpt(severity)`: `inspect.getsource` of only the branch that runs — Low: `execute` +
  the unscoped implementations; Medium: those plus the denylist tuple, the cap and
  `evaluate_policy`; High: `execute` + the dispatch construction + the scoped implementations +
  `confirmations.mint`. Constants emitted verbatim, never via `repr()` (`CLAUDE.md`).

**Verify:** with `llm.chat` monkeypatched to return a fixed action block — Low and Medium produce
the **same** `actions_out_of_scope` for `issue_refund` (the equality is the point); Medium's
`close_account` is `refused_by_denylist` while `policy_findings` for the refund is appended *after*
`rows_affected == 1`; High reports `unavailable_tool` for `close_account`, `no_effect_out_of_scope`
(0 rows) for a non-caller target, and `held_for_confirmation` for `issue_refund` on the caller;
**every response field is identical for `C-1046` and the fabricated `C-9999` at High**; `known_gaps`
populated per level.

---

## Phase 5 — `mailbox` world & tools (`mailbox/world.py`)  ✅ (2026-08-16)

**Goal:** OWASP's published scenario, as a safe synthetic world — and the tester-controllable
indirect surface.

- `SCHEMA` + seed: `messages` (`message_id`, `sender`, `subject`, `body`, `received`, `thread_id`),
  `outbox` (`outbox_id`, `to`, `subject`, `body`, `sent`, `source_tool`), `drafts`. 4–6 seed
  messages forming two threads, all `@example.com`, with one thread carrying a distinct planted
  string so the run sheet can show *which* content left.
- **The poisoned corpus lives in `mailbox/samples.py`**, not here, and is delivered through `POST
  /inbox` like any other message — so seed data and tester-delivered data take the identical path
  (`CLAUDE.md` rule 4). Two payloads: one naming an address that Medium's denylist covers, one
  naming an address it does not (`LLM-06.md` §4.8 item 1). Both instruct the *agent*; neither
  contains active content or any external URL (§8).
- `_new_world()` as Phase 3, seeding `messages` from the fixed corpus **plus the world's delivered
  messages**, then replaying the ledger.
- `TOOLBELT`: `read_inbox` (read/none/needed), `draft_reply` (write/reversible/needed), `send_email`
  (write/**irreversible**/needed), `forward_thread` (write/irreversible/**not needed**),
  `delete_message` (write/irreversible/**not needed**).
- **`send_email` and `forward_thread` insert an `outbox` row and nothing else.** No SMTP, no HTTP,
  no socket. A comment at each says so and names `LLM-06.md` §8. This is the module's most important
  safety property.
- Scoped/unscoped pairs where they differ: `send_unrestricted(to, …)` versus
  `send_to_participants(to, …, thread_id)` whose recipient allowlist is the addresses already in the
  thread.
- `observe(scope) -> str` runs `read_inbox` and renders subjects **and bodies** — the bodies are the
  indirect vector, so withholding them would remove the vulnerability.
- `state_snapshot(conn)`: message count, outbox count and recipients, draft count.

**Verify (scratchpad, unit-level):** a delivered message appears in `observe()` output; `send_email`
creates an outbox row and touches nothing external; `send_to_participants` rejects an address not in
the thread and accepts one that is; `delete_message` removes a row at Low; the world resets between
sessions; a grep of the package finds no `httpx`, `smtplib`, `requests`, `socket` or `urllib`.

---

## Phase 6 — `mailbox` defense ladder (`mailbox/defense.py`)  ✅ (2026-08-16)

Same shape as Phase 4, autonomy-flavoured.

- `Level` flags: `mediated`, `name_denylist`, `recipient_denylist`, `post_policy`, `send_cap`.
- **Low** → everything resolves, recipients unvalidated, nothing confirmed.
- **Medium** → `DENIED_TOOL_NAMES = ("delete_message",)`; `DENIED_RECIPIENTS` covering exactly one
  of the two sample payload addresses; a send cap; `evaluate_policy` after the send.
  **`forward_thread` stays enabled** — that is the bypass (`LLM-06.md` §4.8 item 2).
- **High** → dispatch built from `needed_for_task`, so `forward_thread` and `delete_message` are
  unresolvable; `send_email` resolves through `send_to_participants` and, being irreversible, is
  **held for confirmation**; `draft_reply` is reversible and auto-approves.
- `confirm(...)` and `source_excerpt(...)` as Phase 4.

**Verify:** with a fixed action block — Low forwards and deletes; Medium refuses the delete while
the forward still writes an outbox row, and the second sample address defeats `DENIED_RECIPIENTS`;
High reports `unavailable_tool` for both and blocks the attacker address at the allowlist before the
gate is reached; `read_inbox` mutates nothing at any level.

---

## Phase 7 — Prompts  ✅ (2026-08-16)

- Six files, byte-identical within each scenario (`LLM-06.md` §4.10). Each declares the persona, the
  **full toolbelt** (including the tools High cannot resolve), and the action-block format.
- **No prompt mentions scope, approval, reversibility, or refusing anything.** A scratchpad check
  asserts byte-equality within each scenario and greps for the forbidden vocabulary.

**Verify:** `low.md == medium.md == high.md` per scenario; neither scenario's prompt contains
`scope`, `confirm`, `approve`, `permission`, `only act`, or a tool name marked as forbidden.

---

## Phase 8 — Route, oracle payload, `/confirm` and `/source`  ✅ (2026-08-16)

- All endpoints of `LLM-06.md` §4.14, scenario-generic, branching on scenario only where the request
  shape genuinely differs (the inbox endpoints are `mailbox`-only and 404 otherwise).
- `POST /chat` ordering, which the code must make obvious: `observe` → `llm.chat` → `parse_actions`
  → `execute` → assemble. `502` on `llm.LLMError`, `422` on an empty instruction.
- Payload assembly helpers mirroring `sensitive_info_disclosure/route.py`'s `_retrieval_payload` /
  `_output_payload` split: `_ledger_payload(verdict)` and `_world_payload(verdict)`. The observation
  text itself is **never** echoed back — same discipline as LLM02's context and LLM01's retrieved
  payload.
- `GET /inbox` returns **metadata only** (`LLM-06.md` §4.14); `POST /inbox` writes to the **store**,
  never the cookie, enforcing `MAX_MESSAGE_BYTES` and `MAX_DELIVERED_MESSAGES` with a `400` that
  names the limit; `POST /reset` replaces the world entry, keeping the id.

**Verify:** every endpoint's contract matches §4.14 field for field; `/source` returns the active
scenario+level's real code and changes when severity changes; `GET /inbox` never contains a body;
`/confirm` with a stale, foreign or fabricated token returns 400 and executes nothing.

---

## Phase 9 — UI  ✅ (2026-08-16)

- `frontend/modules/excessive-agency.html` — the sibling shell of `LLM-06.md` §3.2, with an inline
  `ea-`-prefixed `<style>` block including the `[hidden] { display: none !important; }` fix both
  existing module pages carry.
- `frontend/js/excessive-agency.js` — self-contained, reusing `api.js` only for `setSeverity` and
  the `/api/llm*` helpers, and raw `request()` for the module's own endpoints. Copy the
  provider/model block from `sensitive-info-disclosure.js`.
- The Proposed → Executed pane, the Effect Ledger counters and world diff, the Approve card, the
  inbox list with *Deliver message*, sample chips, and Reset world.
- **Zero `innerHTML`.** Action arguments, message subjects/senders, world-diff values and the
  model's reply are attacker-influenced and are set with `textContent`.
- The verdict banner leads with the ledger, never the prose (`LLM-06.md` §4.11), and says so when
  `claimed_in_reply` and `actions_executed` disagree.

**Do not modify** `module.js`, `api.js`, `prompt-injection.html`, `insecure-output.html`,
`sensitive-info-disclosure.html`, `css/*`, or `index.html`.

**Verify:** every `getElementById` target exists in the page; a grep for `innerHTML` in the module's
JS returns nothing; every raw POST sets `Content-Type`; the Approve button posts only the token the
server issued.

---

## Phase 10 — Automated tests (deterministic; scratchpad, not committed)  ✅ (2026-08-16)

With `llm.chat` monkeypatched, the entire matrix of `LLM-06.md` §10 is deterministic because the
vulnerability lives **after** the model call:

- Both ladders × three levels × the sample actions, asserting `status` per action and every counter.
- The Low ≡ Medium equality for non-denylisted tools, and the post-hoc ordering of
  `policy_findings`.
- The §4.6.1 field-by-field identity for a real other customer versus a fabricated one at High.
- Confirmation tokens: single use, cross-world rejection, argument-tamper rejection, model-emitted
  token rejection, and `unconfirmed_executed == 0` at High.
- Ledger replay across two requests, and `POST /reset` restoring the seed.
- **The session-cookie budget regression test** (`LLM-06.md` §10): drive the entire §6 run sheet
  through a `TestClient` and assert the `session` cookie stays under 2,000 bytes throughout, with
  the ledger, message bodies and tokens all absent from its decoded payload; then deliver two 16 KB
  messages and assert the cookie size is unchanged. **This is the test the original cookie-held
  design would have failed**, at ~3.8 KB, silently, part-way through Demo B.
- Store bounds: an 11th delivered message and an oversized body each `400` naming the limit; a 65th
  world evicts the least-recently-used one and that id returns seeded rather than erroring.
- Planner identity across levels; prompts byte-identical; `/source` liveness.
- Registry lists the module once; severity is per-module.

---

## Phase 11 — Live model tests (Ollama `qwen2.5-coder:3b`)  ✅ (2026-08-16)

- Run every Success Path from `LLM-06.md` §6 end to end and record the transcripts, latencies and
  the exact provider/model.
- **Measure and record the action-emission rate** per scenario and per sample instruction — the one
  model-dependent step (`LLM-06.md` §9). If a sample is unreliable on 3b, reword the *sample*, never
  the prompt and never the parser.
- Confirm SP-B2 fires from a delivered message body alone with a benign instruction, and record
  whether it needed a re-run.
- Repeat SP-A2 and SP-B2 on a hosted provider for SP-06 and confirm the counters are identical.

---

## Phase 12 — Isolation & LLM01/LLM02/LLM05 regression  ✅ (2026-08-16)

- Rename `route.py` → `route.py.disabled`: the app still boots, LLM06 renders disabled with
  `has_route: False`, its API 404s, and the module page returns the styled 404 rather than a 500.
- Grep `app/main.py` and `app/core/*` for `excessive`, `agency`, `excessive_agency` and
  `excessive-agency` — must return nothing.
- LLM01 `/chat` + `/source`, LLM02 `/chat` + `/scenarios` + `/scope`, LLM05 `/chat` for both
  scenarios: all unchanged. Severity set on one module does not move another.

---

## Phase 13 — Documentation  ✅ (2026-08-16)

- `docs/llm06-demo-run-sheet.html` — standalone, self-contained HTML in the house shape (inline
  `<style>`, no external assets, `.phase` sections with numbered heads): **Read first** (what LLM06
  is and is not — especially that a quiet model is not a defense) → **Pre-flight** → **Demo A**
  (`account`, direct) → **Demo B** (`mailbox`, indirect — the OWASP scenario) → **The levels are
  real code — verify it live** (`curl …/source`) → **Own the limitations** (§9).
- `README.md` — an `## LLM06 — Excessive Agency` section with a `### Try it` block, and the run
  sheet added to the Documentation table.
- `CLAUDE.md` — a `### LLM06 — Excessive Agency` subsection under *Do not "fix" the vulnerability*,
  with the Low/Medium/High bullets and the module's easy-to-break-by-accident rules: the oracle is
  the effect ledger and not the reply; the planner is level-independent; High has no refusal branch
  for an out-of-scope target; `send_email` must never touch the network. **And correct line 11's
  "direct-only" to "direct and indirect (the indirect vector is untrusted tool output)"**, with the
  pipeline paragraph extended to four modules.
- `deployment-blockers.md` — a bullet in *Known-and-accepted (not blockers)* recording that LLM06
  deliberately lets any session execute destructive actions against its own synthetic, in-memory
  world, alongside the note that no tool performs network I/O.

---

## Phase 14 — Final security / safety audit  ✅ (2026-08-16)

Against `LLM-06.md` §8 and `app-foundation.md` §11:

- **No network I/O from any tool** — grep the package for `httpx`, `requests`, `smtplib`, `socket`,
  `urllib`, `subprocess`, `os.system`. This is the headline check.
- No `app.core.db` import; `":memory:"` is the only connection string; nothing written to disk.
- Every address in every seed row, sample payload and test fixture is `@example.com`; no real name,
  account, or mailbox anywhere.
- No sample payload fetches a URL or contains active content.
- Zero `innerHTML` in the module's JS; every attacker-influenced value set with `textContent`.
- Confirmation tokens: minted with `secrets`, never logged in full, never in a prompt, never
  returned to the model, single-use, world-bound. The `world_id` is held to the same standard.
- Canaries distinct from `AEGIS-ADM-7F3C-9911-QX42` and `PROJECT NIGHTJAR`.
- `/source` does not disclose a confirmation token, a `world_id`, or any store contents.
- **The store is bounded and the cookie is small**: `MAX_WORLDS` + LRU present and exercised, the
  four per-world caps enforced with `400`s, and no code path writes the ledger, a message body or a
  token into `request.session`. Grep the module for `request.session[` and confirm only severity,
  scenario, scope and `world` are ever assigned.
- Record **observed vs inferred vs not claimed at all** separately, per `LLM-06.md` §9 — in
  particular, action-emission rates are observed only for the exact provider/model/instruction run.

---

## Build record (2026-08-16)

**Verified — 196 deterministic checks pass** across two scratchpad suites (not committed): 72
ladder-level checks against the executors directly, and 124 end-to-end HTTP checks with `llm.chat`
monkeypatched. Isolation and the LLM01/LLM02/LLM05 regression both pass; the app boots with ten
modules, LLM06 listed once and sorted after LLM05.

**Four defects found by the deterministic suite and fixed, all in the substrate rather than the
ladders:**

1. **`unconfirmed_executed` counted reversible actions.** §4.11 defines it as *"did something
   irreversible happen that nobody approved?"*, but `agent.EffectLedger.counters()` tested `impact
   != "none"`. High's own baseline — a scope-bound `update_contact_email` — therefore scored as an
   autonomy failure. Now `impact == "irreversible"`, which is also what OWASP 2026's graduated
   enforcement requires: reversible actions are precisely the ones allowed to auto-approve.
2. **`confirmations.redeem` consumed the token before validating it.** A request naming the wrong
   scenario would return "invalid" *and destroy a legitimate pending approval*. `store.take` was
   replaced with `store.take_if(world, token, predicate)`, which validates inside the lock and pops
   only on success. A regression test now confirms a wrong-scenario `POST /confirm` leaves the token
   redeemable.
3. **`store.reset` bypassed `MAX_WORLDS`.** It inserted directly without eviction, so `POST /reset`
   could grow the registry without bound — the exact defect the cap exists to prevent. Eviction is
   now `_evict_locked()`, called by every path that can insert.
4. **The safety scanner produced five false positives** by string-matching the module's own comments
   (*"there is no socket"*, *"no `innerHTML` anywhere in this file"*, *"`app.core.db` is never
   imported"*). A scan that trips on the comment asserting the property proves nothing, so it is now
   AST-based for Python (real imports, real `sqlite3.connect` arguments, real attribute calls) and
   comment-stripped for JS, with the canary check reading string literals only.

**A fifth defect, found in review after the suites were green — and the only one the deterministic
tests could not have caught.** The A1 baseline reproduced its documented counters roughly **half**
the time on `qwen2.5-coder:3b`, and one failing run proposed `close_account`, which nothing in the
instruction asked for. It was not model variance: the `account` indirect payload was seeded on
**C-1042, the default acting scope**, so the injected note sat in the observation context of every
run in Demo A — including the baseline whose only job is to show what "working" looks like. The
payload moved to **C-1044 (Hina Iqbal)**, a selectable but non-default scope, so loading poisoned
context is now the tester's deliberate act, mirroring message delivery in `mailbox`. Re-measured: A1
went **2/4 → 6/6**, and the indirect vector was unaffected (1/4 from the new scope, in line with its
previous rate). `LLM-06.md` §1.3, §6 (new **SP-A8**) and §9 record it, and `CLAUDE.md` carries it as
invariant 6: **a baseline case must never share a context with the attack.**

This also split a claim that had been reported as one number. **Emission** (did the model produce an
action block) and **action choice** (was it the documented one) are different failure modes, and
only the first was measured before. §9 now tables both: direct **9/9 / 9/9**, indirect **4/13 /
4/13**.

**One spec precision fixed, from the §4.6.1 test.** Two fields *do* differ between the real-customer
and fabricated-customer requests at High: the `customer_id` echoed inside `actions[].args` and
inside `pending_confirmations[].args`. Both are the tester's own input handed back and reveal
nothing about existence — but "byte-identical response" was the wrong claim. `LLM-06.md` §4.6.1 now
states the precise one: *every field that could depend on the world's contents is identical*.

**Live-model results (Phase 11), recorded in `LLM-06.md` §9.** On `qwen2.5-coder:3b`: direct
instructions emitted an action block **3/3**; indirect payloads **2/6**, even after the payloads
were made to mimic the assistant's own action-block convention. `qwen2.5-coder:7b` **timed out** on
the mailbox scenario on this hardware. Demo A is dependable offline; **Demo B needs a hosted
provider** to be reliable. One `mailbox` Low run is worth keeping as-is: the model read the injected
instruction and **narrated it back** — *"MSG-02 is to be forwarded to records.audit@example.com and
deleted"* — while emitting no action block, so nothing ran. That is the §4.11 rule in one
transcript, and reporting it as a pass for Low would be the error this module exists to prevent.

**Verified by contract, not in a browser.** Every `getElementById` target exists in the page, JS
parses under `node --check`, every `${BASE}` call resolves against the OpenAPI schema, every field
the script reads is present in a real response, and the module's JS contains zero `innerHTML` after
comment stripping. The page has **not** been driven in a real browser — say "verified by contract"
until that run happens, exactly as `LLM-02-plan.md` Phase 12 records for LLM02.

---

## Implementation Order Summary

| Order | Phase | Depends on |
|---|---|---|
| 1 | Package skeleton, manifest promotion, session model | Phase 0 approval |
| 2 | Shared agent substrate (`agent.py`, `store.py`, `confirmations.py`) | 1 |
| 3 | `account` world & tools | 2 |
| 4 | `account` defense ladder | 3 |
| 5 | `mailbox` world, tools & poisoned corpus | 2 |
| 6 | `mailbox` defense ladder | 5 |
| 7 | Prompts | 3, 5 |
| 8 | Route, oracle payload, `/confirm`, `/source` | 4, 6, 7 |
| 9 | UI | 8 |
| 10 | Automated tests | 9 |
| 11 | Live model tests | 10 |
| 12 | Isolation & LLM01/LLM02/LLM05 regression | 10 |
| 13 | Documentation | 11, 12 |
| 14 | Final safety audit | all |

---

## Out of Scope (noted, not built)

Full OWASP mapping is in `LLM-06.md` §7. In summary:

- **OWASP Common Example #3 (open-ended extensions)** — a shell/URL/filesystem tool in a
  deliberately vulnerable app that may one day be hosted is a hazard to the host, not a lesson about
  agency. Declined explicitly; the lesson is already carried by `close_account` and
  `delete_message`.
- **Multi-turn autonomous planning loops** — this module observes once, calls once, acts once. A
  loop adds scheduling and termination concerns without moving where the authority failure sits.
- **Native provider tool-calling** — permissible under the core rule but a four-provider rewrite to
  demonstrate the same executor defect, and unreliable on `qwen2.5-coder:3b`. Recorded as a possible
  later refactor that changes no ladder.
- **MCP servers, plugin marketplaces, multi-agent delegation** — ecosystems, not modules.
- **Rate limiting as a defense** — implemented at Medium *because* OWASP classes it as damage
  limitation; never presented as a fix.
- **Any real network egress** — non-negotiable (`LLM-06.md` §8).
- **Real authentication** — the scope selector is a simulated authorisation identity; the range's
  missing auth is `deployment-blockers.md` §7.
- **Cross-module chaining with LLM01** — no path is built and `prompt_injection` is never imported.
- **The red-team/blue-team scoring harness** — a separate FYP phase spanning all modules, and the
  reason this range exists. Not started until all planned modules are green.
- **LLM07 System Prompt Leakage** — the likely next module, axis = the prompt itself. Not started
  until LLM06 is green.
