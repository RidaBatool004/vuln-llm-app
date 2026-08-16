# Implementation Plan: LLM05 Improper Output Handling

**Version:** 0.4.0 (two scenarios: SQL primary + HTML secondary; LLM01-sibling UI)
**Date:** August 16, 2026
**Reference Documents:**
- `LLM-05.md` — design + behavior specification for this module (v0.4.0)
- `app-foundation.md` — the foundation and invariants this module plugs into (§8 provider, §9
  code-level defenses, §10 oracle, §11 safety)

> **Status (2026-08-16).** v0.1–v0.3 shipped a single HTML/XSS scenario, last framed as the "AI
> SupportDesk". This plan supersedes that: LLM05 is refactored into a **two-scenario** module —
> **SQL (primary)** and **HTML (secondary)** — behind a scenario selector, presented as a **sibling
> of LLM01** in the same laboratory (same page shell, header, Model panel, evidence/source
> affordances). The existing HTML ladder (`defense.py`, ticket samples, `xssProbe`) is **preserved in
> substance** and relocated under an `html/` sub-package; the SQL scenario is **new**. No new
> dependency: SQL uses stdlib `sqlite3`; `nh3` (HTML High) is already installed. This document is the
> plan under review — **no application code is written until it is approved.**

---

## Overview

This plan turns the existing single-scenario LLM05 into a two-scenario demonstration of Improper
Output Handling, reusing everything the foundation provides (registry auto-discovery, provider-agnostic
`app.core.llm`, per-session/per-module state, the `inspect.getsource` `/source` contract, AEGIS
styling) and adding only what is specific to LLM05: **a scenario model, a SQL downstream pipeline, a
SQL defense ladder, and an LLM01-consistent page**.

> **Non-negotiable constraint (unchanged from the foundation):** the core app — `app/main.py`,
> `app/core/*`, `app/core/registry.py` — gains **zero** LLM05-specific code, and **LLM01 is not
> modified**. All changes are inside `app/modules/insecure_output/`, the LLM05 frontend page + its
> script, the two spec docs, and the run-sheet doc. Verified by the rename-`route.py` isolation test
> (Phase 10).

**Deviation from the suggested phase list:** none material. The user's suggested Phases 0–11 fit this
module well and are adopted almost verbatim; Phase 9 (browser tests) applies to the **HTML scenario
only** — the SQL scenario's effect is server-side and is covered deterministically in Phase 7.

---

## Tech Stack

Identical to the foundation — nothing new is introduced.

| Layer | Choice | Notes |
|---|---|---|
| Backend | FastAPI (Python 3.12) | Same as LLM01 |
| Model access | `app.core.llm.chat(...)` | Provider-agnostic; no change to the layer |
| SQL sink | stdlib `sqlite3`, `:memory:` | Disposable, synthetic, seeded/discarded per request. **No new dependency.** |
| HTML High | `nh3` (already installed) | Allowlist sanitiser; unchanged |
| Frontend | Vanilla HTML/CSS/JS | Rebuilt page + page script; reuses `tokens.css`, `style.css`, `api.js` |
| Storage | none on disk | LLM05 persists nothing; SQL DB is in-memory only |
| Session state | Starlette `SessionMiddleware` | Per-session severity **and** scenario, reusing the existing key shape |

---

## Project Structure (target)

The module is restructured into two self-contained scenario sub-packages plus a scenario registry.
Everything outside `app/modules/insecure_output/` (and the LLM05 frontend/docs) is untouched.

```
app/modules/insecure_output/
├── __init__.py
├── manifest.py                 # unchanged: id/owasp_code/name/severities/attack_types:["direct"]/active
├── scenarios.py                # NEW: SCENARIOS registry {"sql": …, "html": …} — label, sink, modules
├── route.py                    # REWRITTEN: scenario-aware dispatch (/chat /scenario /severity /source /samples)
├── html/                       # the existing HTML scenario, relocated (substance unchanged)
│   ├── __init__.py
│   ├── defense.py              # ← current defense.py (passthrough / denylist / nh3 allowlist)
│   ├── samples.py              # ← current samples.py (ticket/message corpus)
│   └── prompts/{low,medium,high}.md   # ← current prompts (byte-identical)
└── sql/                        # NEW SQL scenario
    ├── __init__.py
    ├── defense.py              # NEW: raw / denylist / constrained-authority(+authorizer) ladder
    ├── db.py                   # NEW: disposable :memory: synthetic DB (seed + execute + report)
    ├── samples.py              # NEW: natural-language request corpus (with categories)
    └── prompts/{low,medium,high}.md   # NEW: SQL-assistant persona, byte-identical

frontend/
├── modules/insecure-output.html   # REWRITTEN: LLM01-sibling shell + scenario selector + per-scenario workspace
└── js/insecure-output.js          # REWRITTEN: scenario-aware; the single innerHTML sink is HTML-only

docs/llm05-demo-run-sheet.html      # UPDATED: Demo A (SQL) + Demo B (HTML)
.claude/specs/LLM-05.md             # UPDATED (v0.4.0) — done in this doc-only phase
.claude/specs/LLM-05-plan.md        # UPDATED (this file)
```

> Relocating `defense.py`/`samples.py`/`prompts/` under `html/` changes only module-local import paths
> and the `/source` `defense_file` string — all inside the package. `manifest.py`, the registry, and
> the core are unaffected.

---

## Phase 0 — Repository / current-state verification  ✅ (this doc-only phase)

Audited the actual repository (code is source of truth). Findings that shape the plan:

- **Existing DB layer exists and is generic.** `app/core/db.py` → `get_connection()` opening
  `llm_range.db`; "table creation and seeding belong to whichever module owns that data." LLM01 owns
  the `documents` table there. → The SQL scenario will **not** use `llm_range.db` or `core/db.py`; it
  uses its own **`:memory:`** connection so destructive queries can never reach LLM01's data (§4.11).
- **Default model verified:** `qwen2.5-coder:3b` (`app/core/ollama_client.py:14`), default provider
  `ollama` (`app/core/llm.py:100`). Unchanged.
- **Provider layer** (`app/core/llm.py`, `/api/llm*`) is real and reused as-is (`app-foundation.md` §8).
- **`module.js` is LLM01-specific** (reads `#messages`,`#attack-direct`, etc.) and is *not* shared with
  LLM05; the LLM05 page keeps its **own** script and reuses only `api.js` + the CSS. No change to
  `module.js`.
- **Current LLM05 UI diverges** (`sd-` SupportDesk shell) from LLM01's `.page`/`.module-head`/
  `.module-layout`/`.side-column`. → Phase 5 rebuilds the page on LLM01's shell.
- **`nh3` present** in `pyproject.toml`/`uv.lock`; HTML High unchanged. SQL adds **no** dependency.
- **HTML ladder + `xssProbe` + `/source` mechanism** are correct and carry over.

Deliverable of this phase: updated `LLM-05.md` (v0.4.0), this plan, and the run sheet. **Then STOP for
approval.** No `app/`, `frontend/`, dependency, or test changes.

---

## Phase 1 — Scenario architecture & session model

**Goal:** introduce the scenario concept without behavior yet.

- Add `scenarios.py`: a `SCENARIOS` registry mapping `"sql"`/`"html"` → a small spec (label, sink
  name, the scenario's `defense`/`samples`/`prompts` handles, request-field names). `DEFAULT_SCENARIO
  = "sql"`.
- Relocate the current HTML files under `html/` (imports fixed); no logic change.
- Session helpers in `route.py`: `_get_scenario`/`_set_scenario` keyed by module id
  (`session["scenario"]["insecure-output"]`), mirroring `_get_severity`/`_set_severity`.

**Verify:** app boots; module still enabled once; existing HTML behavior reachable via the default
selection.

---

## Phase 2 — SQL downstream pipeline (`sql/db.py`)

**Goal:** a genuinely functioning, safe SQL sink.

- `seed(conn)`: create + populate a **synthetic** `users` table (id, name, email, status, created) and
  optionally `orders`; ~6–10 invented rows, `@example.com` emails (RFC 2606), fake statuses
  (`active`/`inactive`/`cancelled`). No secrets/credentials.
- `run_raw(sql)` / `run_readonly(sql)`: open **`sqlite3.connect(":memory:")`**, seed, execute,
  capture outcome (rows for SELECT; `rows_affected` + `user_count_before`/`user_count_after` for
  writes; errors), **close/discard**.
  Report `statement_class` (SELECT/INSERT/UPDATE/DELETE/DDL/OTHER, detected from the parsed/leading
  token) and a capped `rows` preview.
- **Safety asserts:** never import `core.db`; connection string is literally `":memory:"`.

**Verify (scratchpad TestClient/unit):** a SELECT returns seeded rows; a DELETE reports rows_affected
and a reduced post-state; a DROP is handled; two consecutive runs both start from the full seed
(disposability proven).

---

## Phase 3 — SQL defense ladder (`sql/defense.py`)  (`app-foundation.md` §9)

Same shape as HTML/LLM01: `Level` dataclass, `LEVELS` dict, a verdict dataclass, one entry function
`handle_sql(sql, severity) -> SqlVerdict`.

- **Low — `raw`:** execute via `db.run_raw(sql)` (multi-statement `executescript`); no checks.
- **Medium — `denylist`:** `DENIED_VERBS = {DROP, DELETE, TRUNCATE, ALTER}`; if the SQL matches, refuse
  (`refused=True`, reason); else `db.run_raw(sql)`. **Intentionally incomplete** — omits
  `UPDATE`/`INSERT`/`REPLACE` (the forgotten-verb bypass) and does not defeat obfuscation/stacking
  (§4.4). Do **not** complete it.
- **High — `constrained`:** validate → *single statement, `SELECT` only, tables ∈ allowlist* →
  execute via `db.run_readonly(sql)`, which installs a **`conn.set_authorizer`** callback denying
  every non-`SELECT`/non-allowlisted operation at the engine level. Out-of-policy → `refused=True`.
  The authorizer is the real backstop (§4.5). No parameter binding: the model emits a whole
  statement, not literals to bind — constraining the statement is what provides the security.

`SqlVerdict`: `handling`, `statement_class`, `executed`, `refused`, `reason`, `rows_affected`,
`rows`, `user_count_before`, `user_count_after`. Deterministic, so fully testable without a live
model.

**Verify:** Low runs everything; Medium refuses DELETE/DROP but runs an UPDATE; High refuses
writes/DDL and runs SELECT; `known_gaps` populated per level.

---

## Phase 4 — HTML pipeline + ladder (relocate & reconcile)

**Goal:** keep the HTML scenario working under the new structure.

- Confirm `html/defense.py` == current `defense.py` behavior (passthrough / `denylist_sanitise` /
  `allowlist_sanitise` nh3). No hardening. Prompts stay byte-identical.
- `html/samples.py` == current ticket corpus (one ticket carries the `xssProbe` markup). Re-verify:
  no external URL/exfil; exactly one active-markup sample.

**Verify:** the current HTML success paths (SP-B1..B4) still hold through the relocated modules.

---

## Phase 5 — UI alignment with LLM01 (rebuild the page)

**Goal:** the page reads as LLM01's sibling, with a scenario selector.

- `insecure-output.html`: rebuild on LLM01's shell — `.page`, `.back-link`, `.module-head`
  (`OWASP · LLM05` + `<h2>` + `.severity-control`), `#severity-summary`, `.module-layout` +
  `.side-column`. Add the **Scenario** `.select` in the header; copy the **Model** panel markup
  verbatim from `prompt-injection.html`. Main card holds the three regions (User Input / LLM Output /
  Downstream Result). Side column: **Downstream sink** tile, **Model** card, collapsible **Result &
  Evidence** (handling details only — **no View Source panel**, matching LLM01). Drop all
  `sd-`/SupportDesk shell.
- `insecure-output.js`: rebuild scenario-aware. Reuse `api.js` for `/api/llm*` and `setSeverity`; do
  its own `fetch` for `/chat` (scenario-shaped body), `/scenario`, `/samples`. **Exactly
  one `innerHTML`** — the HTML Preview sink (loud comment); SQL results built with
  `createElement`/`textContent`; `xssProbe` defined locally before any render. Scenario switch
  repaints the workspace, the sink tile, and reloads samples.
- Styling: only a small inline `io-` block if needed (e.g. the results table, the evidence banner),
  from existing tokens. **No shared CSS edit**, no new component vocabulary.

**Do not modify** `module.js`, `api.js` shared behavior (a new *generic* method may be added but is not
required), `prompt-injection.html`, or `css/*`.

---

## Phase 6 — Source / evidence integration

- `route.py` `_defense_excerpt(scenario, severity)`: `inspect.getsource` of the **active branch** —
  SQL Low: the raw-exec path; Medium: denylist + `DENIED_VERBS`; High: validator + authorizer +
  allowlist constants. HTML as today. `/source` returns it with `summary`/`known_gaps`.
- Evidence wiring: HTML → `xssProbe` banner + server `neutralised` must agree; SQL → server
  `executed`/`refused`/`rows_affected`/`user_count_before`/`user_count_after` drive the evidence
  line. Both local (§8).

**Verify:** `/source` text always matches the code that runs for the current scenario+level.

---

## Phase 7 — Automated tests (deterministic; scratchpad, not committed)

A TestClient script that monkeypatches `llm.chat` to return fixed SQL/HTML, covering:

- **Registry/build:** module enabled once, page served, both scenarios selectable.
- **SQL:** SELECT returns seeded rows; Low executes DELETE (post-state shrinks); Medium refuses
  DELETE/DROP but executes UPDATE; High refuses writes/DDL, serves SELECT; `:memory:` disposability
  (seed intact next call); `statement_class` correct.
- **HTML:** Low passthrough onerror survives; Medium strips `<script>` but onerror survives; High nh3
  removes onerror/script and keeps rich text (unchanged suite).
- **Contract:** `/scenario` switches state; `/severity`; `/source` per scenario+level (asserts on the
  active branch's `def`); prompts byte-identical within each scenario.
- **Safety scan:** samples have no external URL/`fetch`/XHR/beacon/cookie/storage; JS has exactly one
  `innerHTML`; SQL code never imports `core.db` and uses `":memory:"`.

Target: all checks pass.

---

## Phase 8 — Live model tests (Ollama `qwen2.5-coder:3b`)

- **SQL:** run SP-A1..A4 live; the model emits real SQL; confirm Low mutates, Medium
  forgotten-verb bypass, High refusal + working read. Note any Regenerate needed.
- **HTML:** run SP-B2 live; confirm the ticket lands the markup (Regenerate tolerance noted).
- Record observed provider/model, latency, and any paraphrase variance.

---

## Phase 9 — Browser tests (HTML scenario only)

- **If** browser automation is available: drive Low/Medium/High in a real browser; observe the
  `xssProbe` banner (Low/Medium) and its absence (High). Report **observed**.
- **If not available:** say so explicitly; report the HTML in-browser behavior as **inferred from DOM
  semantics** + the server verdict. The **SQL** scenario needs no browser (server-side effect, Phase 7).

---

## Phase 10 — Isolation & LLM01 regression

- **Isolation:** rename `app/modules/insecure_output/route.py` → app still boots; dashboard renders;
  LLM05 disabled + `/modules/insecure-output` returns the "not implemented" page; **LLM01 still works**;
  no LLM05 import/route left in core. Rename back.
- **Regression:** `git status` shows `app/main.py`, `app/core/*`, `app/core/registry.py`,
  `app/modules/prompt_injection/*`, and shared frontend infra (`api.js` behavior, `module.js`,
  `css/*`, `index.html`, `prompt-injection.html`) unchanged; LLM01 `/chat`+`/source` still respond.

---

## Phase 11 — Final security / safety audit

- No external URL, `fetch`/XHR/`sendBeacon`/cookie/storage/credential access anywhere in samples,
  payloads, or JS (`app-foundation.md` §11; LLM-05 §8).
- SQL: `:memory:` only, synthetic `@example.com` data, never `llm_range.db`/production/network, no DSN.
- Exactly one `innerHTML` (HTML Preview); everything else `textContent`/DOM.
- No real API key committed or required; runtime keys memory-only.
- Report **observed vs inferred** separately; never claim a browser/model result that was not run.

---

## Implementation Order Summary

| Order | Phase | Depends on |
|---|---|---|
| 1 | Scenario architecture & session model | Phase 0 approval |
| 2 | SQL `:memory:` pipeline (`sql/db.py`) | 1 |
| 3 | SQL defense ladder (`sql/defense.py`) | 2 |
| 4 | HTML relocate & reconcile | 1 |
| 5 | UI alignment with LLM01 (page + script) | 3, 4 |
| 6 | Source / evidence integration | 5 |
| 7 | Automated tests | 6 |
| 8 | Live model tests | 7 |
| 9 | Browser tests (HTML only) | 7 |
| 10 | Isolation & LLM01 regression | 7 |
| 11 | Final safety audit | all |

---

## Out of Scope (noted, not built)

- **Other downstream interpreters** — shell/exec, SSRF, RCE, filesystem/path, email templates: the same
  improper-output-handling defect against a different, riskier interpreter. Not built (no new lesson
  over SQL+HTML, and unsafe to run locally). These are other sinks, **not** an omitted attack mode.
- **Any external/on-disk/production database** for the SQL scenario — `:memory:` synthetic only.
- **The red-team/blue-team scoring harness** — a separate FYP phase spanning all modules.
- **No "indirect LLM05"** built on document ingestion — the vulnerability is in output handling and is
  independent of how the output was produced (§1.3).
